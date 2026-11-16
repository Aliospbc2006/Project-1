"""Manifest dữ liệu thực nghiệm + nhãn độc lập + tiện ích dùng chung cho bước khóa tham số và đánh giá cuối (script nghiên cứu, KHÔNG phải CLI).

Mô-đun này KHÔNG chạy detector và KHÔNG suy nhãn từ kết quả detector. Nhãn chỉ đến từ tệp manifest
do CON NGƯỜI cung cấp (ghi lại từ kịch bản tạo traffic và log của lab). Nếu thiếu manifest thì không có nhãn,
và các script ``param_search.py`` / ``final_experiment.py`` từ chối chạy.

Định dạng manifest JSON, phiên bản ``portscan-manifest-1`` (mọi khóa liệt kê dưới đây đều bắt buộc, trừ
``scan_start_ns`` có thể vắng mặt; khóa lạ bị từ chối để bắt lỗi gõ sai)::

    {
      "schema": "portscan-manifest-1",
      "set_name": "dev",                       // "dev" (để tìm tham số) hoặc "test" (chạy cuối, KHÔNG tune)
      "created_at": "2026-11-01T08:00:00Z",    // ISO 8601 giờ UTC, bắt buộc hậu tố Z
      "label_source": "Kịch bản nmap -sS chạy trên VM A ngày 01/11, log lệnh lưu ở logs/dev_01.txt",
      "runs": [
        {
          "run_id": "dev_scan_32ports_rate10_a",   // chữ, số, - _ . ; duy nhất trong manifest
          "pcap": "dev/dev_scan_32ports_rate10_a.pcap",  // đường dẫn TƯƠNG ĐỐI trong thư mục gốc PCAP, dùng dấu /
          "sha256": "<64 ký tự hex thường của byte tệp PCAP>",
          "data_origin": "lab",                    // "lab" (PCAP lab thật) hoặc "synthetic" (tổng hợp); KHÔNG nhận "public"
          "collected_at": "2026-11-01T07:30:00Z",  // thời điểm thu PCAP, ISO UTC có hậu tố Z
          "scenario": {"kind": "scan", "ports": 32, "rate_pps": 10, "port_state": "open"},
          "labels": [
            {"src": "10.0.0.5", "dst": "10.0.0.9", "label": "scan",   // "scan" | "normal" | "unknown"
             "start_ns": 1790000000000000000, "end_ns": 1790000060000000000,
             "scan_start_ns": 1790000001000000000,     // chỉ nhãn scan; nằm trong [start_ns, end_ns)
             "evidence": ["log nmap dòng 3", "kịch bản chạy lúc 07:30:01Z"]}
          ]
        }
      ]
    }

Quy tắc chính (vi phạm thì ``ManifestError`` tiếng Việt):
  * ``data_origin = "public"`` bị TỪ CHỐI: PCAP công khai không có nhãn độc lập (xem ``data/raw/public/SOURCES.md``).
  * ``synthetic`` được chấp nhận để thử công cụ, nhưng kết quả phải mang ``claims_allowed = false``:
    dữ liệu tổng hợp KHÔNG phải PCAP lab thật.
  * Đường dẫn PCAP phải tương đối, nằm TRONG thư mục gốc PCAP (chặn ``..``, đường dẫn tuyệt đối, ổ đĩa,
    ``\\`` và symlink trỏ ra ngoài). Thư mục gốc PCAP là tham số riêng ``base_dir`` (mặc định: thư mục chứa manifest).
  * ``sha256`` phải khớp byte của tệp PCAP; hai run không được dùng cùng một PCAP.
  * Nhãn ``scan``/``normal`` bắt buộc có ``evidence`` không rỗng; ``start_ns < end_ns``; mỗi cặp (src, dst)
    chỉ có MỘT nhãn trong một run; run ``kind = "normal"`` không được chứa nhãn scan, run ``kind = "scan"``
    phải có ít nhất một nhãn scan.

Quy tắc "nhãn cửa sổ" (xem mô-đun đánh giá ``evaluate``): detector chỉ giữ cảnh báo ĐẦU TIÊN của mỗi cặp; cảnh báo ngoài [start_ns, end_ns)
bị coi là không cảnh báo. Vì vậy ``end_ns`` phải lớn hơn thời điểm cảnh báo muộn nhất có thể xảy ra, tức
``min(gói SYN cuối của cặp + timeout TRW lớn nhất, gói cuối của capture)``. ``check_label_windows`` trả CẢNH BÁO
(không phải lỗi) khi quy tắc này bị vi phạm; cửa sổ ngắn của nhãn ``normal`` cũng bị cảnh báo vì nó che mất FP.

Tệp này còn chứa vài tiện ích dùng chung của hai script thực nghiệm: kiểm tra ``run_id`` (dùng lại logic của
``benchmark.py``), ghi thư mục kết quả không ghi đè và không để dở dang, JSON chuẩn tắc để băm, ghi CSV.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import csv
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import platform
import re
import secrets
import shutil
import sys
from typing import Any

# Cho phép ``import benchmark`` / ``import param_search`` theo tên khi script được chạy bằng
# ``uv run python experiments/<tên>.py`` (khi đó sys.path[0] đã là thư mục này) và khi test nạp mô-đun.
_EXPERIMENTS_DIR = Path(__file__).resolve().parent
if str(_EXPERIMENTS_DIR) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENTS_DIR))

# Nạp ``benchmark`` để dùng lại phần kiểm tra ``run_id``; không để Python ghi ``experiments/__pycache__``.
_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    import benchmark
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode

from portscan_lab import __version__ as PORTSCAN_LAB_VERSION
from portscan_lab.analysis import read_git_commit
from portscan_lab.models import ConfigError, GroundTruth, Label
from portscan_lab.pcap import DEFAULT_MAX_BYTES as MAX_PCAP_BYTES

MANIFEST_SCHEMA = "portscan-manifest-1"
SET_NAMES = ("dev", "test")
DATA_ORIGINS = ("lab", "synthetic")
SCENARIO_KINDS = ("scan", "normal")
PORT_STATES = ("open", "closed", "filtered", "mixed")
LABEL_VALUES = ("scan", "normal", "unknown")
MAX_MANIFEST_BYTES = 10 * 1024 * 1024   # manifest chỉ là văn bản JSON nhỏ; 10 MiB là quá đủ
MAX_RUN_ID_LENGTH = 80
SECOND_NS = 1_000_000_000

_UTC_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class ExperimentError(ValueError):
    """Vi phạm quy trình thực nghiệm (sai tập dữ liệu, rò rỉ, sai thứ tự thời gian, thư mục đã có...)."""


class ManifestError(ExperimentError):
    """Manifest hỏng hoặc không đạt kiểm tra; thông báo tiếng Việt cho người dùng."""


# --------------------------------------------------------------------------
# Tiện ích dùng chung: thời gian, JSON, băm
# --------------------------------------------------------------------------
def seconds_to_ns(seconds: int | float) -> int:
    """Đổi giây sang nanosecond bằng ``round`` (không phải ``int``): 0,3 giây phải ra đúng 300_000_000."""
    return round(seconds * SECOND_NS)


def utc_text(moment: datetime) -> str:
    """Giờ UTC dạng ``2026-11-01T08:00:00Z``; ``moment`` bắt buộc có múi giờ."""
    if moment.utcoffset() is None:
        raise ExperimentError("Thời điểm phải có múi giờ (timezone-aware).")
    return moment.astimezone(timezone.utc).strftime(_UTC_FORMAT)


def parse_utc_text(text: Any, what: str, error: type[ExperimentError] = ManifestError) -> datetime:
    """Đọc chuỗi ISO UTC có hậu tố ``Z`` (ví dụ ``2026-11-01T08:00:00Z``); sai thì báo lỗi tiếng Việt.

    Cố ý không dùng ``fromisoformat`` vì nó cũng nhận ``+07:00`` và nhiều dạng khác.
    """
    if not isinstance(text, str) or not _UTC_PATTERN.match(text):
        raise error(f"{what} phải là giờ UTC dạng 'YYYY-MM-DDTHH:MM:SSZ' (ví dụ 2026-11-01T08:00:00Z), nhận {text!r}.")
    try:
        return datetime.strptime(text, _UTC_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise error(f"{what} không phải thời điểm hợp lệ: {text!r}.") from None


def canonical_json(value: Any) -> str:
    """JSON chuẩn tắc (khóa sắp xếp, không khoảng trắng thừa) để băm: cùng nội dung thì cùng chuỗi."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def sha256_hex(data: bytes | str) -> str:
    """SHA-256 dạng hex thường của byte (hoặc của chuỗi mã hóa UTF-8)."""
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def parse_json_strict(text: str, what: str, error: type[ExperimentError] = ManifestError) -> Any:
    """``json.loads`` nghiêm ngặt: từ chối khóa lặp và NaN/Infinity (``json`` mặc định lặng lẽ chấp nhận)."""

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise error(f"{what}: khóa JSON '{key}' bị lặp.")
            result[key] = value
        return result

    def reject_constant(name: str) -> Any:
        raise error(f"{what}: giá trị '{name}' không được phép trong JSON.")

    try:
        return json.loads(text, object_pairs_hook=no_duplicates, parse_constant=reject_constant)
    except json.JSONDecodeError as exc:
        raise error(f"{what} không phải JSON hợp lệ: {exc}") from None


def read_limited(path: Path, limit: int, what: str, error: type[ExperimentError] = ManifestError) -> bytes:
    """Đọc tệp nhưng từ chối nếu lớn hơn ``limit`` byte (đọc tối đa ``limit + 1`` byte rồi dừng)."""
    try:
        with Path(path).open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise error(f"Không đọc được {what} '{path}': {exc.strerror or exc}") from None
    if len(data) > limit:
        raise error(f"{what} '{path}' lớn hơn giới hạn {limit} byte.")
    return data


# --------------------------------------------------------------------------
# Tiện ích dùng chung: run_id, thư mục kết quả, CSV/JSON, môi trường
# --------------------------------------------------------------------------
def validate_run_id(run_id: Any) -> str:
    """Kiểm tra ``run_id`` (dùng lại luật của ``benchmark.BenchmarkConfig``) và trả lại chính nó.

    Luật: chuỗi không rỗng gồm chữ, số, ``-``, ``_``, ``.``; không chỉ gồm dấu chấm; không là tên thiết bị Windows.
    Thêm: tối đa 80 ký tự và không bắt đầu bằng dấu chấm (tên đó dành cho thư mục tạm của ``publish_directory``).
    """
    if not isinstance(run_id, str):
        raise ExperimentError(f"run_id phải là chuỗi, nhận {run_id!r}.")
    if len(run_id) > MAX_RUN_ID_LENGTH:
        raise ExperimentError(f"run_id dài quá {MAX_RUN_ID_LENGTH} ký tự.")
    if run_id.startswith("."):
        raise ExperimentError("run_id không được bắt đầu bằng dấu chấm.")
    try:
        benchmark.BenchmarkConfig(run_id=run_id)   # chỉ kiểm tra run_id; cấu hình mặc định không đụng đĩa
    except ConfigError as exc:
        raise ExperimentError(str(exc)) from None
    return run_id


def publish_directory(output_root: Path, run_id: str, write_files: Callable[[Path], None]) -> Path:
    """Tạo ``output_root/run_id`` chứa kết quả, KHÔNG ghi đè và KHÔNG để dở dang khi lỗi.

    Cách làm: ghi mọi tệp vào thư mục tạm CÙNG thư mục cha (tên bắt đầu bằng dấu chấm), xong mới đổi tên
    thành ``run_id``. Lỗi ở bất kỳ bước nào thì xóa thư mục tạm; thư mục kết quả hoặc không có, hoặc đầy đủ.
    Lưu ý: ``benchmark.py`` ghi thẳng vào thư mục đích; ở đây cố ý chặt hơn (đổi tên một bước).
    """
    output_root = Path(output_root)
    final = output_root / run_id
    exists_message = f"Thư mục kết quả đã tồn tại, không ghi đè: {final}"
    if final.exists() or final.is_symlink():
        raise ExperimentError(exists_message)
    output_root.mkdir(parents=True, exist_ok=True)
    temp = output_root / f".tmp-{secrets.token_hex(6)}-{run_id}"
    temp.mkdir()
    try:
        write_files(temp)
        if final.exists() or final.is_symlink():   # kiểm tra lại: POSIX có thể đè lên thư mục rỗng
            raise ExperimentError(exists_message)
        try:
            temp.rename(final)
        except OSError:
            raise ExperimentError(exists_message) from None
    except BaseException:
        shutil.rmtree(temp, ignore_errors=True)
        raise
    return final


def metric_cell(value: Any) -> Any:
    """Ô CSV cho chỉ số: ``None`` (mẫu số 0) thành chữ ``N/A``, còn lại giữ nguyên."""
    return "N/A" if value is None else value


def write_csv(path: Path, columns: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> None:
    """Ghi CSV UTF-8, xuống dòng ``\\n``; giá trị ``None`` thành ô trống (dùng ``metric_cell`` để ghi ``N/A``)."""
    with Path(path).open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: ("" if row.get(column) is None else row[column]) for column in columns})


def json_text(value: Any) -> str:
    """JSON dễ đọc (thụt 2 dấu cách, giữ chữ có dấu, kết thúc bằng xuống dòng); từ chối NaN/Infinity."""
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def environment_info() -> dict[str, Any]:
    """Thông tin môi trường để tái lập: Python, hệ điều hành, phiên bản gói."""
    return {
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "portscan_lab_version": PORTSCAN_LAB_VERSION,
    }


def source_commit() -> dict[str, Any]:
    """Commit Git của mã nguồn và cờ còn thay đổi chưa commit; không đọc được Git thì cả hai là ``None``."""
    raw = read_git_commit()
    if raw is None:
        return {"commit": None, "working_tree_dirty": None, "note": "không đọc được Git"}
    return {"commit": raw.removesuffix("+dirty"), "working_tree_dirty": raw.endswith("+dirty"), "note": None}


def configure_output_encoding() -> None:
    """Đặt stdout sang UTF-8 để ``print`` chữ tiếng Việt không chết trên Windows khi bị chuyển hướng."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is None:
        return
    try:
        reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass


# --------------------------------------------------------------------------
# Kiểu dữ liệu của manifest
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Scenario:
    """Mô tả kịch bản của một run (dùng để chia nhóm báo cáo); trường không áp dụng để ``None``."""

    kind: str
    ports: int | None
    rate_pps: int | float | None
    port_state: str | None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "ports": self.ports, "rate_pps": self.rate_pps, "port_state": self.port_state}


@dataclass(frozen=True)
class ManifestRun:
    """Một phiên thu: PCAP (đã xác định đường dẫn an toàn), nguồn dữ liệu, kịch bản và nhãn độc lập."""

    run_id: str
    pcap: str                              # đường dẫn tương đối đúng như viết trong manifest
    pcap_path: Path                        # đường dẫn tuyệt đối đã resolve, nằm trong base_dir
    sha256: str
    data_origin: str                       # "lab" hoặc "synthetic"
    collected_at: str
    collected_at_utc: datetime
    scenario: Scenario
    ground_truths: tuple[GroundTruth, ...]


@dataclass(frozen=True)
class Manifest:
    """Manifest đã kiểm tra. ``manifest_sha256`` là SHA-256 của byte tệp manifest."""

    set_name: str
    label_source: str
    created_at: str
    runs: tuple[ManifestRun, ...]
    manifest_sha256: str
    base_dir: Path
    path: Path

    def origin_counts(self) -> dict[str, int]:
        """Số run theo ``data_origin`` (chỉ các nguồn có xuất hiện), sắp theo tên."""
        counts: dict[str, int] = {}
        for run in self.runs:
            counts[run.data_origin] = counts.get(run.data_origin, 0) + 1
        return dict(sorted(counts.items()))


def claims_assessment(origin_counts: Mapping[str, int]) -> tuple[bool, str | None]:
    """``(claims_allowed, lý do)`` theo DANH SÁCH CHO PHÉP: chỉ khi có ít nhất một run và MỌI run đều ``lab`` thì
    mới được dùng kết quả để kết luận về hiệu quả; mọi trường hợp khác (có synthetic, rỗng, nguồn lạ) đều là
    ``False`` kèm lý do tiếng Việt. (Không dùng danh sách chặn: nguồn lạ không được lọt qua.)"""
    lab_runs = sum(count for origin, count in origin_counts.items() if origin == "lab")
    total_runs = sum(origin_counts.values())
    if total_runs > 0 and lab_runs == total_runs:
        return True, None
    if origin_counts.get("synthetic", 0) > 0:
        return False, ("Có dữ liệu tổng hợp (synthetic): đó không phải PCAP lab thật, nên kết quả chỉ để kiểm "
                       "tra công cụ và không được dùng để kết luận về hiệu quả của thuật toán.")
    if total_runs == 0:
        return False, "Không có run nào được ghi nhận nên không có cơ sở để kết luận về hiệu quả của thuật toán."
    return False, ("Có nguồn dữ liệu không phải 'lab' (không thuộc danh sách được phép): kết quả không được dùng "
                   "để kết luận về hiệu quả của thuật toán.")


# --------------------------------------------------------------------------
# Kiểm tra từng phần của manifest
# --------------------------------------------------------------------------
def _is_int(value: Any) -> bool:
    """Số nguyên thật (``True``/``False`` trong Python cũng là ``int`` nên phải loại riêng)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _check_keys(item: Any, where: str, required: Sequence[str], optional: Sequence[str] = ()) -> dict[str, Any]:
    """``item`` phải là đối tượng JSON có đủ khóa bắt buộc và không có khóa lạ."""
    if not isinstance(item, dict):
        raise ManifestError(f"{where} phải là một đối tượng JSON.")
    missing = [key for key in required if key not in item]
    if missing:
        raise ManifestError(f"{where} thiếu khóa: {', '.join(missing)}.")
    unknown = sorted(set(item) - set(required) - set(optional))
    if unknown:
        raise ManifestError(f"{where} có khóa không hợp lệ: {', '.join(unknown)}.")
    return item


def _safe_pcap_path(relative: Any, base_resolved: Path, where: str) -> Path:
    """Đổi đường dẫn tương đối trong manifest thành đường dẫn tuyệt đối, bảo đảm nằm TRONG ``base_resolved``."""
    if not isinstance(relative, str) or not relative.strip():
        raise ManifestError(f"{where}: 'pcap' phải là đường dẫn tương đối không rỗng.")
    if "\x00" in relative or "\\" in relative or ":" in relative:
        raise ManifestError(f"{where}: đường dẫn PCAP chỉ được dùng dấu '/', không chứa '\\', ':' hay ký tự rỗng "
                            f"(nhận {relative!r}).")
    if relative.startswith("/"):
        raise ManifestError(f"{where}: đường dẫn PCAP không được là đường dẫn tuyệt đối ({relative!r}).")
    if any(part in ("", ".", "..") for part in relative.split("/")):
        raise ManifestError(f"{where}: đường dẫn PCAP không được chứa '..', '.' hoặc đoạn rỗng ({relative!r}).")
    resolved = (base_resolved / relative).resolve()   # resolve đi theo symlink nên symlink thoát ra ngoài bị bắt
    if not resolved.is_relative_to(base_resolved):
        raise ManifestError(f"{where}: đường dẫn PCAP thoát ra ngoài thư mục gốc PCAP ({relative!r}).")
    return resolved


def _parse_scenario(item: Any, where: str) -> Scenario:
    item = _check_keys(item, f"{where}: scenario", ("kind", "ports", "rate_pps", "port_state"))
    kind, ports, rate, state = item["kind"], item["ports"], item["rate_pps"], item["port_state"]
    if kind not in SCENARIO_KINDS:
        raise ManifestError(f"{where}: scenario.kind phải là một trong {SCENARIO_KINDS}, nhận {kind!r}.")
    if ports is not None and not (_is_int(ports) and ports >= 1):
        raise ManifestError(f"{where}: scenario.ports phải là số nguyên >= 1 hoặc null, nhận {ports!r}.")
    if rate is not None and not (isinstance(rate, (int, float)) and not isinstance(rate, bool)
                                 and math.isfinite(rate) and rate > 0):
        raise ManifestError(f"{where}: scenario.rate_pps phải là số > 0 hoặc null, nhận {rate!r}.")
    if state is not None and state not in PORT_STATES:
        raise ManifestError(f"{where}: scenario.port_state phải là một trong {PORT_STATES} hoặc null, nhận {state!r}.")
    return Scenario(kind, ports, rate, state)


def _parse_label(item: Any, run_id: str, where: str) -> GroundTruth:
    item = _check_keys(item, where, ("src", "dst", "label", "start_ns", "end_ns", "evidence"), ("scan_start_ns",))
    addresses = []
    for key in ("src", "dst"):
        text = item[key]
        try:
            valid = isinstance(text, str) and str(ipaddress.IPv4Address(text)) == text
        except ValueError:
            valid = False
        if not valid:
            raise ManifestError(f"{where}: '{key}' phải là địa chỉ IPv4 dạng chuẩn (ví dụ 10.0.0.5), nhận {text!r}.")
        addresses.append(text)
    label = item["label"]
    if label not in LABEL_VALUES:
        raise ManifestError(f"{where}: label phải là một trong {LABEL_VALUES} (viết thường), nhận {label!r}.")
    start, end, scan_start = item["start_ns"], item["end_ns"], item.get("scan_start_ns")
    if not (_is_int(start) and _is_int(end) and start >= 0 and end >= 0):
        raise ManifestError(f"{where}: start_ns và end_ns phải là số nguyên ns >= 0.")
    if start >= end:
        raise ManifestError(f"{where}: start_ns phải nhỏ hơn end_ns.")
    if scan_start is not None:
        if label != "scan":
            raise ManifestError(f"{where}: chỉ nhãn scan mới được có scan_start_ns.")
        if not (_is_int(scan_start) and start <= scan_start < end):
            raise ManifestError(f"{where}: scan_start_ns phải là số nguyên nằm trong [start_ns, end_ns).")
    evidence = item["evidence"]
    if not isinstance(evidence, list) or not all(isinstance(entry, str) and entry.strip() for entry in evidence):
        raise ManifestError(f"{where}: evidence phải là danh sách chuỗi không rỗng.")
    if label != "unknown" and not evidence:
        raise ManifestError(f"{where}: nhãn {label} bắt buộc có evidence (bằng chứng độc lập, không rỗng).")
    return GroundTruth(run_id, (addresses[0], addresses[1]), start, end, Label(label), scan_start, tuple(evidence))


def _parse_run(item: Any, index: int, base_resolved: Path, verify_files: bool) -> ManifestRun:
    where = f"runs[{index}]"
    item = _check_keys(item, where, ("run_id", "pcap", "sha256", "data_origin", "collected_at", "scenario", "labels"))
    try:
        run_id = validate_run_id(item["run_id"])
    except ExperimentError as exc:
        raise ManifestError(f"{where}: run_id không hợp lệ: {exc}") from None
    where = f"Run '{run_id}'"
    origin = item["data_origin"]
    if origin == "public":
        raise ManifestError(f"{where}: data_origin 'public' bị từ chối: PCAP công khai không có nhãn độc lập "
                            "nên không dùng để tìm tham số hay đánh giá.")
    if origin not in DATA_ORIGINS:
        raise ManifestError(f"{where}: data_origin phải là một trong {DATA_ORIGINS}, nhận {origin!r}.")
    sha = item["sha256"]
    if not isinstance(sha, str) or not _SHA256_PATTERN.match(sha):
        raise ManifestError(f"{where}: sha256 phải gồm đúng 64 ký tự hex thường.")
    collected = parse_utc_text(item["collected_at"], f"{where}: collected_at")
    scenario = _parse_scenario(item["scenario"], where)
    pcap_path = _safe_pcap_path(item["pcap"], base_resolved, where)

    labels = item["labels"]
    if not isinstance(labels, list) or not labels:
        raise ManifestError(f"{where}: labels phải là danh sách có ít nhất một nhãn.")
    truths: list[GroundTruth] = []
    seen_pairs: set[tuple[str, str]] = set()
    for position, label_item in enumerate(labels):
        truth = _parse_label(label_item, run_id, f"{where}, labels[{position}]")
        if truth.pair in seen_pairs:
            raise ManifestError(f"{where}, labels[{position}]: cặp {truth.pair[0]} -> {truth.pair[1]} có hai nhãn.")
        seen_pairs.add(truth.pair)
        truths.append(truth)
    has_scan = any(truth.label is Label.SCAN for truth in truths)
    if scenario.kind == "normal" and has_scan:
        raise ManifestError(f"{where}: kịch bản 'normal' nhưng có nhãn scan; sửa scenario.kind hoặc nhãn.")
    if scenario.kind == "scan" and not has_scan:
        raise ManifestError(f"{where}: kịch bản 'scan' nhưng không có nhãn scan nào.")

    if verify_files:
        if not pcap_path.is_file():
            raise ManifestError(f"{where}: không tìm thấy tệp PCAP '{item['pcap']}' trong thư mục gốc PCAP.")
        actual = sha256_hex(read_limited(pcap_path, MAX_PCAP_BYTES, f"PCAP của {where}"))
        if actual != sha:
            raise ManifestError(f"{where}: sha256 trong manifest ({sha}) không khớp tệp PCAP ({actual}).")
    return ManifestRun(run_id, item["pcap"], pcap_path, sha, origin, item["collected_at"], collected, scenario,
                       tuple(truths))


def load_manifest(path: Path | str, base_dir: Path | str | None = None, *, verify_files: bool = True) -> Manifest:
    """Đọc và kiểm tra chặt manifest; mọi vi phạm báo ``ManifestError`` bằng tiếng Việt.

    ``base_dir``: thư mục gốc của các đường dẫn PCAP (mặc định: thư mục chứa manifest).
    ``verify_files=False`` bỏ bước kiểm tra tệp PCAP tồn tại và sha256 (dùng khi chỉ cần đọc danh sách run,
    ví dụ đối chiếu rò rỉ dữ liệu); cú pháp đường dẫn vẫn được kiểm tra.
    """
    path = Path(path)
    raw = read_limited(path, MAX_MANIFEST_BYTES, "manifest")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ManifestError(f"Manifest '{path}' không phải UTF-8.") from None
    document = parse_json_strict(text, f"Manifest '{path}'")
    document = _check_keys(document, "Manifest", ("schema", "set_name", "created_at", "label_source", "runs"))
    if document["schema"] != MANIFEST_SCHEMA:
        raise ManifestError(f"Manifest có schema {document['schema']!r}, cần {MANIFEST_SCHEMA!r}.")
    set_name = document["set_name"]
    if set_name not in SET_NAMES:
        raise ManifestError(f"set_name phải là 'dev' hoặc 'test', nhận {set_name!r}.")
    parse_utc_text(document["created_at"], "created_at")
    label_source = document["label_source"]
    if not isinstance(label_source, str) or not label_source.strip():
        raise ManifestError("label_source phải mô tả nguồn nhãn độc lập (kịch bản + log), không được rỗng.")
    items = document["runs"]
    if not isinstance(items, list) or not items:
        raise ManifestError("runs phải là danh sách có ít nhất một run.")

    base = Path(base_dir) if base_dir is not None else path.parent
    base_resolved = base.resolve()
    runs: list[ManifestRun] = []
    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    for index, item in enumerate(items):
        run = _parse_run(item, index, base_resolved, verify_files)
        if run.run_id in seen_ids:
            raise ManifestError(f"run_id '{run.run_id}' bị trùng trong manifest.")
        if run.sha256 in seen_hashes:
            raise ManifestError(f"Run '{run.run_id}' dùng cùng PCAP (sha256) với một run khác.")
        seen_ids.add(run.run_id)
        seen_hashes.add(run.sha256)
        runs.append(run)
    return Manifest(set_name, label_source.strip(), document["created_at"], tuple(runs), sha256_hex(raw),
                    base_resolved, path)


def read_pcap_bytes(run: ManifestRun) -> bytes:
    """Đọc byte PCAP của ``run`` (giới hạn kích thước của lõi) và XÁC MINH sha256 khớp manifest.

    Băm đúng các byte sẽ đem phân tích, nên tệp bị đổi sau lúc ``load_manifest`` vẫn bị phát hiện.
    """
    data = read_limited(run.pcap_path, MAX_PCAP_BYTES, f"PCAP của run '{run.run_id}'")
    actual = sha256_hex(data)
    if actual != run.sha256:
        raise ManifestError(f"Run '{run.run_id}': sha256 của PCAP ({actual}) không khớp manifest ({run.sha256}).")
    return data


# --------------------------------------------------------------------------
# Cảnh báo "nhãn cửa sổ"
# --------------------------------------------------------------------------
def syn_time_ranges(attempts: Sequence[Any]) -> dict[tuple[str, str], tuple[int, int]]:
    """``{cặp: (thời điểm SYN đầu, thời điểm SYN cuối)}`` từ các attempt THÔ của ``read_pcap`` (chưa loại lặp)."""
    ranges: dict[tuple[str, str], tuple[int, int]] = {}
    for attempt in attempts:
        first, last = ranges.get(attempt.pair, (attempt.timestamp_ns, attempt.timestamp_ns))
        ranges[attempt.pair] = (min(first, attempt.timestamp_ns), max(last, attempt.timestamp_ns))
    return ranges


def check_label_windows(run: ManifestRun, syn_ranges: Mapping[tuple[str, str], tuple[int, int]],
                        capture_end_ns: int | None, max_timeout_ns: int) -> list[str]:
    """Trả danh sách CẢNH BÁO (không ném lỗi) về cửa sổ nhãn của ``run``; rỗng nghĩa là không thấy vấn đề.

    ``syn_ranges``: kết quả ``syn_time_ranges``; ``capture_end_ns``: thời điểm gói cuối của capture;
    ``max_timeout_ns``: timeout TRW lớn nhất cần xét (trong lưới, hoặc timeout đã khóa).

    Cảnh báo khi (bỏ qua nhãn ``unknown``):
      * ``end_ns <= min(SYN cuối + max_timeout, cuối capture)``: cảnh báo muộn nhất có thể (TRW cảnh báo đúng tại
        SYN + timeout) có thể rơi ngoài cửa sổ [start_ns, end_ns) (cuối mở) và bị coi như không cảnh báo;
        với nhãn normal điều này che mất FP;
      * SYN đầu của cặp sớm hơn ``start_ns``: cảnh báo sớm nằm ngoài cửa sổ;
      * nhãn scan nhưng cặp không có SYN nào: đơn vị này chắc chắn là FN (detector không thấy cặp đó).
    """
    warnings: list[str] = []
    for truth in run.ground_truths:
        if truth.label is Label.UNKNOWN:
            continue
        where = f"Run '{run.run_id}', cặp {truth.pair[0]} -> {truth.pair[1]} (nhãn {truth.label.value})"
        span = syn_ranges.get(truth.pair)
        if span is None:
            if truth.label is Label.SCAN:
                warnings.append(f"{where}: không có gói SYN nào trong PCAP nên chắc chắn bị tính là FN.")
            continue
        first_syn, last_syn = span
        latest = last_syn + max_timeout_ns
        if capture_end_ns is not None:
            latest = min(latest, capture_end_ns)
        if truth.end_ns <= latest:
            warnings.append(f"{where}: end_ns={truth.end_ns} không lớn hơn thời điểm cảnh báo muộn nhất có thể "
                            f"({latest} = min(SYN cuối + timeout TRW lớn nhất, cuối capture)); cảnh báo muộn có "
                            "thể rơi ngoài cửa sổ nhãn.")
        if first_syn < truth.start_ns:
            warnings.append(f"{where}: SYN đầu tiên ({first_syn}) sớm hơn start_ns={truth.start_ns}; cảnh báo "
                            "sớm có thể rơi ngoài cửa sổ nhãn.")
    return warnings
