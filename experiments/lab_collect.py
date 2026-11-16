"""Gom log phiên + PCAP lab thành manifest nháp có nhãn (script nghiên cứu, KHÔNG phải CLI).

Cách dùng: chạy ``python experiments/lab_collect.py`` (không đọc tham số dòng lệnh). Mọi lựa chọn nằm ở các hằng số
``DEFAULT_*`` đầu tệp. Script chỉ ĐỌC dữ liệu đã chép về Windows, KHÔNG chạy nmap/tcpdump, KHÔNG gửi gói tin nào
và KHÔNG chạy detector.

Dữ liệu đầu vào (mỗi phiên do ``experiments/lab/scanner_session.sh`` và ``target_capture.sh`` tạo ra, người dùng
chép về bằng scp)::

    data/raw/lab/sessions/<run_id>/scanner.json   (portscan-session-1, side "scanner")
    data/raw/lab/sessions/<run_id>/target.json    (portscan-session-1, side "target")
    data/raw/lab/sessions/<run_id>/command.log    (stdout/stderr của lệnh kịch bản)
    data/raw/lab/<set>/<run_id>.pcap              (PCAP bắt trên ps-target)

Đầu ra (không ghi đè, không để dở dang)::

    data/labels/<set>_manifest.json               (portscan-manifest-1, dùng cho bước khóa tham số và đánh giá cuối)
    data/labels/<set>_collect_report.json         (run đạt, run bị loại + lý do, cảnh báo, số run theo kịch bản)

NHÃN ĐỘC LẬP VỚI DETECTOR: mỗi run chỉ có MỘT nhãn cho cặp 192.168.56.10 -> 192.168.56.20, lấy từ ``kind`` của kịch bản
(do người chạy chọn lúc thu) và log phiên. Mô-đun này cố ý KHÔNG import detector hay ``analyze_pcap`` (test kiểm
tra bằng cách đọc mã nguồn). Parser PCAP chỉ được dùng để LOẠI run hỏng (ví dụ số SYN ít hơn số cổng của kịch bản),
không bao giờ để quyết định nhãn.

Cửa sổ nhãn: ``start_ns`` = gói đầu tiên của PCAP (hoặc ``scan_start_ns`` nếu sớm hơn), ``end_ns`` = gói cuối + 1 ns,
tức phủ hết capture để cảnh báo muộn của TRW (SYN cuối + timeout) không rơi ngoài cửa sổ.

Mốc scan_start/scan_end của scanner được kiểm tra với khoảng capture trong target.json (capture_start/capture_stop,
cho phép lệch 0,05 giây) chứ không với mốc gói đầu/cuối: nmap có thể bắt đầu trước gói đầu tiên vài chục mili-giây và
kết thúc sau gói cuối (chờ cổng lọc) mà run vẫn hoàn toàn hợp lệ.

Dữ liệu ghi ra mang ``data_origin = "lab"`` vì đó là thiết kế của công cụ thu thật; người dùng PHẢI tự xác nhận dữ liệu
đã thu đúng quy trình (PHAM_VI.txt) trước khi dùng. Mô-đun này không tự xác nhận điều đó.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from typing import Any, Mapping

_EXPERIMENTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EXPERIMENTS_DIR.parent
if str(_EXPERIMENTS_DIR) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENTS_DIR))

_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True      # import anh em không được để lại experiments/__pycache__
try:
    import lab_manifest
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode

from lab_manifest import (
    MANIFEST_SCHEMA, MAX_PCAP_BYTES, SECOND_NS, ExperimentError, ManifestError, check_label_windows,
    configure_output_encoding, json_text, load_manifest, parse_json_strict, read_limited, sha256_hex,
    syn_time_ranges, utc_text, validate_run_id,
)
from portscan_lab.models import InputError
from portscan_lab.pcap import read_pcap

# --------------------------------------------------------------------------
# Hằng số cấu hình (sửa ở đây, không có dòng lệnh)
# --------------------------------------------------------------------------
# Tập đang gom: "dev" hoặc "test". Tập dev đã gom xong và tham số đã được khóa trên đó, nên giá trị hiện tại là "test"
# (dành cho đánh giá cuối). Muốn gom lại dev thì phải tự đổi hằng số này; lưu ý công cụ không ghi đè, nên sẽ không thay được
# dev_manifest.json / dev_collect_report.json đã có.
DEFAULT_SET_NAME = "test"
DEFAULT_SESSIONS_DIR = _REPO_ROOT / "data" / "raw" / "lab" / "sessions"
DEFAULT_PCAP_BASE_DIR = _REPO_ROOT / "data" / "raw" / "lab"         # PCAP ở <base>/<set>/<run_id>.pcap
DEFAULT_LABELS_DIR = _REPO_ROOT / "data" / "labels"

SESSION_SCHEMA = "portscan-session-1"
REPORT_SCHEMA = "portscan-collect-report-1"
LAB_SRC_IP = "192.168.56.10"            # ps-scanner (nguồn duy nhất được phép)
LAB_DST_IP = "192.168.56.20"            # ps-target (đích duy nhất được phép)
LAB_IFACE = "eth1"
CLOCK_SKEW_MAX_NS = 50_000_000          # 0,05 giây: ngưỡng độ lệch chrony và dung sai mốc thời gian
MAX_TRW_TIMEOUT_NS = 3 * SECOND_NS      # timeout TRW lớn nhất của lưới tham số (để cảnh báo cửa sổ nhãn)
MIN_QUIET_TAIL_S = 4                    # phải lớn hơn timeout TRW lớn nhất (3 giây)
MAX_SESSION_JSON_BYTES = 64 * 1024
MAX_COMMAND_LOG_BYTES = 16 * 1024 * 1024
DATA_ORIGIN = "lab"

# Khóa BẮT BUỘC của hai tệp phiên (khóa lạ hoặc thiếu đều bị từ chối). Phải khớp với scanner_session.sh và
# target_capture.sh; test so sánh trực tiếp với JSON mà chế độ khô của hai script in ra.
SCANNER_KEYS = (
    "schema", "side", "run_id", "set_name", "scenario_name", "scenario", "command", "exit_code", "scan_start_ns",
    "scan_end_ns", "pre_roll_s", "quiet_tail_s", "src", "dst", "interface", "hostname", "chrony_offset_s",
    "chrony_system_time", "chrony_leap_status", "allow_clock_skew", "command_log_sha256", "tool_versions",
)
TARGET_KEYS = (
    "schema", "side", "run_id", "interface", "capture_start_ns", "capture_stop_ns", "tcpdump_version", "hostname",
    "chrony_offset_s", "chrony_system_time", "chrony_leap_status", "pcap_file", "pcap_sha256", "pcap_size_bytes",
)
SCENARIO_KEYS = ("kind", "ports", "rate_pps", "port_state")
TOOL_VERSION_KEYS = ("nmap", "curl")

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^(?P<set>dev|test)_(?P<scenario>.+)_(?P<letter>[a-z])$")

LABEL_SOURCE = (
    "Nhãn lấy từ kịch bản và log phiên do người chạy ghi lại (scanner.json, target.json, command.log do "
    "scanner_session.sh/target_capture.sh sinh ra), KHÔNG lấy từ output của detector. Mỗi run chỉ có nhãn cho cặp "
    "192.168.56.10 -> 192.168.56.20. Cặp nguồn nhiễu như 192.168.56.1 chỉ là UDP SSDP, không có SYN nên không có nhãn."
)


class CollectError(ExperimentError):
    """Lỗi khi gom dữ liệu phiên (thiếu thư mục, không ghi được, tệp đã tồn tại...); thông báo tiếng Việt."""


class NoValidRunsError(CollectError):
    """Không có run nào đạt: KHÔNG được ghi manifest rỗng. ``report`` chứa lý do loại từng run."""

    def __init__(self, message: str, report: "CollectReport") -> None:
        super().__init__(message)
        self.report = report


class _RunExcluded(Exception):
    """Nội bộ: một run bị loại với lý do tiếng Việt (không phải lỗi của cả quá trình gom)."""


# --------------------------------------------------------------------------
# Danh mục kịch bản (lặp lại quy tắc của experiments/lab/scenarios.sh; test khóa không cho hai bên lệch nhau)
# --------------------------------------------------------------------------
SCAN_STATES = ("closed", "mixed", "filtered")
SCAN_PORT_COUNTS = (8, 32, 128)
SCAN_RATES = (0.5, 5, 50)
# Kịch bản bình thường (6 kịch bản): tên -> (ports, rate_pps, port_state, tập cổng đích). rate_pps chỉ là ƯỚC TÍNH.
# Hai ca normal-multi-* là ca bình thường KHÓ: một client hợp lệ dùng 12 dịch vụ đang mở (22, 80, 8080, 8081-8089),
# mỗi cổng đúng một lần; nhãn normal chỉ vì ý định của kịch bản, không theo kết quả detector.
MULTI_OPEN_PORTS = frozenset({22, 80, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089})
NORMAL_SCENARIOS = {
    "normal-web": (2, 2, "open", frozenset({80, 8080})),
    "normal-services": (3, 1, "open", frozenset({22, 80, 8080})),
    "normal-burst": (2, 20, "open", frozenset({80, 8080})),
    "normal-retry-closed": (2, 1, "mixed", frozenset({80, 20000})),
    "normal-multi-slow": (12, 1, "open", MULTI_OPEN_PORTS),
    "normal-multi-fast": (12, 12, "open", MULTI_OPEN_PORTS),
}
OPEN_PORTS = (22, 80, 8080)
FILTERED_FIRST = 9000           # cổng lọc: 9000-9199
CLOSED_FIRST = 20000            # cổng đóng: 20000-20127


@dataclass(frozen=True)
class ScenarioSpec:
    """Một kịch bản trong danh mục: tên + bốn trường ``scenario`` của manifest + tập cổng đích mà kịch bản được chạm tới."""

    name: str
    kind: str
    ports: int
    rate_pps: int | float
    port_state: str
    port_set: frozenset[int] = frozenset()

    def scenario_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "ports": self.ports, "rate_pps": self.rate_pps, "port_state": self.port_state}


def scan_port_set(state: str, count: int) -> frozenset[int]:
    """Tập cổng của kịch bản quét theo quy tắc của scenarios.sh: closed từ 20000, filtered từ 9000,
    mixed = 3 cổng mở + ceil((N-3)/2) cổng đóng + phần còn lại là cổng lọc."""
    if state == "closed":
        return frozenset(range(CLOSED_FIRST, CLOSED_FIRST + count))
    if state == "filtered":
        return frozenset(range(FILTERED_FIRST, FILTERED_FIRST + count))
    rest = count - len(OPEN_PORTS)
    closed = (rest + 1) // 2
    return (frozenset(OPEN_PORTS) | frozenset(range(CLOSED_FIRST, CLOSED_FIRST + closed))
            | frozenset(range(FILTERED_FIRST, FILTERED_FIRST + rest - closed)))


def scenario_catalog() -> dict[str, ScenarioSpec]:
    """Danh mục đầy đủ (27 kịch bản quét + 6 kịch bản bình thường = 33 kịch bản) theo tên."""
    catalog: dict[str, ScenarioSpec] = {}
    for state in SCAN_STATES:
        for count in SCAN_PORT_COUNTS:
            for rate in SCAN_RATES:
                name = f"scan-{state}-{count}p-{rate:g}pps"
                catalog[name] = ScenarioSpec(name, "scan", count, rate, state, scan_port_set(state, count))
    for name, (ports, rate, state, port_set) in NORMAL_SCENARIOS.items():
        catalog[name] = ScenarioSpec(name, "normal", ports, rate, state, port_set)
    return catalog


# --------------------------------------------------------------------------
# Báo cáo
# --------------------------------------------------------------------------
@dataclass
class CollectReport:
    """Kết quả gom: run đạt, run bị loại (kèm lý do), cảnh báo và số run theo kịch bản."""

    set_name: str
    created_at: str
    accepted: list[dict[str, str]] = field(default_factory=list)       # {"run_id", "scenario_name", "kind"}
    excluded: list[dict[str, str]] = field(default_factory=list)       # {"run_id", "reason"}
    warnings: list[str] = field(default_factory=list)
    runs_by_scenario: dict[str, int] = field(default_factory=dict)
    missing_scenarios: list[str] = field(default_factory=list)
    ignored_other_set: list[str] = field(default_factory=list)
    manifest_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "set_name": self.set_name,
            "created_at": self.created_at,
            "manifest_sha256": self.manifest_sha256,
            "accepted": self.accepted,
            "excluded": self.excluded,
            "warnings": self.warnings,
            "runs_by_scenario": self.runs_by_scenario,
            "missing_scenarios": self.missing_scenarios,
            "ignored_other_set": self.ignored_other_set,
        }


# --------------------------------------------------------------------------
# Đọc và kiểm tra tệp phiên
# --------------------------------------------------------------------------
def ns_to_utc_text(ns: int) -> str:
    """Giờ UTC dễ đọc có phần lẻ nano-giây, ví dụ ``2026-11-01T07:30:01.123456789Z``."""
    seconds, fraction = divmod(ns, SECOND_NS)
    moment = datetime.fromtimestamp(seconds, timezone.utc)
    return f"{moment.strftime('%Y-%m-%dT%H:%M:%S')}.{fraction:09d}Z"


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _expect_keys(item: Any, where: str, keys: tuple[str, ...]) -> dict[str, Any]:
    """``item`` phải là đối tượng JSON có ĐÚNG các khóa trong ``keys`` (không thiếu, không thừa)."""
    if not isinstance(item, dict):
        raise _RunExcluded(f"{where} phải là một đối tượng JSON.")
    missing = [key for key in keys if key not in item]
    if missing:
        raise _RunExcluded(f"{where} thiếu khóa: {', '.join(missing)}.")
    unknown = sorted(set(item) - set(keys))
    if unknown:
        raise _RunExcluded(f"{where} có khóa không hợp lệ: {', '.join(unknown)}.")
    return item


def _expect_int(item: Mapping[str, Any], key: str, where: str, minimum: int = 0) -> int:
    value = item[key]
    if not _is_int(value) or value < minimum:
        raise _RunExcluded(f"{where}: '{key}' phải là số nguyên >= {minimum} (số nguyên ns, không phải số thực), nhận {value!r}.")
    return value


def _expect_str(item: Mapping[str, Any], key: str, where: str, *, non_empty: bool = True) -> str:
    value = item[key]
    if not isinstance(value, str) or (non_empty and not value.strip()):
        raise _RunExcluded(f"{where}: '{key}' phải là chuỗi{' không rỗng' if non_empty else ''}, nhận {value!r}.")
    return value


def _expect_sha(item: Mapping[str, Any], key: str, where: str) -> str:
    value = item[key]
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise _RunExcluded(f"{where}: '{key}' phải gồm đúng 64 ký tự hex thường.")
    return value


def _expect_chrony(item: Mapping[str, Any], where: str) -> None:
    offset = item["chrony_offset_s"]
    if offset is not None and not (isinstance(offset, (int, float)) and not isinstance(offset, bool)
                                   and math.isfinite(offset)):
        raise _RunExcluded(f"{where}: 'chrony_offset_s' phải là số hữu hạn hoặc null, nhận {offset!r}.")
    _expect_str(item, "chrony_system_time", where, non_empty=False)
    _expect_str(item, "chrony_leap_status", where, non_empty=False)


def _load_session_json(path: Path, what: str, keys: tuple[str, ...], side: str) -> dict[str, Any]:
    """Đọc có giới hạn kích thước + JSON chặt + đúng bộ khóa + đúng schema/side."""
    try:
        raw = read_limited(path, MAX_SESSION_JSON_BYTES, what, CollectError)
        text = raw.decode("utf-8")
        document = parse_json_strict(text, what, CollectError)
    except UnicodeDecodeError:
        raise _RunExcluded(f"{what} không phải UTF-8.") from None
    except CollectError as exc:
        raise _RunExcluded(str(exc)) from None
    document = _expect_keys(document, what, keys)
    if document["schema"] != SESSION_SCHEMA:
        raise _RunExcluded(f"{what} có schema {document['schema']!r}, cần {SESSION_SCHEMA!r}.")
    if document["side"] != side:
        raise _RunExcluded(f"{what} có side {document['side']!r}, cần {side!r}.")
    return document


def _check_scanner(document: dict[str, Any], what: str) -> None:
    """Kiểm tra kiểu dữ liệu từng trường của scanner.json (ngoài bộ khóa)."""
    _expect_str(document, "run_id", what)
    _expect_str(document, "set_name", what)
    _expect_str(document, "scenario_name", what)
    _expect_keys(document["scenario"], f"{what}: scenario", SCENARIO_KEYS)
    _expect_str(document, "command", what)
    _expect_int(document, "exit_code", what, minimum=-1000)
    start = _expect_int(document, "scan_start_ns", what)
    end = _expect_int(document, "scan_end_ns", what)
    if start >= end:
        raise _RunExcluded(f"{what}: scan_start_ns phải nhỏ hơn scan_end_ns.")
    _expect_int(document, "pre_roll_s", what)
    _expect_int(document, "quiet_tail_s", what)
    for key in ("src", "dst", "interface", "hostname"):
        _expect_str(document, key, what)
    _expect_chrony(document, what)
    if not isinstance(document["allow_clock_skew"], bool):
        raise _RunExcluded(f"{what}: 'allow_clock_skew' phải là true/false.")
    _expect_sha(document, "command_log_sha256", what)
    versions = _expect_keys(document["tool_versions"], f"{what}: tool_versions", TOOL_VERSION_KEYS)
    for key in TOOL_VERSION_KEYS:
        _expect_str(versions, key, f"{what}: tool_versions", non_empty=False)


def _check_target(document: dict[str, Any], what: str) -> None:
    """Kiểm tra kiểu dữ liệu từng trường của target.json (ngoài bộ khóa)."""
    _expect_str(document, "run_id", what)
    _expect_str(document, "interface", what)
    start = _expect_int(document, "capture_start_ns", what)
    stop = _expect_int(document, "capture_stop_ns", what)
    if start >= stop:
        raise _RunExcluded(f"{what}: capture_start_ns phải nhỏ hơn capture_stop_ns.")
    _expect_str(document, "tcpdump_version", what, non_empty=False)
    _expect_str(document, "hostname", what)
    _expect_chrony(document, what)
    _expect_str(document, "pcap_file", what)
    _expect_sha(document, "pcap_sha256", what)
    _expect_int(document, "pcap_size_bytes", what)


def _chrony_problem(side: str, document: Mapping[str, Any]) -> str | None:
    """Lý do loại nếu đồng hồ của ``side`` lệch > 0,05 giây hoặc Leap status khác Normal; ngược lại ``None``."""
    offset = document["chrony_offset_s"]
    if offset is None:
        return f"không đọc được độ lệch chrony của {side}"
    if round(abs(offset) * SECOND_NS) > CLOCK_SKEW_MAX_NS:
        return f"độ lệch chrony của {side} là {abs(offset):.9f} giây, lớn hơn 0,05 giây"
    if document["chrony_leap_status"] != "Normal":
        return f"Leap status của {side} là {document['chrony_leap_status']!r}, không phải Normal"
    return None


# --------------------------------------------------------------------------
# Xử lý một phiên
# --------------------------------------------------------------------------
def _ranges_covered(inner_start: int, inner_end: int, outer_start: int, outer_end: int) -> bool:
    """``[inner_start, inner_end]`` nằm trong ``[outer_start, outer_end]`` mở rộng 0,05 giây mỗi đầu."""
    return inner_start >= outer_start - CLOCK_SKEW_MAX_NS and inner_end <= outer_end + CLOCK_SKEW_MAX_NS


def _evaluate_session(set_name: str, session_dir: Path, pcap_base_dir: Path,
                      catalog: Mapping[str, ScenarioSpec], now: datetime) -> tuple[dict[str, Any], list[str]]:
    """Kiểm tra một phiên và trả ``(mục runs[i] của manifest, cảnh báo)``; lỗi thì ném ``_RunExcluded``."""
    run_id = session_dir.name
    try:
        validate_run_id(run_id)
    except ExperimentError as exc:
        raise _RunExcluded(f"tên thư mục phiên không phải run_id hợp lệ: {exc}") from None
    parts = _RUN_ID_RE.match(run_id)
    if parts is None or parts.group("set") != set_name:
        raise _RunExcluded(f"run_id không có dạng '{set_name}_<kịch bản>_<chữ cái a-z>'.")
    scenario_name = parts.group("scenario")

    pcap_path = pcap_base_dir / set_name / f"{run_id}.pcap"
    needed = {
        "scanner.json": session_dir / "scanner.json",
        "target.json": session_dir / "target.json",
        "command.log": session_dir / "command.log",
        f"{set_name}/{run_id}.pcap": pcap_path,
    }
    missing = [label for label, path in needed.items() if not path.is_file()]
    if missing:
        raise _RunExcluded(f"thiếu tệp: {', '.join(missing)}.")

    scanner = _load_session_json(needed["scanner.json"], f"{run_id}/scanner.json", SCANNER_KEYS, "scanner")
    target = _load_session_json(needed["target.json"], f"{run_id}/target.json", TARGET_KEYS, "target")
    _check_scanner(scanner, f"{run_id}/scanner.json")
    _check_target(target, f"{run_id}/target.json")

    # --- Khớp định danh giữa thư mục, hai tệp phiên và tên PCAP ---
    if scanner["run_id"] != run_id or target["run_id"] != run_id:
        raise _RunExcluded("run_id trong scanner.json/target.json không khớp tên thư mục phiên.")
    if scanner["set_name"] != set_name:
        raise _RunExcluded(f"scanner.json ghi set_name={scanner['set_name']!r}, không phải {set_name!r}.")
    if target["pcap_file"] != f"{run_id}.pcap":
        raise _RunExcluded(f"target.json ghi pcap_file={target['pcap_file']!r}, không khớp {run_id}.pcap.")

    # --- Kịch bản phải có trong danh mục và khớp bốn trường ---
    spec = catalog.get(scenario_name)
    if spec is None:
        raise _RunExcluded(f"kịch bản '{scenario_name}' không có trong danh mục.")
    if scanner["scenario_name"] != scenario_name:
        raise _RunExcluded(f"scenario_name trong scanner.json ({scanner['scenario_name']!r}) không khớp run_id.")
    recorded = scanner["scenario"]
    expected = spec.scenario_dict()
    if (recorded["kind"], recorded["ports"], recorded["rate_pps"], recorded["port_state"]) != (
            expected["kind"], expected["ports"], expected["rate_pps"], expected["port_state"]):
        raise _RunExcluded(f"scenario trong scanner.json ({recorded}) khác danh mục ({expected}).")

    # --- Điều kiện loại cơ bản ---
    if scanner["exit_code"] != 0:
        raise _RunExcluded(f"lệnh kịch bản thoát với exit_code={scanner['exit_code']} (khác 0).")
    if scanner["src"] != LAB_SRC_IP or scanner["dst"] != LAB_DST_IP:
        raise _RunExcluded(f"nguồn/đích là {scanner['src']} -> {scanner['dst']}, chỉ chấp nhận {LAB_SRC_IP} -> {LAB_DST_IP}.")
    if scanner["interface"] != LAB_IFACE or target["interface"] != LAB_IFACE:
        raise _RunExcluded(f"card mạng phải là {LAB_IFACE} ở cả hai máy.")

    warnings: list[str] = []
    if scanner["allow_clock_skew"]:
        warnings.append(f"Run '{run_id}': scanner chạy với LAB_ALLOW_CLOCK_SKEW=1 nên lab_collect KHÔNG kiểm độ lệch chrony và Leap status của cả scanner lẫn target; nhãn có thể lệch thời gian.")
    else:
        problems = [problem for problem in (_chrony_problem("scanner", scanner), _chrony_problem("target", target))
                    if problem is not None]
        if problems:
            raise _RunExcluded("đồng hồ không đủ tin cậy: " + "; ".join(problems) + ".")
    if scanner["quiet_tail_s"] < MIN_QUIET_TAIL_S:
        warnings.append(f"Run '{run_id}': quiet_tail_s={scanner['quiet_tail_s']} không lớn hơn timeout TRW lớn nhất (3 giây); cảnh báo muộn có thể bị cắt.")

    # --- Băm tệp: command.log và PCAP phải đúng như log phiên đã ghi ---
    try:
        log_bytes = read_limited(needed["command.log"], MAX_COMMAND_LOG_BYTES, f"{run_id}/command.log", CollectError)
        pcap_bytes = read_limited(pcap_path, MAX_PCAP_BYTES, f"PCAP của {run_id}", CollectError)
    except CollectError as exc:
        raise _RunExcluded(str(exc)) from None
    log_sha = sha256_hex(log_bytes)
    if log_sha != scanner["command_log_sha256"]:
        raise _RunExcluded("sha256 của command.log không khớp scanner.json (tệp log bị sửa hoặc chép thiếu).")
    pcap_sha = sha256_hex(pcap_bytes)
    if pcap_sha != target["pcap_sha256"]:
        raise _RunExcluded(f"sha256 của PCAP ({pcap_sha}) không khớp target.json ({target['pcap_sha256']}).")
    if len(pcap_bytes) != target["pcap_size_bytes"]:
        raise _RunExcluded(f"kích thước PCAP ({len(pcap_bytes)}) không khớp target.json ({target['pcap_size_bytes']}).")

    # --- Kiểm tra chéo bằng parser: CHỈ để loại run hỏng, KHÔNG dùng để gán nhãn ---
    try:
        summary, attempts, _responses = read_pcap(pcap_bytes)
    except InputError as exc:
        raise _RunExcluded(f"PCAP không đọc được: {exc}") from None
    if summary.packet_count == 0 or summary.start_ns is None or summary.end_ns is None:
        raise _RunExcluded("PCAP không có gói nào.")
    cap_start, cap_stop = target["capture_start_ns"], target["capture_stop_ns"]
    if not _ranges_covered(summary.start_ns, summary.end_ns, cap_start, cap_stop):
        raise _RunExcluded("mốc gói trong PCAP nằm ngoài khoảng capture_start/capture_stop của target.json.")
    scan_start, scan_end = scanner["scan_start_ns"], scanner["scan_end_ns"]
    if not _ranges_covered(scan_start, scan_end, cap_start, cap_stop):
        raise _RunExcluded("scan_start_ns/scan_end_ns nằm ngoài khoảng capture của target (đồng hồ lệch hoặc capture dừng sớm).")

    if cap_stop < scan_end + MAX_TRW_TIMEOUT_NS + CLOCK_SKEW_MAX_NS:
        raise _RunExcluded("capture dừng quá sớm: capture_stop_ns phải >= scan_end_ns + 3 giây (timeout TRW lớn nhất) + 0,05 giây; "
                           "nếu không, TRW mất các thất bại có hạn chót sau cuối capture (thiệt riêng cho TRW, "
                           "làm so sánh giữa các thuật toán không công bằng).")

    pair = (LAB_SRC_IP, LAB_DST_IP)
    pair_syns = [attempt for attempt in attempts if attempt.pair == pair]
    syn_ports = {attempt.dst_port for attempt in pair_syns}          # cổng KHÁC NHAU, SYN gửi lại không được tính thêm
    if len(syn_ports) < spec.ports:
        raise _RunExcluded(f"PCAP chỉ có {len(syn_ports)} cổng đích khác nhau trong các SYN {LAB_SRC_IP} -> {LAB_DST_IP}, "
                           f"kịch bản '{scenario_name}' cần ít nhất {spec.ports} cổng.")
    stray_ports = sorted(syn_ports - spec.port_set)
    if stray_ports:
        raise _RunExcluded(f"PCAP có SYN tới cổng ngoài tập cổng của kịch bản '{scenario_name}': {stray_ports[:10]}.")
    # Phép kiểm QUYẾT ĐỊNH về đuôi capture: normalize_events phân biệt TIMEOUT với CENSORED bằng summary.end_ns = thời điểm
    # gói CUỐI CÙNG TRONG PCAP (không phải capture_stop_ns). Cổng lọc không có phản hồi; nếu không có gói nào (ví dụ gói ICMP
    # đánh dấu của scanner) sau SYN cuối ít nhất 3 giây + dung sai, mọi lần thử đó bị CENSORED và TRW mù hoàn toàn trong khi
    # SW/CUSUM không bị ảnh hưởng: so sánh thuật toán trở nên bất công.
    last_syn_ns = max(attempt.timestamp_ns for attempt in pair_syns)
    if summary.end_ns < last_syn_ns + MAX_TRW_TIMEOUT_NS + CLOCK_SKEW_MAX_NS:
        raise _RunExcluded("gói cuối cùng trong PCAP quá sớm: phải có gói (kể cả ICMP/ARP không phải TCP) muộn hơn SYN cuối "
                           f"ít nhất 3 giây (timeout TRW lớn nhất) + 0,05 giây; hiện chỉ muộn hơn "
                           f"{(summary.end_ns - last_syn_ns) / SECOND_NS:.6f} giây. Nếu không, các lần thử không có phản hồi bị "
                           "coi là CENSORED thay vì TIMEOUT và TRW mất hết thất bại (thiệt riêng cho TRW, so sánh thuật toán "
                           "không công bằng). scanner_session.sh gửi ping đánh dấu ở cuối quiet tail để tránh việc này.")
    other_pairs = sorted({attempt.pair for attempt in attempts} - {pair})
    if other_pairs:
        shown = ", ".join(f"{src}->{dst}" for src, dst in other_pairs[:5])
        warnings.append(f"Run '{run_id}': PCAP có SYN của cặp khác ({shown}); các cặp này không có nhãn.")
    counts = dict(summary.protocol_counts)
    if counts.get("udp", 0) or counts.get("arp", 0):
        warnings.append(f"Run '{run_id}': PCAP có {counts.get('udp', 0)} gói UDP và {counts.get('arp', 0)} gói ARP "
                        "(nhiễu nền, parser bỏ qua; chỉ để biết).")

    # --- Nhãn (độc lập với detector): chỉ từ kịch bản và log phiên ---
    start_ns = min(summary.start_ns, scan_start)
    end_ns = max(summary.end_ns, scan_start) + 1
    label: dict[str, Any] = {
        "src": LAB_SRC_IP, "dst": LAB_DST_IP, "label": spec.kind, "start_ns": start_ns, "end_ns": end_ns,
    }
    if spec.kind == "scan":
        label["scan_start_ns"] = scan_start
    label["evidence"] = [
        f"Lệnh chạy trên scanner (nguyên văn): {scanner['command']}",
        f"Mốc scan_start của scanner: {ns_to_utc_text(scan_start)} ({scan_start} ns)",
        f"Mốc scan_end của scanner: {ns_to_utc_text(scan_end)} ({scan_end} ns)",
        f"sha256 command.log: {log_sha}",
        f"sha256 PCAP: {pcap_sha}",
        f"Độ lệch chrony: scanner {_offset_text(scanner['chrony_offset_s'])}, target {_offset_text(target['chrony_offset_s'])}",
    ]
    entry: dict[str, Any] = {
        "run_id": run_id,
        "pcap": f"{set_name}/{run_id}.pcap",
        "sha256": pcap_sha,
        "data_origin": DATA_ORIGIN,
        "collected_at": utc_text(datetime.fromtimestamp(scan_start // SECOND_NS, timezone.utc)),
        "scenario": spec.scenario_dict(),
        "labels": [label],
    }

    # --- Xác minh bằng chính bộ kiểm của dự án, và lấy cảnh báo cửa sổ nhãn ---
    try:
        checked = _load_runs_with_project_checker(set_name, [entry], pcap_base_dir, now)
    except ManifestError as exc:
        raise _RunExcluded(f"manifest của riêng run này không đạt kiểm tra của dự án: {exc}") from None
    warnings.extend(check_label_windows(checked.runs[0], syn_time_ranges(attempts), summary.end_ns, MAX_TRW_TIMEOUT_NS))
    return entry, warnings


def _offset_text(offset: float | int | None) -> str:
    """Độ lệch chrony để đưa vào bằng chứng (giây, 9 chữ số thập phân) hoặc 'không đo được'."""
    return "không đo được" if offset is None else f"{abs(offset):.9f} giây"


def _manifest_document(set_name: str, runs: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    """Cấu trúc ``portscan-manifest-1`` từ danh sách run đã dựng."""
    return {
        "schema": MANIFEST_SCHEMA,
        "set_name": set_name,
        "created_at": utc_text(now),
        "label_source": LABEL_SOURCE,
        "runs": runs,
    }


def _load_runs_with_project_checker(set_name: str, runs: list[dict[str, Any]], pcap_base_dir: Path, now: datetime):
    """Ghi manifest tạm (trong thư mục tạm của hệ điều hành, tự xóa) rồi đọc lại bằng ``load_manifest`` có kiểm tệp."""
    with tempfile.TemporaryDirectory(prefix="lab_collect_") as temp_dir:
        temp_path = Path(temp_dir) / "check_manifest.json"
        temp_path.write_bytes(json_text(_manifest_document(set_name, runs, now)).encode("utf-8"))
        return load_manifest(temp_path, pcap_base_dir, verify_files=True)


# --------------------------------------------------------------------------
# Dựng manifest
# --------------------------------------------------------------------------
def _other_set_hashes(set_name: str, sessions_dir: Path) -> dict[str, str]:
    """``{sha256 PCAP: run_id}`` của các phiên thuộc tập KHÁC (đọc kiểu cố gắng, bỏ qua tệp hỏng) để bắt rò rỉ dev/test."""
    result: dict[str, str] = {}
    for child in sorted(sessions_dir.iterdir()):
        if not child.is_dir() or child.name.startswith(f"{set_name}_") or child.name.startswith("."):
            continue
        try:
            document = parse_json_strict(
                read_limited(child / "target.json", MAX_SESSION_JSON_BYTES, "target.json", CollectError).decode("utf-8"),
                "target.json", CollectError)
            sha = document.get("pcap_sha256") if isinstance(document, dict) else None
        except (CollectError, UnicodeDecodeError):
            continue
        if isinstance(sha, str) and _SHA256_RE.match(sha):
            result[sha] = child.name
    return result


def build_manifest(set_name: str, sessions_dir: Path | str, pcap_base_dir: Path | str, *,
                   now: datetime) -> tuple[dict[str, Any], CollectReport]:
    """Gom các phiên của tập ``set_name`` thành ``(manifest, báo cáo)``.

    ``now`` bắt buộc có múi giờ (dùng cho ``created_at``). Run không đạt điều kiện được đưa vào
    ``report.excluded`` kèm lý do (KHÔNG đoán nhãn). Không có run nào đạt thì ném ``NoValidRunsError``
    (không bao giờ trả manifest rỗng). Manifest trả về đã được ``load_manifest(..., verify_files=True)`` xác minh.
    """
    if set_name not in lab_manifest.SET_NAMES:
        raise CollectError(f"set_name phải là 'dev' hoặc 'test', nhận {set_name!r}.")
    sessions_dir, pcap_base_dir = Path(sessions_dir), Path(pcap_base_dir)
    if not sessions_dir.is_dir():
        raise CollectError(f"Không thấy thư mục phiên '{sessions_dir}'. Hãy chép các thư mục <run_id>/ từ Kali về đó.")
    catalog = scenario_catalog()
    report = CollectReport(set_name=set_name, created_at=utc_text(now))
    leak_hashes = _other_set_hashes(set_name, sessions_dir)

    runs: list[dict[str, Any]] = []
    seen_hashes: dict[str, str] = {}
    for child in sorted(sessions_dir.iterdir()):
        if child.name.startswith(".") or not child.is_dir():
            continue
        if not child.name.startswith(f"{set_name}_"):
            report.ignored_other_set.append(child.name)
            continue
        try:
            entry, run_warnings = _evaluate_session(set_name, child, pcap_base_dir, catalog, now)
            if entry["sha256"] in leak_hashes:
                raise _RunExcluded(f"PCAP trùng sha256 với run '{leak_hashes[entry['sha256']]}' của tập khác (rò rỉ dev/test).")
            if entry["sha256"] in seen_hashes:
                raise _RunExcluded(f"PCAP trùng sha256 với run '{seen_hashes[entry['sha256']]}' đã nhận trước đó.")
        except _RunExcluded as exc:
            report.excluded.append({"run_id": child.name, "reason": str(exc)})
            continue
        seen_hashes[entry["sha256"]] = entry["run_id"]
        runs.append(entry)
        report.warnings.extend(run_warnings)
        scenario_name = _RUN_ID_RE.match(entry["run_id"]).group("scenario")   # type: ignore[union-attr]
        report.accepted.append({"run_id": entry["run_id"], "scenario_name": scenario_name,
                                "kind": entry["scenario"]["kind"]})

    if not runs:
        raise NoValidRunsError("Không có run nào đạt điều kiện nên không ghi manifest (manifest rỗng bị cấm). "
                               "Xem lý do loại trong báo cáo.", report)

    manifest = _manifest_document(set_name, runs, now)
    _load_runs_with_project_checker(set_name, runs, pcap_base_dir, now)     # kiểm tra cả manifest, ném ManifestError nếu hỏng
    report.manifest_sha256 = sha256_hex(json_text(manifest).encode("utf-8"))

    for item in report.accepted:
        report.runs_by_scenario[item["scenario_name"]] = report.runs_by_scenario.get(item["scenario_name"], 0) + 1
    report.runs_by_scenario = dict(sorted(report.runs_by_scenario.items()))
    report.missing_scenarios = [name for name in catalog if name not in report.runs_by_scenario]
    kinds = {item["kind"] for item in report.accepted}
    for kind in ("scan", "normal"):
        if kind not in kinds:
            report.warnings.append(f"Chưa có run nào thuộc loại '{kind}'; bước khóa tham số và đánh giá cuối cần cả scan lẫn normal.")
    report.warnings.append(f"Mới có {len(report.runs_by_scenario)}/{len(catalog)} kịch bản trong danh mục (không bắt buộc đủ hết); "
                           "xem 'missing_scenarios' trong báo cáo để biết kịch bản còn thiếu.")
    return manifest, report


# --------------------------------------------------------------------------
# Ghi kết quả (không ghi đè, không để dở dang)
# --------------------------------------------------------------------------
def _link_no_overwrite(temp: Path, final: Path) -> None:
    """Đưa ``temp`` thành ``final`` mà KHÔNG ghi đè: ưu tiên ``os.link`` (lỗi nếu đích có sẵn), rồi bỏ ``temp``."""
    try:
        os.link(temp, final)
    except FileExistsError:
        raise CollectError(f"Tệp kết quả đã tồn tại, không ghi đè: {final}") from None
    except OSError:
        # Hệ tệp không hỗ trợ hard link: đổi tên (trên Windows cũng lỗi nếu đích có sẵn).
        if final.exists() or final.is_symlink():
            raise CollectError(f"Tệp kết quả đã tồn tại, không ghi đè: {final}") from None
        try:
            os.rename(temp, final)
        except OSError as exc:
            raise CollectError(f"Không ghi được '{final}': {exc.strerror or exc}") from None
        return
    temp.unlink()


def publish_outputs(set_name: str, manifest: dict[str, Any], report: CollectReport, labels_dir: Path | str,
                    pcap_base_dir: Path | str) -> tuple[Path, Path]:
    """Ghi ``<set>_manifest.json`` và ``<set>_collect_report.json`` vào ``labels_dir``.

    Từ chối nếu một trong hai tệp đã có. Cả hai được ghi ra tệp tạm trước, manifest tạm được đọc lại bằng
    ``load_manifest`` (kiểm tệp PCAP và sha256) rồi mới đưa vào tên cuối. Lỗi ở bất kỳ bước nào thì không để lại
    tệp tạm, và nếu tệp thứ hai thất bại thì tệp thứ nhất cũng được gỡ (hoặc cả hai cùng có, hoặc cả hai cùng không).
    """
    labels_dir, pcap_base_dir = Path(labels_dir), Path(pcap_base_dir)
    manifest_final = labels_dir / f"{set_name}_manifest.json"
    report_final = labels_dir / f"{set_name}_collect_report.json"
    for final in (manifest_final, report_final):
        if final.exists() or final.is_symlink():
            raise CollectError(f"Tệp kết quả đã tồn tại, không ghi đè: {final}")
    if not manifest.get("runs"):
        raise CollectError("Manifest không có run nào; từ chối ghi manifest rỗng.")
    labels_dir.mkdir(parents=True, exist_ok=True)

    token = secrets.token_hex(6)
    manifest_temp = labels_dir / f".tmp-{token}-{manifest_final.name}"
    report_temp = labels_dir / f".tmp-{token}-{report_final.name}"
    manifest_bytes = json_text(manifest).encode("utf-8")
    manifest_published = False
    try:
        manifest_temp.write_bytes(manifest_bytes)
        report.manifest_sha256 = sha256_hex(manifest_bytes)
        report_temp.write_bytes(json_text(report.as_dict()).encode("utf-8"))
        load_manifest(manifest_temp, pcap_base_dir, verify_files=True)
        _link_no_overwrite(manifest_temp, manifest_final)
        manifest_published = True
        _link_no_overwrite(report_temp, report_final)
    except BaseException:
        if manifest_published:
            manifest_final.unlink(missing_ok=True)
        raise
    finally:
        manifest_temp.unlink(missing_ok=True)
        report_temp.unlink(missing_ok=True)
    return manifest_final, report_final


def format_summary(report: CollectReport) -> list[str]:
    """Tóm tắt tiếng Việt để in ra màn hình."""
    lines = [f"Tập '{report.set_name}': {len(report.accepted)} run đạt, {len(report.excluded)} run bị loại."]
    if report.ignored_other_set:
        lines.append(f"Bỏ qua {len(report.ignored_other_set)} thư mục phiên của tập khác.")
    for name, count in report.runs_by_scenario.items():
        lines.append(f"  {name}: {count} run")
    for item in report.excluded:
        lines.append(f"LOẠI {item['run_id']}: {item['reason']}")
    for warning in report.warnings:
        lines.append(f"CẢNH BÁO: {warning}")
    return lines


# --------------------------------------------------------------------------
# Điểm vào
# --------------------------------------------------------------------------
def main() -> None:
    """Điểm vào khi chạy trực tiếp: dùng hằng số ``DEFAULT_*``, không đọc dòng lệnh."""
    configure_output_encoding()
    now = datetime.now(timezone.utc)
    try:
        manifest, report = build_manifest(DEFAULT_SET_NAME, DEFAULT_SESSIONS_DIR, DEFAULT_PCAP_BASE_DIR, now=now)
        manifest_path, report_path = publish_outputs(DEFAULT_SET_NAME, manifest, report, DEFAULT_LABELS_DIR,
                                                     DEFAULT_PCAP_BASE_DIR)
    except NoValidRunsError as exc:
        print(f"LỖI: {exc}")
        for line in format_summary(exc.report):
            print(line)
        raise SystemExit(1) from None
    except (ExperimentError, InputError) as exc:
        print(f"LỖI: {exc}")
        raise SystemExit(1) from None
    for line in format_summary(report):
        print(line)
    print(f"Đã ghi manifest: {manifest_path}")
    print(f"Đã ghi báo cáo:  {report_path}")
    print("Hãy tự kiểm tra manifest và báo cáo trước khi dùng cho bước khóa tham số và đánh giá cuối; công cụ này không xác nhận thay bạn.")


if __name__ == "__main__":
    main()
