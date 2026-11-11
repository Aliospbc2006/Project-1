"""P11: benchmark CUỐI trên Linux với tham số đã khóa ở P14 (script nghiên cứu, KHÔNG phải CLI).

Cách dùng: chạy ``python experiments/benchmark_final.py`` (không đọc tham số dòng lệnh; mọi lựa chọn nằm trong
``FinalBenchmarkConfig``). Script này chỉ là LỚP MỎNG bọc quanh ``benchmark.run_benchmark`` (đã được review, giữ
nguyên) và khác ``benchmark.main()`` ở các điểm sau:

  * tham số detector KHÔNG phải tham số minh họa mà lấy từ ``data/labels/frozen_params.json`` (qua ``load_frozen``,
    được định nghĩa ở ``param_search.py`` và ``final_experiment.py`` dùng lại; sửa tay tệp khóa bị phát hiện nhờ
    ``content_sha256``);
  * 10 lần đo (``measured_runs=10``) sau 1 lần warm-up;
  * đầu vào gồm PCAP TỔNG HỢP 1_000 / 10_000 / 100_000 gói (seed mặc định của benchmark) và ĐÚNG ba PCAP lab test
    đại diện (``DEFAULT_LAB_TEST_PCAPS``); mỗi PCAP lab được đối chiếu sha256 với ``test_manifest.json`` TRƯỚC khi đo;
  * chỉ chạy trên Linux và chỉ khi cây Git sạch (hai kiểm tra có thể tắt bằng cấu hình, dành cho test);
  * sửa ``config.detector_params_note`` trong ``metadata.json`` (``benchmark.run_benchmark`` luôn ghi ghi chú về tham số
    MINH HỌA, sai với lần đo này) thành ghi chú đúng về tham số đã khóa; chuỗi gốc được giữ ở
    ``final_context.json`` (``original_detector_params_note``). Chỉ đổi giá trị chuỗi, không đổi schema;
  * ghi thêm ``final_context.json`` cạnh ``raw_runs.csv`` / ``summary.csv`` / ``metadata.json``: băm của tệp
    khóa và manifest, danh sách PCAP lab, commit, phiên bản Python, băm ``uv.lock`` và ghi chú ảo hóa (WSL2).

Giới hạn cần nhớ: ``benchmark.run_benchmark`` gọi ``analyze_pcap`` với ``dedup_interval_ns`` mặc định của lõi. Giá trị
đã khóa phải bằng mặc định đó (hiện là 2 giây); nếu khác thì script dừng thay vì đo với cấu hình không khớp tệp khóa.
Số đo trên Windows chỉ là sơ bộ; WSL2 là Linux thật nhưng chạy ảo hóa nên số đo chịu ảnh hưởng của máy chủ Windows.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import platform
import sys
from typing import Any, Callable

_EXPERIMENTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EXPERIMENTS_DIR.parent
if str(_EXPERIMENTS_DIR) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENTS_DIR))

_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True      # import anh em không được để lại experiments/__pycache__
try:
    import benchmark
    import lab_manifest
    import param_search
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode

from lab_manifest import (
    ExperimentError, ManifestRun, configure_output_encoding, json_text, load_manifest, read_pcap_bytes, source_commit,
)
from param_search import FrozenParams, load_frozen
from portscan_lab.models import Algorithm, ConfigError, DetectorConfig, InputError
from portscan_lab.normalize import DEFAULT_DEDUP_INTERVAL_NS

FINAL_CONTEXT_SCHEMA_VERSION = 1
FINAL_CONTEXT_FILENAME = "final_context.json"

DEFAULT_FROZEN_PARAMS_PATH = _REPO_ROOT / "data" / "labels" / "frozen_params.json"
DEFAULT_TEST_MANIFEST_PATH = _REPO_ROOT / "data" / "labels" / "test_manifest.json"
DEFAULT_PCAP_BASE_DIR = _REPO_ROOT / "data" / "raw" / "lab"
DEFAULT_UV_LOCK_PATH = _REPO_ROOT / "uv.lock"
DEFAULT_RESULTS_ROOT = _EXPERIMENTS_DIR / "results" / "benchmark_final"
INPUT_COLUMN_WIDTH = 48   # đủ chứa tên đầu vào lab dài nhất, ví dụ "lab__test_scan-filtered-128p-5pps_a.pcap" (40 ký tự)
PROC_VERSION_PATH = Path("/proc/version")

# Ba PCAP lab test đại diện (đường dẫn như viết trong manifest, tính từ DEFAULT_PCAP_BASE_DIR). Chọn mỗi loại một:
#   * scan-closed-128p-50pps_a  : quét NHANH (50 gói/giây), 128 cổng đóng -> nhiều SYN và RST, tải phát hiện cao nhất;
#   * scan-filtered-128p-5pps_a : quét CHẬM (5 gói/giây), 128 cổng bị lọc -> nhiều SYN không có phản hồi (timeout TRW);
#   * normal-burst_c            : lưu lượng BÌNH THƯỜNG dạng bùng nổ (nhiều kết nối nhanh) -> mẫu không phải quét.
# Chỉ dùng để ĐO TỐC ĐỘ; benchmark này không đánh giá độ chính xác của detector.
DEFAULT_LAB_TEST_PCAPS = (
    "test/test_scan-closed-128p-50pps_a.pcap",
    "test/test_scan-filtered-128p-5pps_a.pcap",
    "test/test_normal-burst_c.pcap",
)

WSL2_NOTE = "WSL2: Linux thật nhưng chạy ảo hóa Hyper-V trên Windows; số đo bị ảnh hưởng bởi host Windows/CPU dùng chung"
WSL1_NOTE = "có thể là WSL1, không xác nhận được WSL2"
NO_WSL_NOTE = "không phát hiện WSL; không rõ có ảo hóa hay không"


class FinalBenchmarkError(ExperimentError):
    """Điều kiện chạy benchmark cuối không thỏa (không phải Linux, cây Git bẩn, PCAP lab thiếu/sai băm...)."""


# --------------------------------------------------------------------------
# Cấu hình
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class FinalBenchmarkConfig:
    """Mọi lựa chọn của benchmark cuối (bất biến).

    * ``frozen_params_path``: nguồn DUY NHẤT của tham số detector; ``test_manifest_path`` / ``pcap_base_dir``: manifest
      test và thư mục gốc đường dẫn PCAP; ``lab_pcaps``: các PCAP lab (đường dẫn như trong manifest) cần đo;
    * ``synthetic_packet_counts`` / ``seed``: PCAP tổng hợp (seed mặc định là seed mặc định của ``benchmark``);
    * ``warmup_runs`` / ``measured_runs``: 1 và 10 theo yêu cầu benchmark cuối;
    * ``results_root`` / ``tmp_dir`` / ``run_id`` / ``measure_memory`` / ``memory_timeout_s``: chuyển nguyên cho
      ``BenchmarkConfig`` (``run_benchmark`` không ghi đè thư mục kết quả có sẵn);
    * ``require_linux`` / ``require_clean_tree``: mặc định bật; chỉ tắt trong test hoặc khi chạy thử;
    * ``uv_lock_path``: tệp khóa phụ thuộc để ghi mã băm vào ngữ cảnh.
    """

    frozen_params_path: Path = DEFAULT_FROZEN_PARAMS_PATH
    test_manifest_path: Path = DEFAULT_TEST_MANIFEST_PATH
    pcap_base_dir: Path = DEFAULT_PCAP_BASE_DIR
    lab_pcaps: tuple[str, ...] = DEFAULT_LAB_TEST_PCAPS
    synthetic_packet_counts: tuple[int, ...] = (1_000, 10_000, 100_000)
    seed: int = benchmark.BenchmarkConfig.seed
    warmup_runs: int = 1
    measured_runs: int = 10
    results_root: Path = DEFAULT_RESULTS_ROOT
    tmp_dir: Path = benchmark.BenchmarkConfig.tmp_dir
    run_id: str | None = None
    measure_memory: bool = True
    memory_timeout_s: float = benchmark.BenchmarkConfig.memory_timeout_s
    require_linux: bool = True
    require_clean_tree: bool = True
    uv_lock_path: Path = DEFAULT_UV_LOCK_PATH

    def __post_init__(self) -> None:
        """Ép kiểu cho cấu hình thật sự bất biến; các ràng buộc số lần đo... do ``BenchmarkConfig`` kiểm tra sau."""
        for name in ("frozen_params_path", "test_manifest_path", "pcap_base_dir", "results_root", "tmp_dir",
                     "uv_lock_path"):
            object.__setattr__(self, name, Path(getattr(self, name)))
        object.__setattr__(self, "lab_pcaps", tuple(self.lab_pcaps))
        object.__setattr__(self, "synthetic_packet_counts", tuple(self.synthetic_packet_counts))
        if len(set(self.lab_pcaps)) != len(self.lab_pcaps):
            raise ConfigError("lab_pcaps không được có đường dẫn trùng nhau.")


@dataclass(frozen=True)
class LabPcapEvidence:
    """Một PCAP lab đã được xác minh: đường dẫn, kích thước và sha256 (đã khớp manifest)."""

    run: ManifestRun
    size_bytes: int

    def as_context(self) -> dict[str, Any]:
        """Dạng ghi vào ``final_context.json`` (đường dẫn tương đối so với gốc dự án)."""
        return {
            "run_id": self.run.run_id, "manifest_pcap": self.run.pcap,
            "path": benchmark._relative_path(self.run.pcap_path), "bytes": self.size_bytes,
            "sha256": self.run.sha256, "sha256_matches_manifest": True, "data_origin": self.run.data_origin,
        }


@dataclass(frozen=True)
class PreparedBenchmark:
    """Kết quả bước chuẩn bị (mọi kiểm tra điều kiện đã đạt, CHƯA đo gì)."""

    benchmark_config: benchmark.BenchmarkConfig
    frozen: FrozenParams
    manifest_sha256: str
    lab_files: tuple[LabPcapEvidence, ...]
    git: dict[str, Any]


@dataclass(frozen=True)
class FinalBenchmarkResult:
    """Kết quả benchmark cuối: thư mục kết quả, kết quả của ``run_benchmark`` và nội dung ``final_context.json``."""

    run_dir: Path
    benchmark_result: benchmark.BenchmarkResult
    context: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------
# Kiểm tra điều kiện và chuẩn bị
# --------------------------------------------------------------------------
def frozen_detector_configs(frozen: FrozenParams) -> tuple[DetectorConfig, ...]:
    """Ba cấu hình detector đã khóa, theo thứ tự ``Algorithm`` (SW, CUSUM, TRW).

    ``benchmark.run_benchmark`` không có tham số ``dedup_interval_ns`` nên khoảng loại SYN lặp đã khóa phải bằng mặc định
    của lõi; khác thì báo lỗi (đo với cấu hình không khớp tệp khóa sẽ không còn ý nghĩa).
    """
    if frozen.dedup_interval_ns != DEFAULT_DEDUP_INTERVAL_NS:
        raise FinalBenchmarkError(
            f"dedup_interval_ns đã khóa ({frozen.dedup_interval_ns} ns) khác mặc định của lõi "
            f"({DEFAULT_DEDUP_INTERVAL_NS} ns), mà benchmark.run_benchmark luôn dùng mặc định; "
            "không thể đo đúng cấu hình đã khóa.")
    return tuple(frozen.configs[algorithm] for algorithm in Algorithm)


def check_linux(config: FinalBenchmarkConfig) -> None:
    """Báo lỗi tiếng Việt nếu cần Linux mà hệ điều hành hiện tại không phải Linux."""
    system = platform.system()
    if config.require_linux and system != "Linux":
        raise FinalBenchmarkError(
            f"Benchmark cuối chỉ được chạy trên Linux (hệ điều hành hiện tại: {system}). Số đo trên Windows chỉ là "
            "sơ bộ; hãy chạy trên máy hoặc VM Linux.")


def check_git(config: FinalBenchmarkConfig) -> dict[str, Any]:
    """Đọc commit và cờ cây Git sạch (cách của ``final_experiment.py``); cây bẩn/không đọc được Git thì báo lỗi nếu bắt buộc."""
    info = source_commit()
    if config.require_clean_tree:
        if info["commit"] is None:
            raise FinalBenchmarkError("Không đọc được Git nên không xác nhận được cây làm việc sạch; benchmark cuối "
                                      "cần ghi đúng commit.")
        if info["working_tree_dirty"]:
            raise FinalBenchmarkError(
                f"Cây Git còn thay đổi chưa commit (commit {info['commit']}+dirty). Hãy commit hoặc dọn các tệp "
                "chưa theo dõi (kể cả thư mục kết quả benchmark cũ) rồi chạy lại để số đo gắn đúng với một commit.")
    return {"commit": info["commit"], "working_tree_dirty": info["working_tree_dirty"],
            "clean_tree_required": config.require_clean_tree, "note": info["note"]}


def verify_lab_pcaps(config: FinalBenchmarkConfig) -> tuple[str, tuple[LabPcapEvidence, ...]]:
    """Đối chiếu từng PCAP lab với manifest test; trả ``(sha256 của manifest, bằng chứng từng tệp)``.

    Lỗi (tiếng Việt): manifest không phải 'test'; PCAP không có trong manifest; tệp không tồn tại; không phải PCAP lab;
    sha256 thực tế khác sha256 trong manifest (dữ liệu bị đổi sau khi ghi manifest).
    """
    manifest = load_manifest(config.test_manifest_path, config.pcap_base_dir, verify_files=False)
    if manifest.set_name != "test":
        raise FinalBenchmarkError(f"Benchmark cuối chỉ dùng PCAP của manifest 'test'; manifest này là "
                                  f"'{manifest.set_name}'.")
    by_pcap = {run.pcap: run for run in manifest.runs}
    evidence: list[LabPcapEvidence] = []
    for relative in config.lab_pcaps:
        run = by_pcap.get(relative)
        if run is None:
            raise FinalBenchmarkError(f"PCAP lab '{relative}' không có trong manifest test "
                                      f"({config.test_manifest_path}).")
        if run.data_origin != "lab":
            raise FinalBenchmarkError(f"PCAP '{relative}' có data_origin '{run.data_origin}', không phải PCAP lab; "
                                      "không được dùng làm đầu vào lab của benchmark cuối.")
        if not run.pcap_path.is_file():
            raise FinalBenchmarkError(
                f"Không tìm thấy PCAP lab '{relative}' tại {run.pcap_path}. PCAP không nằm trong Git; hãy chép các "
                "tệp PCAP test vào thư mục data/raw/lab/ trước khi chạy.")
        data = read_pcap_bytes(run)          # tính sha256 và so với manifest; sai thì ManifestError tiếng Việt
        evidence.append(LabPcapEvidence(run, len(data)))
        del data
    return manifest.manifest_sha256, tuple(evidence)


def prepare_final_benchmark(config: FinalBenchmarkConfig) -> PreparedBenchmark:
    """Chạy MỌI kiểm tra điều kiện (Linux, Git sạch, tệp khóa, manifest, băm PCAP lab) rồi dựng ``BenchmarkConfig``.

    Hàm không đo gì và không ghi gì ra đĩa; lỗi ở bất kỳ bước nào thì dừng trước khi chạy benchmark.
    """
    check_linux(config)
    git = check_git(config)
    frozen = load_frozen(config.frozen_params_path)   # sửa tay tệp khóa -> ExperimentError (content_sha256)
    detector_configs = frozen_detector_configs(frozen)
    manifest_sha256, lab_files = verify_lab_pcaps(config)
    benchmark_config = benchmark.BenchmarkConfig(
        synthetic_packet_counts=config.synthetic_packet_counts,
        lab_pcaps=tuple(item.run.pcap_path for item in lab_files),
        warmup_runs=config.warmup_runs, measured_runs=config.measured_runs, seed=config.seed,
        results_root=config.results_root, tmp_dir=config.tmp_dir, detector_configs=detector_configs,
        measure_memory=config.measure_memory, memory_timeout_s=config.memory_timeout_s, run_id=config.run_id,
    )
    return PreparedBenchmark(benchmark_config, frozen, manifest_sha256, lab_files, git)


# --------------------------------------------------------------------------
# Ngữ cảnh ghi cùng kết quả
# --------------------------------------------------------------------------
def detect_virtualization(proc_version_path: Path = PROC_VERSION_PATH) -> dict[str, Any]:
    """Ghi chú về ảo hóa dựa trên ``/proc/version``; không đọc được thì ``None`` kèm lý do.

    Chứa 'wsl2' hoặc 'microsoft-standard' (nhân WSL2) -> WSL2. Chỉ chứa 'microsoft' -> có thể là WSL1, không xác nhận
    được WSL2 (``wsl2_detected`` là ``None``). Không chứa 'microsoft' -> không phát hiện WSL.
    """
    source = Path(proc_version_path).as_posix()   # luôn dùng dấu '/' (kể cả khi chạy thử trên Windows)
    try:
        text = Path(proc_version_path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        return {"source": source, "proc_version": None, "wsl2_detected": None, "note": None,
                "reason": f"không đọc được {source}: {exc}"}
    lowered = text.lower()
    if "wsl2" in lowered or "microsoft-standard" in lowered:
        detected, note = True, WSL2_NOTE
    elif "microsoft" in lowered:
        detected, note = None, WSL1_NOTE
    else:
        detected, note = False, NO_WSL_NOTE
    return {"source": source, "proc_version": text, "wsl2_detected": detected, "note": note, "reason": None}


def _file_sha256(path: Path) -> dict[str, Any]:
    """``{"sha256": ..., "reason": None}`` hoặc ``{"sha256": None, "reason": ...}`` nếu không đọc được (không bịa)."""
    try:
        return {"sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(), "reason": None}
    except OSError as exc:
        return {"sha256": None, "reason": f"không đọc được {path}: {exc}"}


def build_final_context(config: FinalBenchmarkConfig, prepared: PreparedBenchmark, run_id: str,
                        original_detector_params_note: str | None = None) -> dict[str, Any]:
    """Nội dung ``final_context.json``: chứng cứ về đầu vào, tham số khóa, mã nguồn và môi trường của lần đo.

    ``original_detector_params_note``: chuỗi ghi chú gốc do ``benchmark.run_benchmark`` ghi (nói về tham số minh họa) trước
    khi bị thay bằng ghi chú đúng; giữ lại để truy nguyên.
    """
    frozen = prepared.frozen
    return {
        "final_context_schema_version": FINAL_CONTEXT_SCHEMA_VERSION,
        "run_id": run_id,
        "original_detector_params_note": original_detector_params_note,
        "purpose": ("Benchmark CUỐI (P11) với tham số đã khóa ở P14; chỉ đo tốc độ/bộ nhớ, không đánh giá độ chính "
                    "xác của detector."),
        "platform": {"system": platform.system(), "linux_required": config.require_linux},
        "frozen_params": {
            "path": benchmark._relative_path(config.frozen_params_path), "file_sha256": frozen.file_sha256,
            "content_sha256": frozen.data["content_sha256"], "frozen_at": frozen.data["frozen_at"],
            "dedup_interval_ns": frozen.dedup_interval_ns, "params": frozen.data["params"],
        },
        "test_manifest": {"path": benchmark._relative_path(config.test_manifest_path),
                          "sha256": prepared.manifest_sha256},
        "lab_pcaps": [item.as_context() for item in prepared.lab_files],
        "git": prepared.git,
        "python_version": platform.python_version(),
        "uv_lock": {"path": benchmark._relative_path(config.uv_lock_path), **_file_sha256(config.uv_lock_path)},
        "virtualization": detect_virtualization(),
    }


def _seconds_text(ns: int) -> str:
    """Đổi ns sang chữ giây gọn (1_000_000_000 -> '1', 500_000_000 -> '0,5')."""
    return f"{ns / 1_000_000_000:g}".replace(".", ",")


def frozen_params_note(configs: tuple[DetectorConfig, ...]) -> str:
    """Ghi chú đúng về tham số detector đã khóa (thay cho ghi chú 'minh họa' của ``benchmark.run_benchmark``)."""
    by_algo = {c.algorithm_id: c for c in configs}
    sw, cusum, trw = by_algo[Algorithm.SW], by_algo[Algorithm.CUSUM], by_algo[Algorithm.TRW]
    return (
        "Tham số detector lấy từ data/labels/frozen_params.json, đã khóa ở P14 trên tập dev và KHÔNG tune lại ở benchmark "
        f"này (SW K={sw.threshold}, W={_seconds_text(sw.window_ns)} s; "
        f"CUSUM bin {_seconds_text(cusum.bin_width_ns)} s, kappa={cusum.kappa}, ngưỡng {cusum.threshold}; "
        f"TRW theta {str(trw.theta_normal).replace('.', ',')}/{str(trw.theta_scan).replace('.', ',')}, "
        f"P_D={str(trw.p_detect).replace('.', ',')}, P_F={str(trw.p_false_alarm).replace('.', ',')}, "
        f"timeout {_seconds_text(trw.response_timeout_ns)} s).")


def _replace_params_note(result: benchmark.BenchmarkResult, note: str) -> str | None:
    """Thay ``config.detector_params_note`` trong ``metadata.json`` và trong dict kết quả; trả chuỗi gốc.

    Chỉ đổi GIÁ TRỊ chuỗi, không đổi schema. Tệp được đọc lại từ đĩa và ghi lại cùng định dạng với
    ``benchmark.run_benchmark`` (JSON thụt 2 dấu cách, giữ chữ có dấu, kết thúc xuống dòng, xuống dòng LF, UTF-8).
    """
    path = result.run_dir / "metadata.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    original = document["config"].get("detector_params_note")
    document["config"]["detector_params_note"] = note
    path.write_bytes((json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    result.metadata["config"]["detector_params_note"] = note
    return original


def _verify_inputs_unchanged(prepared: PreparedBenchmark, metadata: dict[str, Any], run_dir: Path) -> None:
    """Sau khi đo: sha256 mà benchmark đã băm lúc đọc PCAP lab phải bằng sha256 trong manifest (tệp không bị đổi giữa chừng)."""
    measured = {info["input_id"]: info["sha256"] for info in metadata["inputs"]}
    for item in prepared.lab_files:
        input_id = f"{benchmark.SOURCE_LAB}__{item.run.pcap_path.name}"
        if measured.get(input_id) != item.run.sha256:
            raise FinalBenchmarkError(
                f"PCAP lab '{item.run.pcap}' bị đổi trong lúc đo (sha256 lúc đo {measured.get(input_id)} khác manifest "
                f"{item.run.sha256}). Kết quả trong {run_dir} KHÔNG hợp lệ, không dùng.")


# --------------------------------------------------------------------------
# Chạy
# --------------------------------------------------------------------------
def run_final_benchmark(config: FinalBenchmarkConfig | None = None, *,
                        progress: Callable[[str], None] | None = None) -> FinalBenchmarkResult:
    """Kiểm tra điều kiện, chạy ``benchmark.run_benchmark`` với tham số đã khóa và ghi thêm ``final_context.json``."""
    config = config or FinalBenchmarkConfig()
    prepared = prepare_final_benchmark(config)
    result = benchmark.run_benchmark(prepared.benchmark_config, progress=progress)
    _verify_inputs_unchanged(prepared, result.metadata, result.run_dir)
    original_note = _replace_params_note(result, frozen_params_note(prepared.benchmark_config.detector_configs))
    context = build_final_context(config, prepared, result.metadata["run_id"], original_note)
    (result.run_dir / FINAL_CONTEXT_FILENAME).write_bytes(json_text(context).encode("utf-8"))
    return FinalBenchmarkResult(result.run_dir, result, context)


def summary_table(summary_rows: list[dict[str, Any]]) -> list[str]:
    """Các dòng bảng tóm tắt tiếng Việt (cùng khuôn với ``benchmark.main``)."""
    lines = [f"{'đầu vào':<{INPUT_COLUMN_WIDTH}}{'công đoạn':<14}{'median (ms)':>13}{'IQR (ms)':>11}{'gói/giây':>13}"]
    for row in summary_rows:
        per_second = row["packets_per_second"]
        lines.append(f"{row['input_id']:<{INPUT_COLUMN_WIDTH}}{row['stage']:<14}{row['median_ns'] / 1e6:>13.3f}"
                     f"{row['iqr_ns'] / 1e6:>11.3f}{'' if per_second is None else format(per_second, ',.0f'):>13}")
    return lines


def main() -> None:
    """Điểm vào khi chạy trực tiếp: dùng ``FinalBenchmarkConfig`` mặc định, không đọc tham số dòng lệnh."""
    configure_output_encoding()
    try:
        result = run_final_benchmark(FinalBenchmarkConfig(), progress=print)
    except (ExperimentError, ConfigError, InputError, benchmark.BenchmarkError) as exc:
        print(f"LỖI: {exc}")
        raise SystemExit(1) from None
    print()
    print(result.benchmark_result.metadata["platform_note"])
    print(result.context["virtualization"]["note"] or result.context["virtualization"]["reason"])
    for line in summary_table(result.benchmark_result.summary_rows):
        print(line)
    print(f"Đã ghi kết quả vào: {result.run_dir}")


if __name__ == "__main__":
    main()
