"""Tìm tham số detector trên dữ liệu DEV và KHÓA chúng (script nghiên cứu, KHÔNG phải CLI).

Cách dùng: chạy ``python experiments/param_search.py`` (không đọc tham số dòng lệnh). Mọi lựa chọn nằm trong
``SearchConfig`` hoặc các hằng số ``DEFAULT_*`` ở đầu tệp. Điều kiện cần: chủ dự án đã tạo manifest dev
(``data/labels/dev_manifest.json``, xem ``lab_manifest.py``) và PCAP lab tương ứng; chưa có thì script dừng với
thông báo tiếng Việt. Script KHÔNG tạo PCAP, KHÔNG suy nhãn từ detector, KHÔNG chạm tập test.

Quy trình:
  1. Nạp manifest (nhãn độc lập do con người cung cấp). CHỈ nhận ``set_name = "dev"``; manifest ``test`` bị từ
     chối để không thể tune trên dữ liệu test. Cần có cả đơn vị scan lẫn đơn vị normal đã gán nhãn.
  2. Với MỖI PCAP: đọc một lần (``read_pcap``), chuẩn hóa một lần cho mỗi timeout TRW khác nhau, rồi chạy
     ``detect_sw`` / ``detect_cusum`` / ``detect_trw`` của lõi cho từng ứng viên trong lưới. Không viết lại logic
     phát hiện; test đối chiếu từng ứng viên với ``analyze_pcap`` (``PairResult`` phải bằng nhau).
  3. Mỗi ứng viên được chấm bằng ``evaluate_runs`` (gộp mọi run dev), không tự tính lại ma trận nhầm lẫn.
  4. Chọn một ứng viên cho mỗi thuật toán: F1 lớn nhất; hòa F1 thì FPR nhỏ nhất; hòa nữa thì ứng viên đứng
     TRƯỚC trong lưới. F1 = 2TP / (2TP + FP + FN); mẫu số 0 cho ``None`` (không xếp hạng, xếp sau mọi giá trị
     hợp lệ); FPR ``None`` coi là kém nhất khi hòa. So sánh bằng phân số chính xác (``Fraction``), không dùng
     số thực nên không có chuyện hòa giả hay lệch do làm tròn.
  5. Ghi ``experiments/results/param_search/<run_id>/`` gồm ``grid_results.csv`` (mọi ứng viên),
     ``frozen_params.json`` (cấu hình đã khóa, nguồn DUY NHẤT cho bước đánh giá cuối) và ``metadata.json``. Không ghi đè thư
     mục có sẵn và không để lại thư mục dở dang khi lỗi.

Lưới mặc định (``default_grid``; thứ tự dưới đây cũng là thứ tự phá hòa, vòng ngoài trước, vòng trong sau):
  * SW:    K in {4, 8, 16, 32} x W in {5, 10, 30} giây                       -> 12 ứng viên;
  * CUSUM: bin 1 giây, kappa in {0,5, 1, 2} x ngưỡng in {4, 8, 16}            ->  9 ứng viên;
  * TRW:   theta_normal in {0,7, 0,8} x theta_scan in {0,2, 0,3} x P_F in {0,01, 0,001}
           x timeout in {1, 3} giây, P_D = 0,99 cố định                      -> 16 ứng viên.
Đây là lưới MINH HỌA, CHƯA tinh chỉnh trước khi chạy tìm kiếm (xem ``limitations`` trong metadata).

Cơ chế khóa (freeze): ``frozen_params.json`` chứa ``content_sha256`` = SHA-256 của JSON chuẩn tắc của MỌI trường
còn lại. ``load_frozen`` tính lại và so; sửa tay bất kỳ giá trị nào (kể cả ``frozen_at``) sẽ bị phát hiện. Đây
chỉ là phát hiện sửa nhầm/sửa tay, KHÔNG phải chữ ký: ai cố ý có thể tính lại mã băm. Nhờ vậy bước đánh giá cuối chỉ cần tệp
này (kèm danh sách run_id và sha256 PCAP của tập dev để chặn rò rỉ dữ liệu) mà không cần đọc lại tập dev.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timezone
from fractions import Fraction
from itertools import product
from pathlib import Path
import sys
from typing import Any, Callable, Sequence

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
    DATA_ORIGINS, ExperimentError, canonical_json, check_label_windows, claims_assessment, configure_output_encoding,
    environment_info, json_text, load_manifest, metric_cell, parse_json_strict, parse_utc_text, publish_directory,
    read_limited, read_pcap_bytes, seconds_to_ns, sha256_hex, source_commit, syn_time_ranges, utc_text,
    validate_run_id, write_csv,
)
from portscan_lab.detectors import detect_cusum, detect_sw, detect_trw
from portscan_lab.evaluate import AlgorithmEvaluation, Confusion, EvaluationRun, evaluate_runs
from portscan_lab.models import Algorithm, ConfigError, DetectorConfig, InputError, Label, PairResult
from portscan_lab.normalize import DEFAULT_DEDUP_INTERVAL_NS, DEFAULT_RESPONSE_TIMEOUT_NS, normalize_events
from portscan_lab.pcap import read_pcap

FROZEN_SCHEMA = "portscan-frozen-params-1"
SEARCH_SCHEMA_VERSION = 1
MAX_FROZEN_BYTES = 1024 * 1024

DEFAULT_MANIFEST_PATH = _REPO_ROOT / "data" / "labels" / "dev_manifest.json"
DEFAULT_PCAP_BASE_DIR = _REPO_ROOT / "data" / "raw" / "lab"
DEFAULT_OUTPUT_ROOT = _EXPERIMENTS_DIR / "results" / "param_search"

# Giá trị của lưới mặc định (xem docstring đầu tệp).
SW_THRESHOLDS = (4, 8, 16, 32)
SW_WINDOWS_S = (5, 10, 30)
CUSUM_BIN_S = 1
CUSUM_KAPPAS = (0.5, 1, 2)
CUSUM_THRESHOLDS = (4, 8, 16)
TRW_THETA_NORMAL = (0.7, 0.8)
TRW_THETA_SCAN = (0.2, 0.3)
TRW_P_FALSE_ALARM = (0.01, 0.001)
TRW_TIMEOUTS_S = (1, 3)
TRW_P_DETECT = 0.99

SELECTION_RULE = ("Với mỗi thuật toán: F1 = 2TP/(2TP+FP+FN) lớn nhất; hòa F1 thì FPR = FP/(FP+TN) nhỏ nhất; hòa nữa "
                  "thì ứng viên đứng trước trong lưới. F1 hoặc FPR có mẫu số 0 là N/A: F1 N/A xếp sau mọi giá "
                  "trị hợp lệ, FPR N/A coi là kém nhất khi hòa. So sánh bằng phân số chính xác.")
LIMITATIONS = (
    "Detector chỉ giữ cảnh báo ĐẦU TIÊN của mỗi cặp; cảnh báo nằm ngoài cửa sổ nhãn [start_ns, end_ns) bị coi là "
    "không cảnh báo (đếm ở alerts_outside_window).",
    "Các giá trị trong lưới là tham số minh họa, CHƯA được tinh chỉnh trước khi chạy tìm kiếm; ứng viên tốt nhất "
    "trong lưới không nhất thiết là tối ưu ngoài lưới.",
    "F1 được gộp (micro) qua mọi run dev; số run và số đơn vị nhỏ thì lựa chọn có thể không ổn định, và kết quả "
    "tune không phải bằng chứng hiệu quả (chỉ kết quả đánh giá cuối trên tập test mới được báo cáo như vậy).",
    "Độ trễ của TRW gồm cả thời gian chờ phản hồi/timeout nên không so sánh trực tiếp với SW/CUSUM.",
    "Tệp khóa và content_sha256 chỉ phát hiện việc sửa tay sau khi khóa, không phải chữ ký số và không xác thực người tạo.",
    "Có thể lùi frozen_at (qua SearchConfig.now) và final_experiment có thể chạy nhiều lần với các tệp khóa khác nhau, "
    "nên quy trình 'khóa trước khi thu' dựa vào sự trung thực của chủ dự án; chủ dự án chỉ được chạy final MỘT lần.",
    "PCAP 'gần trùng' (thêm byte hoặc gói) có sha256 khác nên vượt qua phép đối chiếu sha256 giữa dev và test; công cụ "
    "không phát hiện được kiểu rò rỉ này.",
)


# --------------------------------------------------------------------------
# Lưới tham số và (de)serialize cấu hình
# --------------------------------------------------------------------------
def default_grid() -> tuple[DetectorConfig, ...]:
    """Lưới tham số thật: 12 ứng viên SW, 9 CUSUM, 16 TRW (thứ tự này cũng là thứ tự phá hòa)."""
    grid: list[DetectorConfig] = []
    for threshold, window_s in product(SW_THRESHOLDS, SW_WINDOWS_S):
        grid.append(DetectorConfig(Algorithm.SW, threshold=threshold, window_ns=seconds_to_ns(window_s)))
    for kappa, threshold in product(CUSUM_KAPPAS, CUSUM_THRESHOLDS):
        grid.append(DetectorConfig(Algorithm.CUSUM, threshold=threshold, bin_width_ns=seconds_to_ns(CUSUM_BIN_S),
                                   kappa=kappa))
    for theta_normal, theta_scan, p_false_alarm, timeout_s in product(
            TRW_THETA_NORMAL, TRW_THETA_SCAN, TRW_P_FALSE_ALARM, TRW_TIMEOUTS_S):
        grid.append(DetectorConfig(Algorithm.TRW, theta_normal=theta_normal, theta_scan=theta_scan,
                                   p_detect=TRW_P_DETECT, p_false_alarm=p_false_alarm,
                                   response_timeout_ns=seconds_to_ns(timeout_s)))
    return tuple(grid)


def _seconds_text(ns: int) -> str:
    return f"{ns / 1_000_000_000:g}s"


def describe_config(config: DetectorConfig) -> str:
    """Mô tả tham số dễ đọc (đơn vị giây), ví dụ ``K=8; W=10s``."""
    if config.algorithm_id is Algorithm.SW:
        return f"K={config.threshold}; W={_seconds_text(config.window_ns)}"
    if config.algorithm_id is Algorithm.CUSUM:
        return f"bin={_seconds_text(config.bin_width_ns)}; kappa={config.kappa}; h={config.threshold}"
    return (f"theta_normal={config.theta_normal}; theta_scan={config.theta_scan}; P_D={config.p_detect}; "
            f"P_F={config.p_false_alarm}; timeout={_seconds_text(config.response_timeout_ns)}")


def config_from_dict(data: Any) -> DetectorConfig:
    """Dựng lại ``DetectorConfig`` từ ``config.to_dict()``; khóa lạ hoặc kiểu sai báo ``ExperimentError``."""
    if not isinstance(data, dict):
        raise ExperimentError("Cấu hình detector trong tệp khóa phải là một đối tượng JSON.")
    allowed = {f.name for f in fields(DetectorConfig)} | {"schema_version"}
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ExperimentError(f"Cấu hình detector có khóa lạ: {', '.join(unknown)}.")
    values = {key: value for key, value in data.items() if key != "schema_version"}
    try:
        values["algorithm_id"] = Algorithm(values.get("algorithm_id"))
    except ValueError:
        raise ExperimentError(f"algorithm_id không hợp lệ: {data.get('algorithm_id')!r}.") from None
    for key, value in values.items():
        if key == "algorithm_id":
            continue
        numeric_ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        if key == "version":
            if not isinstance(value, str):
                raise ExperimentError("version của cấu hình phải là chuỗi.")
        elif value is not None and not numeric_ok:
            raise ExperimentError(f"Tham số {key} của cấu hình phải là số hoặc null, nhận {value!r}.")
    try:
        return DetectorConfig(**values)
    except (ConfigError, TypeError) as exc:
        raise ExperimentError(f"Cấu hình detector không hợp lệ: {exc}") from None


def grid_sha256(grid: Sequence[DetectorConfig]) -> str:
    """Mã băm của lưới (theo đúng thứ tự), để biết hai lần tìm kiếm có dùng cùng lưới hay không."""
    return sha256_hex(canonical_json([config.to_dict() for config in grid]))


# --------------------------------------------------------------------------
# Cấu hình tìm kiếm
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SearchConfig:
    """Mọi lựa chọn của một lần tìm tham số.

    * ``manifest_path``: manifest DEV; ``pcap_base_dir``: thư mục gốc của đường dẫn PCAP (mặc định: thư mục chứa manifest);
    * ``output_root``: nơi tạo ``<run_id>/``; ``run_id``: mặc định lấy từ giờ UTC lúc bắt đầu;
    * ``grid``: các ứng viên theo THỨ TỰ (cũng là thứ tự phá hòa), mỗi thuật toán cần ít nhất một ứng viên;
    * ``dedup_interval_ns``: ngưỡng loại SYN lặp của bước chuẩn hóa, được khóa cùng tham số và dùng lại ở bước đánh giá cuối;
    * ``now``: thời điểm khóa ``frozen_at`` (có múi giờ; mặc định giờ hiện tại); ``commit``: thay commit Git (dùng cho test).
    """

    manifest_path: Path
    output_root: Path
    run_id: str | None = None
    grid: tuple[DetectorConfig, ...] = field(default_factory=default_grid)
    dedup_interval_ns: int = DEFAULT_DEDUP_INTERVAL_NS
    pcap_base_dir: Path | None = None
    now: datetime | None = None
    commit: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "manifest_path", Path(self.manifest_path))
        object.__setattr__(self, "output_root", Path(self.output_root))
        object.__setattr__(self, "grid", tuple(self.grid))
        if self.pcap_base_dir is not None:
            object.__setattr__(self, "pcap_base_dir", Path(self.pcap_base_dir))
        if self.run_id is not None:
            validate_run_id(self.run_id)
        if not self.grid or not all(isinstance(item, DetectorConfig) for item in self.grid):
            raise ConfigError("Lưới tham số phải là danh sách DetectorConfig không rỗng.")
        if len(set(self.grid)) != len(self.grid):
            raise ConfigError("Lưới tham số có ứng viên bị trùng (thứ tự phá hòa sẽ không còn rõ nghĩa).")
        missing = [a.value for a in Algorithm if all(c.algorithm_id is not a for c in self.grid)]
        if missing:
            raise ConfigError("Lưới phải có ít nhất một ứng viên cho mỗi thuật toán, đang thiếu: "
                              + ", ".join(missing) + ".")
        if not isinstance(self.dedup_interval_ns, int) or isinstance(self.dedup_interval_ns, bool) \
                or self.dedup_interval_ns < 0:
            raise ConfigError("dedup_interval_ns phải là số nguyên >= 0.")
        if self.now is not None and self.now.utcoffset() is None:
            raise ConfigError("now phải có múi giờ (timezone-aware).")


# --------------------------------------------------------------------------
# Chạy detector cho mọi ứng viên trên một PCAP (đường nhanh)
# --------------------------------------------------------------------------
def run_candidates_on_pcap(parsed: tuple, grid: Sequence[DetectorConfig],
                           dedup_interval_ns: int) -> list[tuple[PairResult, ...]]:
    """Kết quả ``PairResult`` của từng ứng viên (cùng thứ tự ``grid``) trên một PCAP đã ``read_pcap``.

    Đường nhanh: PCAP chỉ đọc một lần ở ngoài hàm này; chuẩn hóa được làm một lần cho mỗi timeout TRW khác nhau
    (timeout chỉ ảnh hưởng ``trials``, không ảnh hưởng ``attempts``). SW/CUSUM dùng ``attempts`` của một bản chuẩn
    hóa bất kỳ, TRW dùng ``trials`` của đúng timeout của nó. Kết quả phải bằng ``analyze_pcap`` chạy riêng từng
    cấu hình (đã có test đối chiếu).
    """
    summary, attempts, responses = parsed
    normalizations: dict[int, Any] = {}

    def normalization(timeout_ns: int):
        if timeout_ns not in normalizations:
            normalizations[timeout_ns] = normalize_events(
                attempts, responses, capture_end_ns=summary.end_ns,
                dedup_interval_ns=dedup_interval_ns, response_timeout_ns=timeout_ns)
        return normalizations[timeout_ns]

    for timeout_ns in sorted({c.response_timeout_ns for c in grid if c.algorithm_id is Algorithm.TRW}):
        normalization(timeout_ns)
    shared = next(iter(normalizations.values()), None) or normalization(DEFAULT_RESPONSE_TIMEOUT_NS)

    results: list[tuple[PairResult, ...]] = []
    for config in grid:
        if config.algorithm_id is Algorithm.SW:
            results.append(detect_sw(shared.attempts, config))
        elif config.algorithm_id is Algorithm.CUSUM:
            results.append(detect_cusum(shared.attempts, config))
        else:
            results.append(detect_trw(normalization(config.response_timeout_ns).trials, config))
    return results


# --------------------------------------------------------------------------
# Chọn ứng viên
# --------------------------------------------------------------------------
def f1_fraction(confusion: Confusion) -> Fraction | None:
    """F1 = 2TP / (2TP + FP + FN) dạng phân số chính xác; mẫu số 0 thì ``None``."""
    denominator = 2 * confusion.tp + confusion.fp + confusion.fn
    return Fraction(2 * confusion.tp, denominator) if denominator else None


def fpr_fraction(confusion: Confusion) -> Fraction | None:
    """FPR = FP / (FP + TN) dạng phân số chính xác; mẫu số 0 thì ``None``."""
    denominator = confusion.fp + confusion.tn
    return Fraction(confusion.fp, denominator) if denominator else None


def _float_or_none(value: Fraction | None) -> float | None:
    return None if value is None else float(value)


def select_best(confusions: Sequence[Confusion]) -> dict[str, Any]:
    """Chọn ứng viên tốt nhất trong danh sách (theo thứ tự lưới) của MỘT thuật toán.

    Trả dict: ``position`` (chỉ số trong danh sách), ``f1``/``fpr`` (float hoặc None), ``tied_on_f1`` (số ứng viên
    cùng F1 với ứng viên thắng), ``tied_on_f1_and_fpr``, ``tie_break_step`` (``f1`` | ``fpr`` | ``grid_order`` |
    ``grid_order_no_f1``) và ``reason`` (câu giải thích tiếng Việt).
    """
    if not confusions:
        raise ExperimentError("Không có ứng viên nào để chọn.")
    f1s = [f1_fraction(c) for c in confusions]
    fprs = [fpr_fraction(c) for c in confusions]

    def rank(i: int) -> tuple:
        f1, fpr = f1s[i], fprs[i]
        return (f1 is None, -f1 if f1 is not None else 0, fpr is None, fpr if fpr is not None else 0, i)

    best = min(range(len(confusions)), key=rank)
    best_f1, best_fpr = f1s[best], fprs[best]
    tied_f1 = [i for i in range(len(confusions)) if f1s[i] == best_f1]
    tied_both = [i for i in tied_f1 if fprs[i] == best_fpr]
    f1_text = "N/A" if best_f1 is None else f"{float(best_f1):.6g}"
    fpr_text = "N/A" if best_fpr is None else f"{float(best_fpr):.6g}"
    if best_f1 is None:
        step = "grid_order_no_f1"
        reason = ("Không ứng viên nào tính được F1 (mẫu số 0); chọn ứng viên đứng đầu trong lưới "
                  f"({len(tied_f1)} ứng viên cùng N/A).")
    elif len(tied_f1) == 1:
        step = "f1"
        reason = f"F1 lớn nhất ({f1_text}); không có ứng viên nào khác cùng F1 này (FPR = {fpr_text})."
    elif len(tied_both) == 1:
        step = "fpr"
        reason = (f"{len(tied_f1)} ứng viên cùng F1 lớn nhất ({f1_text}); chọn ứng viên có FPR nhỏ nhất "
                  f"({fpr_text}).")
    else:
        step = "grid_order"
        reason = (f"{len(tied_both)} ứng viên hòa cả F1 ({f1_text}) lẫn FPR ({fpr_text}); chọn ứng viên đứng "
                  "trước trong lưới.")
    return {"position": best, "f1": _float_or_none(best_f1), "fpr": _float_or_none(best_fpr),
            "tied_on_f1": len(tied_f1), "tied_on_f1_and_fpr": len(tied_both),
            "tie_break_step": step, "reason": reason}


@dataclass(frozen=True)
class CandidateResult:
    """Kết quả chấm một ứng viên trên mọi run dev."""

    index: int                      # thứ tự trong lưới toàn cục (bắt đầu từ 0)
    position: int                   # thứ tự trong các ứng viên cùng thuật toán
    config: DetectorConfig
    evaluation: AlgorithmEvaluation
    f1: Fraction | None
    fpr: Fraction | None
    selected: bool = False


@dataclass(frozen=True)
class SearchResult:
    run_dir: Path
    frozen: dict[str, Any]
    grid_rows: list[dict[str, Any]]
    metadata: dict[str, Any]
    candidates: tuple[CandidateResult, ...]


GRID_COLUMNS = (
    "candidate_index", "algorithm", "grid_position", "params", "threshold", "window_ns", "bin_width_ns", "kappa",
    "theta_normal", "theta_scan", "p_detect", "p_false_alarm", "response_timeout_ns", "tp", "fp", "tn", "fn",
    "recall", "fpr", "precision", "f1", "latency_detected", "latency_median_ns", "latency_min_ns", "latency_max_ns",
    "missed", "unavailable", "early", "alerts_outside_window", "no_detector_result", "excluded_unknown",
    "unlabeled_pairs", "unlabeled_alerted_pairs", "selected",
)
_PARAM_COLUMNS = ("threshold", "window_ns", "bin_width_ns", "kappa", "theta_normal", "theta_scan", "p_detect",
                  "p_false_alarm", "response_timeout_ns")


def _grid_row(candidate: CandidateResult) -> dict[str, Any]:
    evaluation, config = candidate.evaluation, candidate.config
    confusion, metrics, latency, diag = (evaluation.confusion, evaluation.metrics, evaluation.latency,
                                         evaluation.diagnostics)
    row: dict[str, Any] = {
        "candidate_index": candidate.index, "algorithm": config.algorithm_id.value,
        "grid_position": candidate.position, "params": describe_config(config),
        **{name: getattr(config, name) for name in _PARAM_COLUMNS},
        "tp": confusion.tp, "fp": confusion.fp, "tn": confusion.tn, "fn": confusion.fn,
        "recall": metric_cell(metrics.recall), "fpr": metric_cell(_float_or_none(candidate.fpr)),
        "precision": metric_cell(metrics.precision), "f1": metric_cell(_float_or_none(candidate.f1)),
        "latency_detected": latency.detected, "latency_median_ns": metric_cell(latency.median_ns),
        "latency_min_ns": metric_cell(latency.min_ns), "latency_max_ns": metric_cell(latency.max_ns),
        "missed": latency.missed, "unavailable": latency.unavailable, "early": latency.early,
        "alerts_outside_window": diag.alerts_outside_window, "no_detector_result": diag.no_detector_result,
        "excluded_unknown": diag.excluded_unknown, "unlabeled_pairs": diag.unlabeled_pairs,
        "unlabeled_alerted_pairs": diag.unlabeled_alerted_pairs, "selected": int(candidate.selected),
    }
    return row


def _display_path(path: Path) -> str:
    """Đường dẫn tương đối so với gốc dự án (dùng ``/``); ngoài dự án thì giữ đường dẫn tuyệt đối."""
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(_REPO_ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


# --------------------------------------------------------------------------
# Tìm kiếm và khóa
# --------------------------------------------------------------------------
def run_search(config: SearchConfig, *, progress: Callable[[str], None] | None = None) -> SearchResult:
    """Chạy tìm kiếm trên manifest dev, ghi ba tệp kết quả và trả ``SearchResult``.

    Lỗi (``ExperimentError``/``ConfigError``/``InputError``, tiếng Việt): manifest hỏng hoặc không phải dev; thiếu đơn
    vị scan hoặc normal; ``collected_at`` ở tương lai; PCAP lỗi; thư mục kết quả đã tồn tại. Khi lỗi không để lại
    thư mục kết quả nào.
    """
    log = progress or (lambda message: None)
    now = config.now or datetime.now(timezone.utc)
    run_id = config.run_id or utc_text(now).replace("-", "").replace(":", "")
    validate_run_id(run_id)
    if (config.output_root / run_id).exists():
        raise ExperimentError(f"Thư mục kết quả đã tồn tại, không ghi đè: {config.output_root / run_id}")

    manifest = load_manifest(config.manifest_path, config.pcap_base_dir)
    if manifest.set_name != "dev":
        raise ExperimentError(f"Chỉ được tìm tham số trên manifest 'dev'; manifest này là '{manifest.set_name}'. "
                              "Không được tune trên dữ liệu test (tập test chỉ dùng ở bước đánh giá cuối, sau khi khóa tham số).")
    future = [run.run_id for run in manifest.runs if run.collected_at_utc > now]
    if future:
        raise ExperimentError("collected_at nằm ở tương lai so với thời điểm khóa (kiểm tra lại giờ UTC trong "
                              f"manifest): {', '.join(future)}.")
    counts = {label: sum(t.label is label for run in manifest.runs for t in run.ground_truths) for label in Label}
    if counts[Label.SCAN] == 0 or counts[Label.NORMAL] == 0:
        raise ExperimentError("Tập dev cần có cả đơn vị scan lẫn đơn vị normal đã gán nhãn (nhãn unknown không tính) "
                              f"để chọn tham số có nghĩa; hiện có scan={counts[Label.SCAN]}, "
                              f"normal={counts[Label.NORMAL]}.")

    grid = config.grid
    max_timeout_ns = max((c.response_timeout_ns for c in grid if c.algorithm_id is Algorithm.TRW), default=0)
    results: list[dict[str, tuple[PairResult, ...]]] = [{} for _ in grid]
    inputs: list[dict[str, Any]] = []
    window_warnings: list[str] = []
    for run in manifest.runs:
        log(f"Đọc và chạy {len(grid)} ứng viên trên run {run.run_id} ({run.data_origin}) ...")
        data = read_pcap_bytes(run)
        try:
            parsed = read_pcap(data)
        except InputError as exc:
            raise ExperimentError(f"Run '{run.run_id}': PCAP không đọc được: {exc}") from None
        summary, raw_attempts, _ = parsed
        window_warnings += check_label_windows(run, syn_time_ranges(raw_attempts), summary.end_ns, max_timeout_ns)
        for slot, pair_results in zip(results, run_candidates_on_pcap(parsed, grid, config.dedup_interval_ns)):
            slot[run.run_id] = pair_results
        inputs.append({"run_id": run.run_id, "pcap": run.pcap, "sha256": run.sha256, "bytes": len(data),
                       "packet_count": summary.packet_count, "data_origin": run.data_origin,
                       "collected_at": run.collected_at, "scenario": run.scenario.as_dict()})
        del data, parsed

    log("Chấm điểm các ứng viên bằng evaluate_runs ...")
    by_algorithm: dict[Algorithm, list[CandidateResult]] = {a: [] for a in Algorithm}
    for index, candidate in enumerate(grid):
        evaluation_runs = [EvaluationRun(run.run_id, {candidate.algorithm_id: results[index][run.run_id]},
                                         run.ground_truths) for run in manifest.runs]
        evaluation = evaluate_runs(evaluation_runs)[candidate.algorithm_id]
        group = by_algorithm[candidate.algorithm_id]
        group.append(CandidateResult(index, len(group), candidate, evaluation,
                                     f1_fraction(evaluation.confusion), fpr_fraction(evaluation.confusion)))

    selection: dict[str, Any] = {}
    chosen: set[int] = set()
    for algorithm in Algorithm:
        group = by_algorithm[algorithm]
        pick = select_best([c.evaluation.confusion for c in group])
        winner = group[pick["position"]]
        chosen.add(winner.index)
        confusion = winner.evaluation.confusion
        selection[algorithm.value] = {
            "candidate_index": winner.index, "grid_position": winner.position, "candidates_in_algorithm": len(group),
            "tp": confusion.tp, "fp": confusion.fp, "tn": confusion.tn, "fn": confusion.fn,
            "recall": winner.evaluation.metrics.recall, "precision": winner.evaluation.metrics.precision,
            **{key: pick[key] for key in ("f1", "fpr", "tied_on_f1", "tied_on_f1_and_fpr", "tie_break_step", "reason")},
        }
    candidates = tuple(sorted((replace(c, selected=c.index in chosen) for group in by_algorithm.values()
                               for c in group), key=lambda c: c.index))

    origin_counts = manifest.origin_counts()
    claims_allowed, claims_note = claims_assessment(origin_counts)
    git = ({"commit": config.commit, "working_tree_dirty": None, "note": "commit do cấu hình chỉ định"}
           if config.commit is not None else source_commit())
    frozen: dict[str, Any] = {
        "schema": FROZEN_SCHEMA,
        "set_name": manifest.set_name,
        "search_run_id": run_id,
        "manifest_sha256": manifest.manifest_sha256,
        "label_source": manifest.label_source,
        "grid_sha256": grid_sha256(grid),
        "grid_size": len(grid),
        "dedup_interval_ns": config.dedup_interval_ns,
        "frozen_at": utc_text(now),
        "commit": git["commit"],
        "working_tree_dirty": git["working_tree_dirty"],
        "data_origin_counts": origin_counts,
        "claims_allowed": claims_allowed,
        "claims_note": claims_note,
        "dev_run_ids": [run.run_id for run in manifest.runs],
        "dev_pcap_sha256": [run.sha256 for run in manifest.runs],
        "selection": selection,
        "params": {a.value: by_algorithm[a][selection[a.value]["grid_position"]].config.to_dict() for a in Algorithm},
    }
    frozen["content_sha256"] = sha256_hex(canonical_json(frozen))   # băm mọi trường (chưa có content_sha256)
    frozen_text = json_text(frozen)

    grid_rows = [_grid_row(candidate) for candidate in candidates]
    metadata = {
        "search_schema_version": SEARCH_SCHEMA_VERSION,
        "run_id": run_id,
        "created_at": utc_text(now),
        "set_name": manifest.set_name,
        "manifest": {"path": _display_path(config.manifest_path), "sha256": manifest.manifest_sha256,
                     "created_at": manifest.created_at, "label_source": manifest.label_source},
        "pcap_base_dir": _display_path(manifest.base_dir),
        "inputs": inputs,
        "data_origin_counts": origin_counts,
        "claims_allowed": claims_allowed,
        "claims_note": claims_note,
        "unit_counts": {label.value: counts[label] for label in Label},
        "grid": {"size": len(grid), "sha256": grid_sha256(grid),
                 "per_algorithm": {a.value: len(by_algorithm[a]) for a in Algorithm},
                 "max_trw_timeout_ns": max_timeout_ns},
        "dedup_interval_ns": config.dedup_interval_ns,
        "selection_rule": SELECTION_RULE,
        "selection": selection,
        "label_window_warnings": window_warnings,
        "frozen_params_file_sha256": sha256_hex(frozen_text),
        "git": git,
        "environment": environment_info(),
        "limitations": list(LIMITATIONS),
        "na_note": "N/A trong CSV nghĩa là mẫu số bằng 0 (không tính được).",
    }

    def write_files(directory: Path) -> None:
        write_csv(directory / "grid_results.csv", GRID_COLUMNS, grid_rows)
        # Ghi BYTE (không dùng write_text) để Windows không đổi LF thành CRLF: mã băm của tệp phải khớp chuỗi đã băm.
        (directory / "frozen_params.json").write_bytes(frozen_text.encode("utf-8"))
        (directory / "metadata.json").write_bytes(json_text(metadata).encode("utf-8"))

    run_dir = publish_directory(config.output_root, run_id, write_files)
    return SearchResult(run_dir, frozen, grid_rows, metadata, candidates)


# --------------------------------------------------------------------------
# Nạp tệp khóa
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class FrozenParams:
    """Nội dung ``frozen_params.json`` đã được xác minh mã băm và kiểm tra cấu trúc."""

    path: Path
    file_sha256: str
    data: dict[str, Any]
    configs: dict[Algorithm, DetectorConfig]
    frozen_at: datetime
    manifest_sha256: str
    dedup_interval_ns: int
    dev_run_ids: tuple[str, ...]
    dev_pcap_sha256: tuple[str, ...]
    claims_allowed: bool
    claims_note: str | None
    data_origin_counts: dict[str, int]
    commit: str | None
    search_run_id: str
    grid_sha256: str


_FROZEN_KEYS = ("schema", "set_name", "search_run_id", "manifest_sha256", "label_source", "grid_sha256", "grid_size",
                "dedup_interval_ns", "frozen_at", "commit", "working_tree_dirty", "data_origin_counts",
                "claims_allowed", "claims_note", "dev_run_ids", "dev_pcap_sha256", "selection", "params",
                "content_sha256")


def load_frozen(path: Path | str) -> FrozenParams:
    """Đọc ``frozen_params.json``, kiểm tra mã băm tự thân và cấu trúc; lỗi báo ``ExperimentError`` tiếng Việt.

    Mã băm bắt được việc sửa giá trị, thêm/xóa trường; định dạng lại khoảng trắng/thứ tự khóa thì không đổi
    mã băm (JSON được chuẩn tắc hóa trước khi băm). Đây là phát hiện sửa tay, không phải chữ ký số.
    """
    path = Path(path)
    raw = read_limited(path, MAX_FROZEN_BYTES, "tệp tham số đã khóa", ExperimentError)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ExperimentError(f"Tệp tham số đã khóa '{path}' không phải UTF-8.") from None
    data = parse_json_strict(text, f"Tệp tham số đã khóa '{path}'", ExperimentError)
    if not isinstance(data, dict):
        raise ExperimentError("Tệp tham số đã khóa phải là một đối tượng JSON.")
    stored = data.get("content_sha256")
    if not isinstance(stored, str):
        raise ExperimentError("Tệp tham số đã khóa thiếu content_sha256; không thể xác minh nguyên vẹn.")
    actual = sha256_hex(canonical_json({key: value for key, value in data.items() if key != "content_sha256"}))
    if actual != stored:
        raise ExperimentError("Tệp tham số đã khóa không còn nguyên vẹn: content_sha256 không khớp nội dung "
                              "(tệp đã bị sửa sau khi khóa). Không dùng tệp này; chạy lại param_search.")
    missing = [key for key in _FROZEN_KEYS if key not in data]
    unknown = sorted(set(data) - set(_FROZEN_KEYS))
    if missing or unknown:
        raise ExperimentError("Tệp tham số đã khóa sai cấu trúc"
                              + (f"; thiếu: {', '.join(missing)}" if missing else "")
                              + (f"; khóa lạ: {', '.join(unknown)}" if unknown else "") + ".")
    if data["schema"] != FROZEN_SCHEMA:
        raise ExperimentError(f"Tệp tham số đã khóa có schema {data['schema']!r}, cần {FROZEN_SCHEMA!r}.")
    if data["set_name"] != "dev":
        raise ExperimentError("Tham số chỉ được khóa từ tập 'dev'.")
    frozen_at = parse_utc_text(data["frozen_at"], "frozen_at", ExperimentError)
    dedup = data["dedup_interval_ns"]
    if not isinstance(dedup, int) or isinstance(dedup, bool) or dedup < 0:
        raise ExperimentError("dedup_interval_ns trong tệp khóa phải là số nguyên >= 0.")
    if not isinstance(data["claims_allowed"], bool):
        raise ExperimentError("claims_allowed trong tệp khóa phải là true/false.")
    run_ids, hashes = data["dev_run_ids"], data["dev_pcap_sha256"]
    if not (isinstance(run_ids, list) and run_ids and all(isinstance(item, str) for item in run_ids)):
        raise ExperimentError("dev_run_ids trong tệp khóa phải là danh sách chuỗi không rỗng.")
    if not (isinstance(hashes, list) and hashes and all(isinstance(item, str) and len(item) == 64 for item in hashes)):
        raise ExperimentError("dev_pcap_sha256 trong tệp khóa phải là danh sách mã SHA-256 không rỗng.")
    params = data["params"]
    if not isinstance(params, dict) or set(params) != {a.value for a in Algorithm}:
        raise ExperimentError("params trong tệp khóa phải có đúng ba thuật toán SW, CUSUM, TRW.")
    configs: dict[Algorithm, DetectorConfig] = {}
    for algorithm in Algorithm:
        config = config_from_dict(params[algorithm.value])
        if config.algorithm_id is not algorithm:
            raise ExperimentError(f"params[{algorithm.value}] chứa cấu hình của thuật toán khác.")
        configs[algorithm] = config
    counts = data["data_origin_counts"]
    if not isinstance(counts, dict):
        raise ExperimentError("data_origin_counts trong tệp khóa phải là đối tượng JSON.")
    unknown_origins = sorted(str(key) for key in counts if key not in DATA_ORIGINS)
    if unknown_origins:
        raise ExperimentError("data_origin_counts trong tệp khóa có nguồn dữ liệu lạ: "
                              + ", ".join(unknown_origins) + f" (chỉ nhận {', '.join(DATA_ORIGINS)}).")
    if not all(isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in counts.values()):
        raise ExperimentError("data_origin_counts trong tệp khóa phải có giá trị là số nguyên >= 0.")
    # KHÔNG tin cờ lưu sẵn: tính lại từ số run theo nguồn; cờ mâu thuẫn nghĩa là tệp bị làm giả (kể cả khi đã tính lại mã băm).
    expected_allowed, expected_note = claims_assessment(counts)
    if data["claims_allowed"] != expected_allowed:
        raise ExperimentError(f"claims_allowed={data['claims_allowed']} trong tệp khóa mâu thuẫn với data_origin_counts "
                              f"{counts} (tính lại ra {expected_allowed}); tệp khóa không đáng tin.")
    return FrozenParams(
        path=path, file_sha256=sha256_hex(raw), data=data, configs=configs, frozen_at=frozen_at,
        manifest_sha256=data["manifest_sha256"], dedup_interval_ns=dedup, dev_run_ids=tuple(run_ids),
        dev_pcap_sha256=tuple(hashes), claims_allowed=expected_allowed,
        claims_note=expected_note,       # lý do lấy từ phép tính lại, không lấy từ chuỗi lưu sẵn
        data_origin_counts=counts, commit=data["commit"], search_run_id=data["search_run_id"],
        grid_sha256=data["grid_sha256"])


# --------------------------------------------------------------------------
# Điểm vào
# --------------------------------------------------------------------------
def main() -> None:
    """Điểm vào khi chạy trực tiếp: dùng đường dẫn mặc định (hằng số ``DEFAULT_*``), không đọc dòng lệnh."""
    configure_output_encoding()
    config = SearchConfig(manifest_path=DEFAULT_MANIFEST_PATH, output_root=DEFAULT_OUTPUT_ROOT,
                          pcap_base_dir=DEFAULT_PCAP_BASE_DIR)
    try:
        result = run_search(config, progress=print)
    except (ExperimentError, ConfigError, InputError) as exc:
        print(f"LỖI: {exc}")
        raise SystemExit(1) from None
    print()
    for algorithm, info in result.frozen["selection"].items():
        print(f"{algorithm}: ứng viên #{info['candidate_index']} - {info['reason']}")
    if not result.frozen["claims_allowed"]:
        print(f"CẢNH BÁO (claims_allowed=false): {result.frozen['claims_note']}")
    for warning in result.metadata["label_window_warnings"]:
        print(f"CẢNH BÁO nhãn cửa sổ: {warning}")
    print(f"Đã khóa tham số tại: {result.run_dir / 'frozen_params.json'}")
    print("Chép NGUYÊN VẸN tệp này (không sửa) vào đường dẫn mặc định của final_experiment.py trước khi thu dữ liệu test.")


if __name__ == "__main__":
    main()
