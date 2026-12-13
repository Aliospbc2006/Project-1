from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from statistics import median

from .models import Algorithm, GroundTruth, InputError, Label, PairResult

class Outcome(str, Enum):
    TP = "TP"
    FP = "FP"
    TN = "TN"
    FN = "FN"

@dataclass(frozen=True)
class EvaluationRun:
    run_id: str
    results: Mapping[Algorithm, Sequence[PairResult]]
    truths: Sequence[GroundTruth]

@dataclass(frozen=True)
class UnitOutcome:
    run_id: str
    pair: tuple[str, str]
    label: Label
    outcome: Outcome
    first_alert_ns: int | None    # thời điểm first_alert của cặp, BẤT KỂ trong hay ngoài cửa sổ (để tra nguyên nhân FN)
    alert_ns: int | None          # thời điểm cảnh báo được tính (chỉ khi trong cửa sổ), ngược lại None
    latency_ns: int | None        # chỉ có với TP có scan_start_ns và cảnh báo không sớm hơn scan_start_ns
    alert_outside_window: bool    # có first_alert nhưng nằm ngoài [start_ns, end_ns)
    had_detector_result: bool     # cặp có xuất hiện trong kết quả detector (có SYN)

@dataclass(frozen=True)
class Confusion:
    tp: int
    fp: int
    tn: int
    fn: int

@dataclass(frozen=True)
class Metrics:
    recall: float | None
    fpr: float | None
    precision: float | None
    f1: float | None

@dataclass(frozen=True)
class LatencySummary:
    detected: int                 # số TP có độ trễ hợp lệ
    missed: int                   # số FN của đơn vị scan (quan sát bị kiểm duyệt phải, không vào median)
    unavailable: int              # TP nhưng nhãn thiếu scan_start_ns
    early: int                    # TP nhưng cảnh báo sớm hơn scan_start_ns (loại khỏi thống kê)
    median_ns: float | None
    min_ns: int | None
    max_ns: int | None
    values_ns: tuple[int, ...]    # các độ trễ hợp lệ, sắp tăng dần

@dataclass(frozen=True)
class Diagnostics:
    excluded_unknown: int           # đơn vị nhãn UNKNOWN bị loại
    no_detector_result: int         # đơn vị scan/normal mà detector không có kết quả
    unlabeled_pairs: int            # cặp có kết quả detector nhưng không có nhãn
    unlabeled_alerted_pairs: int    # trong số đó, số cặp có first_alert (FP tiềm ẩn)
    alerts_outside_window: int      # đơn vị có first_alert nằm ngoài cửa sổ nhãn

@dataclass(frozen=True)
class AlgorithmEvaluation:
    algorithm: Algorithm
    confusion: Confusion
    metrics: Metrics
    latency: LatencySummary
    diagnostics: Diagnostics
    units: tuple[UnitOutcome, ...]   # sắp theo (run_id, pair)

# Chia tử cho mẫu; trả None nếu mẫu bằng 0 để tránh lỗi chia 0.
def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None

# Tính Recall, FPR, Precision và F1 từ ma trận nhầm lẫn.
def compute_metrics(confusion: Confusion) -> Metrics:
    tp, fp, tn, fn = confusion.tp, confusion.fp, confusion.tn, confusion.fn
    return Metrics(_ratio(tp, tp + fn), _ratio(fp, fp + tn), _ratio(tp, tp + fp), _ratio(2 * tp, 2 * tp + fp + fn))

# Chuyển nhãn về kiểu Label; báo InputError nếu nhãn không hợp lệ.
def _label(truth: GroundTruth) -> Label:
    try:
        return Label(truth.label)
    except ValueError:
        raise InputError(f"Phiên {truth.run_id}, cặp {truth.pair}: nhãn '{truth.label}' không hợp lệ "
                         "(chỉ nhận scan, normal hoặc unknown, viết thường).") from None

# Kiểm tra tính hợp lệ của một nhãn GroundTruth.
def _validate_truth(run_id: str, truth: GroundTruth, seen_pairs: set[tuple[str, str]]) -> None:
    where = f"Phiên {run_id}, cặp {truth.pair}"
    label = _label(truth)
    if truth.run_id != run_id:
        raise InputError(f"{where}: nhãn có run_id '{truth.run_id}' khác run_id của phiên.")
    if truth.pair in seen_pairs:
        raise InputError(f"{where}: có hai nhãn cho cùng một cặp.")
    seen_pairs.add(truth.pair)
    if truth.start_ns >= truth.end_ns:
        raise InputError(f"{where}: start_ns phải nhỏ hơn end_ns.")
    if truth.scan_start_ns is None:
        return
    if label is not Label.SCAN:
        raise InputError(f"{where}: chỉ nhãn scan mới được có scan_start_ns.")
    if not truth.start_ns <= truth.scan_start_ns < truth.end_ns:
        raise InputError(f"{where}: scan_start_ns phải nằm trong [start_ns, end_ns).")

# Kiểm tra một phiên đánh giá: tập thuật toán, kết quả cặp và từng nhãn.
def _validate_run(run: EvaluationRun, expected_algorithms: set[Algorithm]) -> None:
    if set(run.results) != expected_algorithms:
        raise InputError(f"Phiên {run.run_id} có tập thuật toán khác các phiên còn lại.")
    for algorithm, results in run.results.items():
        pairs = [result.pair for result in results]
        if any(result.algorithm_id != algorithm for result in results):
            raise InputError(f"Phiên {run.run_id}: có PairResult có algorithm_id khác khóa {algorithm.value}.")
        if len(set(pairs)) != len(pairs):
            raise InputError(f"Phiên {run.run_id}: thuật toán {algorithm.value} có cặp bị trùng trong kết quả.")
    seen_pairs: set[tuple[str, str]] = set()
    for truth in run.truths:
        _validate_truth(run.run_id, truth, seen_pairs)

# Kiểm tra danh sách các phiên đầu vào trước khi tính điểm.
def _validate(runs: Sequence[EvaluationRun]) -> None:
    if not runs:
        raise InputError("Cần ít nhất một phiên (EvaluationRun) để đánh giá.")
    run_ids = [run.run_id for run in runs]
    if len(set(run_ids)) != len(run_ids):
        raise InputError("Có run_id bị trùng giữa các phiên; mỗi phiên phải có run_id riêng.")
    algorithms = set(runs[0].results)
    if not algorithms:
        raise InputError("Phiên không có kết quả của thuật toán nào để đánh giá.")
    for run in runs:
        _validate_run(run, algorithms)

# Xếp một cặp vào TP/FP/TN/FN và tính độ trễ phát hiện (nếu là TP).
def _judge(run_id: str, truth: GroundTruth, result: PairResult | None) -> UnitOutcome:
    alert = result.first_alert if result else None
    in_window = alert is not None and truth.start_ns <= alert.first_timestamp_ns < truth.end_ns
    alert_ns = alert.first_timestamp_ns if in_window else None
    label = _label(truth)
    if label is Label.SCAN:
        outcome = Outcome.TP if in_window else Outcome.FN
    else:
        outcome = Outcome.FP if in_window else Outcome.TN
    latency = None
    if outcome is Outcome.TP and truth.scan_start_ns is not None and alert_ns >= truth.scan_start_ns:
        latency = alert_ns - truth.scan_start_ns
    return UnitOutcome(
        run_id, truth.pair, label, outcome,
        alert.first_timestamp_ns if alert else None, alert_ns,
        latency, alert is not None and not in_window, result is not None,
    )

# Tổng hợp ma trận nhầm lẫn, metric, độ trễ và chẩn đoán cho một thuật toán.
def _evaluate_algorithm(algorithm: Algorithm, ordered_runs: list[EvaluationRun]) -> AlgorithmEvaluation:
    units: list[UnitOutcome] = []
    excluded_unknown = unlabeled = unlabeled_alerted = 0
    unavailable = early = 0   # TP không có độ trễ hợp lệ: thiếu scan_start_ns / báo sớm hơn scan_start_ns

    for run in ordered_runs:
        by_pair = {result.pair: result for result in run.results[algorithm]}
        for truth in sorted(run.truths, key=lambda t: t.pair):
            if _label(truth) is Label.UNKNOWN:
                excluded_unknown += 1
                continue
            unit = _judge(run.run_id, truth, by_pair.get(truth.pair))
            units.append(unit)
            if unit.outcome is Outcome.TP and unit.latency_ns is None:
                if truth.scan_start_ns is None:
                    unavailable += 1
                else:
                    early += 1
        labeled_pairs = {truth.pair for truth in run.truths}
        extra = [result for pair, result in by_pair.items() if pair not in labeled_pairs]
        unlabeled += len(extra)
        unlabeled_alerted += sum(result.first_alert is not None for result in extra)

    counts = Counter(unit.outcome for unit in units)
    confusion = Confusion(counts[Outcome.TP], counts[Outcome.FP], counts[Outcome.TN], counts[Outcome.FN])
    values = tuple(sorted(unit.latency_ns for unit in units if unit.latency_ns is not None))
    latency = LatencySummary(
        detected=len(values), missed=confusion.fn,
        unavailable=unavailable, early=early,
        median_ns=float(median(values)) if values else None,
        min_ns=values[0] if values else None, max_ns=values[-1] if values else None,
        values_ns=values,
    )
    diagnostics = Diagnostics(
        excluded_unknown, sum(not unit.had_detector_result for unit in units),
        unlabeled, unlabeled_alerted, sum(unit.alert_outside_window for unit in units),
    )
    return AlgorithmEvaluation(algorithm, confusion, compute_metrics(confusion), latency, diagnostics, tuple(units))

# Đánh giá gộp tất cả thuật toán qua mọi phiên EvaluationRun.
def evaluate_runs(runs: Sequence[EvaluationRun]) -> dict[Algorithm, AlgorithmEvaluation]:
    _validate(runs)
    ordered_runs = sorted(runs, key=lambda r: r.run_id)
    algorithms = sorted(runs[0].results, key=lambda a: a.value)
    return {algorithm: _evaluate_algorithm(algorithm, ordered_runs) for algorithm in algorithms}
