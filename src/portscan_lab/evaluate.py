"""Tính metric đánh giá (TP/FP/TN/FN, Recall, FPR, Precision, F1, độ trễ) từ kết quả detector và nhãn độc lập.

Mô-đun này thuần tính toán: không đọc/ghi tệp, không tự sinh nhãn từ kết quả detector.

Đơn vị đánh giá là MỘT cặp (src_ip, dst_ip) trong MỘT phiên (``run_id``) có nhãn ``scan`` hoặc ``normal``.
Đơn vị "có cảnh báo" khi ``first_alert`` tồn tại VÀ ``start_ns <= first_alert.first_timestamp_ns < end_ns``
(đầu đóng, cuối mở). Detector chỉ giữ cảnh báo ĐẦU TIÊN của mỗi cặp; nếu nó rơi ngoài cửa sổ nhãn thì đơn vị
được coi là không cảnh báo (đếm ở ``alerts_outside_window``) dù có thể có cảnh báo khác trong cửa sổ.
Đó là giới hạn đã biết, không phải lỗi. Cặp có nhãn mà detector không trả kết quả (không có SYN) = không cảnh báo.
``UnitOutcome.first_alert_ns`` giữ thời điểm ``first_alert`` dù trong hay ngoài cửa sổ (để tra nguyên nhân FN);
``alert_ns`` chỉ có khi cảnh báo nằm trong cửa sổ. Nhãn được chuẩn hóa bằng ``Label(...)``: chuỗi hợp lệ
("scan", "normal", "unknown") được chấp nhận như enum, giá trị lạ gây ``InputError``.

Ví dụ tính tay (một phiên, 7 đơn vị có nhãn; cửa sổ nhãn nào cũng chứa các thời điểm nêu dưới đây):
    * 2 cặp scan có cảnh báo trong cửa sổ  -> TP = 2 (scan bắt đầu lúc 10 s, cảnh báo lúc 14 s và 16 s)
    * 1 cặp scan không có cảnh báo         -> FN = 1
    * 1 cặp normal có cảnh báo             -> FP = 1
    * 3 cặp normal không cảnh báo          -> TN = 3
    Recall = 2/(2+1) = 2/3; FPR = 1/(1+3) = 1/4; Precision = 2/(2+1) = 2/3; F1 = 2*2/(2*2+1+1) = 2/3.
    Độ trễ = 4 s và 6 s -> median 5 s; FN đếm vào ``missed`` và KHÔNG tham gia median.

Gộp nhiều phiên: ``evaluate_runs`` cộng dồn ma trận qua mọi ``EvaluationRun`` (micro/pooled). Muốn metric theo
nhóm kịch bản (ví dụ chỉ scan 32 cổng) thì người gọi truyền vào đúng tập phiên con.

Độ trễ là thời gian trong PCAP (không phải thời gian chạy máy). Độ trễ của TRW đã gồm thời gian chờ timeout phản hồi.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from statistics import median

from .models import Algorithm, GroundTruth, InputError, Label, PairResult


class Outcome(str, Enum):
    """Kết quả của một đơn vị trong ma trận nhầm lẫn."""

    TP = "TP"
    FP = "FP"
    TN = "TN"
    FN = "FN"


@dataclass(frozen=True)
class EvaluationRun:
    """Một phiên: kết quả detector (lấy thẳng từ ``AnalysisRun.results``) và nhãn độc lập của phiên đó."""

    run_id: str
    results: Mapping[Algorithm, Sequence[PairResult]]
    truths: Sequence[GroundTruth]


@dataclass(frozen=True)
class UnitOutcome:
    """Kết quả của một đơn vị; chủ dự án có thể đếm tay từng dòng này để kiểm tra."""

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
    """Mỗi metric là ``None`` (N/A) khi mẫu số bằng 0; không phải 0."""

    recall: float | None
    fpr: float | None
    precision: float | None
    f1: float | None


@dataclass(frozen=True)
class LatencySummary:
    """Độ trễ phát hiện (ns, thời gian trong PCAP) của các đơn vị TP."""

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
    """Các con số giúp người phân tích thấy dữ liệu nào không nằm trong ma trận."""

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


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def compute_metrics(confusion: Confusion) -> Metrics:
    """Recall, FPR, Precision, F1 từ ma trận nhầm lẫn; mẫu số 0 cho ``None``."""
    tp, fp, tn, fn = confusion.tp, confusion.fp, confusion.tn, confusion.fn
    return Metrics(_ratio(tp, tp + fn), _ratio(fp, fp + tn), _ratio(tp, tp + fp), _ratio(2 * tp, 2 * tp + fp + fn))


def _label(truth: GroundTruth) -> Label:
    """Chuẩn hóa nhãn về ``Label`` (chuỗi hợp lệ như "scan" được chấp nhận); nhãn lạ thì ``InputError``."""
    try:
        return Label(truth.label)
    except ValueError:
        raise InputError(f"Phiên {truth.run_id}, cặp {truth.pair}: nhãn '{truth.label}' không hợp lệ "
                         "(chỉ nhận scan, normal hoặc unknown, viết thường).") from None


def _validate(runs: Sequence[EvaluationRun]) -> None:
    """Kiểm tra đầu vào; sai thì ``InputError`` với thông báo tiếng Việt."""
    if not runs:
        raise InputError("Cần ít nhất một phiên (EvaluationRun) để đánh giá.")
    run_ids = [run.run_id for run in runs]
    if len(set(run_ids)) != len(run_ids):
        raise InputError("Có run_id bị trùng giữa các phiên; mỗi phiên phải có run_id riêng.")
    algorithms = set(runs[0].results)
    if not algorithms:
        raise InputError("Phiên không có kết quả của thuật toán nào để đánh giá.")
    for run in runs:
        if set(run.results) != algorithms:
            raise InputError(f"Phiên {run.run_id} có tập thuật toán khác các phiên còn lại.")
        for algorithm, results in run.results.items():
            pairs = [result.pair for result in results]
            if any(result.algorithm_id != algorithm for result in results):
                raise InputError(f"Phiên {run.run_id}: có PairResult có algorithm_id khác khóa {algorithm.value}.")
            if len(set(pairs)) != len(pairs):
                raise InputError(f"Phiên {run.run_id}: thuật toán {algorithm.value} có cặp bị trùng trong kết quả.")
        seen = set()
        for truth in run.truths:
            where = f"Phiên {run.run_id}, cặp {truth.pair}"
            label = _label(truth)
            if truth.run_id != run.run_id:
                raise InputError(f"{where}: nhãn có run_id '{truth.run_id}' khác run_id của phiên.")
            if truth.pair in seen:
                raise InputError(f"{where}: có hai nhãn cho cùng một cặp.")
            seen.add(truth.pair)
            if truth.start_ns >= truth.end_ns:
                raise InputError(f"{where}: start_ns phải nhỏ hơn end_ns.")
            if truth.scan_start_ns is not None:
                if label is not Label.SCAN:
                    raise InputError(f"{where}: chỉ nhãn scan mới được có scan_start_ns.")
                if not truth.start_ns <= truth.scan_start_ns < truth.end_ns:
                    raise InputError(f"{where}: scan_start_ns phải nằm trong [start_ns, end_ns).")


def _judge(run_id: str, truth: GroundTruth, result: PairResult | None) -> UnitOutcome:
    """Xếp một đơn vị scan/normal vào TP/FN/FP/TN và tính độ trễ nếu là TP."""
    alert = result.first_alert if result else None
    in_window = alert is not None and truth.start_ns <= alert.first_timestamp_ns < truth.end_ns
    alert_ns = alert.first_timestamp_ns if in_window else None
    label = _label(truth)
    scan = label is Label.SCAN
    outcome = (Outcome.TP if in_window else Outcome.FN) if scan else (Outcome.FP if in_window else Outcome.TN)
    latency = None
    if outcome is Outcome.TP and truth.scan_start_ns is not None and alert_ns >= truth.scan_start_ns:
        latency = alert_ns - truth.scan_start_ns
    return UnitOutcome(run_id, truth.pair, label, outcome, alert.first_timestamp_ns if alert else None, alert_ns,
                       latency, alert is not None and not in_window, result is not None)


def evaluate_runs(runs: Sequence[EvaluationRun]) -> dict[Algorithm, AlgorithmEvaluation]:
    """Đánh giá mọi thuật toán, gộp (cộng dồn) qua các phiên; khóa trả về theo thứ tự ``Algorithm.value``.

    Lỗi: ``InputError`` nếu đầu vào không hợp lệ (xem ``_validate``).
    """
    _validate(runs)
    evaluations = {}
    for algorithm in sorted(runs[0].results, key=lambda a: a.value):
        units, excluded_unknown, unlabeled, unlabeled_alerted = [], 0, 0, 0
        unavailable = early = 0   # TP không có độ trễ hợp lệ: nhãn thiếu scan_start_ns / cảnh báo sớm hơn scan_start_ns
        for run in sorted(runs, key=lambda r: r.run_id):
            by_pair = {result.pair: result for result in run.results[algorithm]}
            for truth in sorted(run.truths, key=lambda t: t.pair):
                if _label(truth) is Label.UNKNOWN:
                    excluded_unknown += 1
                    continue
                unit = _judge(run.run_id, truth, by_pair.get(truth.pair))
                units.append(unit)
                if unit.outcome is Outcome.TP and unit.latency_ns is None:
                    unavailable += truth.scan_start_ns is None
                    early += truth.scan_start_ns is not None
            labeled_pairs = {truth.pair for truth in run.truths}
            extra = [result for pair, result in by_pair.items() if pair not in labeled_pairs]
            unlabeled += len(extra)
            unlabeled_alerted += sum(result.first_alert is not None for result in extra)

        count = lambda outcome: sum(unit.outcome is outcome for unit in units)
        confusion = Confusion(count(Outcome.TP), count(Outcome.FP), count(Outcome.TN), count(Outcome.FN))
        values = tuple(sorted(unit.latency_ns for unit in units if unit.latency_ns is not None))
        latency = LatencySummary(
            detected=len(values), missed=confusion.fn,
            unavailable=unavailable, early=early, median_ns=float(median(values)) if values else None,
            min_ns=values[0] if values else None, max_ns=values[-1] if values else None, values_ns=values)
        evaluations[algorithm] = AlgorithmEvaluation(
            algorithm, confusion, compute_metrics(confusion), latency,
            Diagnostics(excluded_unknown, sum(not unit.had_detector_result for unit in units),
                        unlabeled, unlabeled_alerted, sum(unit.alert_outside_window for unit in units)),
            tuple(units))
    return evaluations
