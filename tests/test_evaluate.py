"""Kiểm tra metric đánh giá bằng số tính tay độc lập với công thức trong mã.

Mọi dữ liệu ở đây là TỔNG HỢP (kết quả detector và PCAP dựng bằng ``pcap_builder``),
KHÔNG phải dữ liệu lab thật và không phải bằng chứng hiệu quả thực tế của detector.
"""

import pytest

from pcap_builder import ACK, RST, SYN, make_pcap, reply, syn
from portscan_lab.analysis import analyze_pcap
from portscan_lab.evaluate import (
    Confusion, EvaluationRun, Outcome, compute_metrics, evaluate_runs,
)
from portscan_lab.models import Algorithm, Alert, DetectorConfig, GroundTruth, InputError, Label, PairResult

SW, CUSUM, TRW = Algorithm.SW, Algorithm.CUSUM, Algorithm.TRW
SCAN, NORMAL, UNKNOWN = Label.SCAN, Label.NORMAL, Label.UNKNOWN


def pair(i: int) -> tuple[str, str]:
    """Cặp giả thứ i: 10.0.0.i -> 10.0.1.1."""
    return f"10.0.0.{i}", "10.0.1.1"


def result(algorithm: Algorithm, i: int, alert_ns: int | None = None) -> PairResult:
    """PairResult của cặp i; ``alert_ns=None`` nghĩa là có SYN nhưng không cảnh báo."""
    alert = None if alert_ns is None else Alert(f"{algorithm.value}-{i}", pair(i), alert_ns, 1, 1, 0, algorithm)
    return PairResult(pair(i), alert, 0, algorithm)


def truth(i: int, label: Label, start: int = 0, end: int = 100, scan_start: int | None = None,
          run_id: str = "r1") -> GroundTruth:
    return GroundTruth(run_id, pair(i), start, end, label, scan_start)


def run(results: dict, truths: list, run_id: str = "r1") -> EvaluationRun:
    return EvaluationRun(run_id, results, truths)


def one(algorithm: Algorithm, results: list, truths: list):
    """Đánh giá một phiên một thuật toán và trả ``AlgorithmEvaluation`` của nó."""
    return evaluate_runs([run({algorithm: results}, truths)])[algorithm]


# ------------------------------------------------------------------ 1. ma trận cơ bản
def test_basic_confusion_two_algorithms() -> None:
    # Nhãn: P1..P4 scan, P5..P8 normal. P4 (scan) và P7 (normal) không có SYN nên không có trong kết quả.
    truths = [truth(1, SCAN), truth(2, SCAN), truth(3, SCAN), truth(4, SCAN),
              truth(5, NORMAL), truth(6, NORMAL), truth(7, NORMAL), truth(8, NORMAL)]
    sw_results = [result(SW, 1, 20), result(SW, 2, 30), result(SW, 3), result(SW, 5, 40),
                  result(SW, 6), result(SW, 8)]
    cusum_results = [result(CUSUM, 1, 20), result(CUSUM, 2), result(CUSUM, 3), result(CUSUM, 5),
                     result(CUSUM, 6), result(CUSUM, 8, 50)]
    evaluations = evaluate_runs([run({SW: sw_results, CUSUM: cusum_results}, truths)])

    # SW: TP = P1, P2 (2); FN = P3 (không cảnh báo) + P4 (vắng) (2); FP = P5 (1); TN = P6, P7 (vắng), P8 (3).
    sw = evaluations[SW]
    assert sw.confusion == Confusion(tp=2, fp=1, tn=3, fn=2)
    assert sw.metrics.recall == pytest.approx(2 / 4)
    assert sw.metrics.fpr == pytest.approx(1 / 4)
    assert sw.metrics.precision == pytest.approx(2 / 3)
    assert sw.metrics.f1 == pytest.approx(4 / 7)            # 2*2 / (2*2 + 1 + 2)
    assert sw.diagnostics.no_detector_result == 2           # P4 và P7
    # Mọi cảnh báo SW (@20, @30, @40) đều nằm trong [0, 100) nên KHÔNG có cảnh báo ngoài cửa sổ. Các đơn vị không có
    # cảnh báo (P3, P6: có kết quả nhưng không cảnh báo; P4, P7: không có kết quả) cũng không được tính là "ngoài cửa sổ".
    assert sw.diagnostics.alerts_outside_window == 0
    assert [u.alert_outside_window for u in sw.units] == [False] * 8
    assert [u.first_alert_ns for u in sw.units] == [20, 30, None, None, 40, None, None, None]   # P3 không cảnh báo, P4 vắng
    assert [u.outcome for u in sw.units] == [Outcome.TP, Outcome.TP, Outcome.FN, Outcome.FN,
                                             Outcome.FP, Outcome.TN, Outcome.TN, Outcome.TN]
    assert [u.had_detector_result for u in sw.units] == [True, True, True, False, True, True, False, True]

    # CUSUM: TP = P1 (1); FN = P2, P3, P4 (3); FP = P8 (1); TN = P5, P6, P7 (3).
    cusum = evaluations[CUSUM]
    assert cusum.confusion == Confusion(tp=1, fp=1, tn=3, fn=3)
    assert cusum.metrics.recall == pytest.approx(1 / 4)
    assert cusum.metrics.fpr == pytest.approx(1 / 4)
    assert cusum.metrics.precision == pytest.approx(1 / 2)
    assert cusum.metrics.f1 == pytest.approx(1 / 3)         # 2*1 / (2*1 + 1 + 3)
    assert cusum.diagnostics.no_detector_result == 2
    # Cảnh báo CUSUM (@20, @50) cũng trong cửa sổ [0, 100); P2..P4, P5..P7 không cảnh báo hoặc vắng -> không "ngoài cửa sổ".
    assert cusum.diagnostics.alerts_outside_window == 0
    assert [u.alert_outside_window for u in cusum.units] == [False] * 8


# ------------------------------------------------------------------ 2-3. công thức và mẫu số 0
def test_metric_formulas() -> None:
    # tp=3, fp=1, tn=5, fn=2: recall 3/5, fpr 1/6, precision 3/4, F1 = 6/(6+1+2) = 2/3.
    metrics = compute_metrics(Confusion(tp=3, fp=1, tn=5, fn=2))

    assert metrics.recall == pytest.approx(0.6)
    assert metrics.fpr == pytest.approx(1 / 6)
    assert metrics.precision == pytest.approx(0.75)
    assert metrics.f1 == pytest.approx(2 / 3)


@pytest.mark.parametrize("confusion, expected", [
    # Không có scan (tp=fn=0): recall N/A; precision và F1 có mẫu số > 0 nên là 0.0 (KHÔNG phải None).
    (Confusion(tp=0, fp=2, tn=3, fn=0), (None, 2 / 5, 0.0, 0.0)),
    # Không có normal (fp=tn=0): FPR N/A; precision 2/2, F1 = 4/(4+0+1).
    (Confusion(tp=2, fp=0, tn=0, fn=1), (2 / 3, None, 1.0, 4 / 5)),
    # tp=fp=0: precision N/A; F1 = 0/(0+0+2) = 0.
    (Confusion(tp=0, fp=0, tn=3, fn=2), (0.0, 0.0, None, 0.0)),
    # tp=fp=fn=0: recall, precision, F1 đều N/A; FPR = 0/4 = 0.
    (Confusion(tp=0, fp=0, tn=4, fn=0), (None, 0.0, None, None)),
    # Toàn bộ bằng 0: mọi metric N/A.
    (Confusion(tp=0, fp=0, tn=0, fn=0), (None, None, None, None)),
])
def test_zero_denominators_give_none(confusion: Confusion, expected: tuple) -> None:
    metrics = compute_metrics(confusion)

    # So sánh từng giá trị: None phải là None (không lẫn với 0.0), còn lại so gần đúng.
    for actual, want in zip((metrics.recall, metrics.fpr, metrics.precision, metrics.f1), expected):
        assert (actual is None) == (want is None)
        if want is not None:
            assert actual == pytest.approx(want)


# ------------------------------------------------------------------ 4. UNKNOWN
def test_unknown_is_excluded_and_counted() -> None:
    # P1 scan có cảnh báo (TP). P2 unknown có cảnh báo, P3 unknown vắng: cả hai bị loại khỏi ma trận.
    evaluation = one(SW, [result(SW, 1, 10), result(SW, 2, 10)],
                     [truth(1, SCAN), truth(2, UNKNOWN), truth(3, UNKNOWN)])

    assert evaluation.confusion == Confusion(tp=1, fp=0, tn=0, fn=0)
    assert len(evaluation.units) == 1
    assert evaluation.diagnostics.excluded_unknown == 2
    assert evaluation.diagnostics.unlabeled_pairs == 0        # P2 có nhãn (unknown) nên không phải "không nhãn"
    assert evaluation.diagnostics.no_detector_result == 0     # P3 unknown không tính vào đây


# ------------------------------------------------------------------ 5. biên cửa sổ
def test_window_boundaries_start_closed_end_open() -> None:
    # Cửa sổ [100, 200). A scan @100 -> TP; B scan @200 -> FN (ngoài); C scan @99 -> FN (ngoài);
    # D scan @199 -> TP; E normal @100 -> FP; F normal @200 -> TN (ngoài).
    truths = [truth(i, label, 100, 200) for i, label in
              [(1, SCAN), (2, SCAN), (3, SCAN), (4, SCAN), (5, NORMAL), (6, NORMAL)]]
    results = [result(SW, 1, 100), result(SW, 2, 200), result(SW, 3, 99), result(SW, 4, 199),
               result(SW, 5, 100), result(SW, 6, 200)]
    evaluation = one(SW, results, truths)

    assert evaluation.confusion == Confusion(tp=2, fp=1, tn=1, fn=2)
    assert evaluation.diagnostics.alerts_outside_window == 3       # B, C, F
    by_pair = {u.pair: u for u in evaluation.units}
    assert by_pair[pair(1)].alert_ns == 100 and not by_pair[pair(1)].alert_outside_window
    assert by_pair[pair(2)].alert_ns is None and by_pair[pair(2)].alert_outside_window
    assert by_pair[pair(3)].alert_ns is None and by_pair[pair(3)].alert_outside_window
    assert by_pair[pair(4)].alert_ns == 199
    assert by_pair[pair(6)].outcome is Outcome.TN and by_pair[pair(6)].alert_outside_window
    # first_alert_ns giữ thời điểm cảnh báo dù ngoài cửa sổ: B @200 (đúng end), C @99 (trước start); alert_ns thì None.
    assert (by_pair[pair(2)].first_alert_ns, by_pair[pair(2)].alert_ns) == (200, None)
    assert (by_pair[pair(3)].first_alert_ns, by_pair[pair(3)].alert_ns) == (99, None)
    assert (by_pair[pair(1)].first_alert_ns, by_pair[pair(1)].alert_ns) == (100, 100)
    assert (by_pair[pair(6)].first_alert_ns, by_pair[pair(6)].alert_ns) == (200, None)


# ------------------------------------------------------------------ 6. cặp không nhãn
def test_unlabeled_pairs_counted_with_and_without_alert() -> None:
    # P1 có nhãn; P7, P8, P9 không nhãn: P7 và P9 có cảnh báo, P8 không.
    results = [result(SW, 1, 10), result(SW, 7, 10), result(SW, 8), result(SW, 9, 20)]
    evaluation = one(SW, results, [truth(1, SCAN)])

    assert evaluation.confusion == Confusion(tp=1, fp=0, tn=0, fn=0)     # cặp không nhãn không vào ma trận
    assert evaluation.diagnostics.unlabeled_pairs == 3
    assert evaluation.diagnostics.unlabeled_alerted_pairs == 2


# ------------------------------------------------------------------ 7. độ trễ
def test_latency_odd_count_median() -> None:
    # scan_start = 100. Cảnh báo @150, @400, @200 -> độ trễ 50, 300, 100 -> sắp (50, 100, 300), median 100.
    truths = [truth(i, SCAN, 0, 1000, 100) for i in (1, 2, 3)]
    evaluation = one(SW, [result(SW, 1, 150), result(SW, 2, 400), result(SW, 3, 200)], truths)

    latency = evaluation.latency
    assert latency.values_ns == (50, 100, 300)
    assert (latency.median_ns, latency.min_ns, latency.max_ns) == (100.0, 50, 300)
    assert (latency.detected, latency.missed, latency.unavailable, latency.early) == (3, 0, 0, 0)


def test_latency_even_median_and_excluded_categories() -> None:
    # 4 TP hợp lệ: cảnh báo @150, @400, @200, @700, scan_start = 100 -> độ trễ 50, 300, 100, 600.
    # Sắp (50, 100, 300, 600): median = (100 + 300) / 2 = 200.
    # F1: scan không cảnh báo (FN) -> missed=1, KHÔNG vào median.
    # U1: TP nhưng nhãn thiếu scan_start_ns -> unavailable=1 (cảnh báo @500).
    # E1, E2: TP nhưng cảnh báo @50 và @10 sớm hơn scan_start=100 -> early=2.
    truths = [truth(i, SCAN, 0, 1000, 100) for i in (1, 2, 3, 4, 5, 7, 8)] + [truth(6, SCAN, 0, 1000, None)]
    results = [result(SW, 1, 150), result(SW, 2, 400), result(SW, 3, 200), result(SW, 4, 700),
               result(SW, 5), result(SW, 6, 500), result(SW, 7, 50), result(SW, 8, 10)]
    evaluation = one(SW, results, truths)

    latency = evaluation.latency
    assert evaluation.confusion == Confusion(tp=7, fp=0, tn=0, fn=1)
    assert latency.values_ns == (50, 100, 300, 600)
    assert (latency.median_ns, latency.min_ns, latency.max_ns) == (200.0, 50, 600)
    assert (latency.detected, latency.missed, latency.unavailable, latency.early) == (4, 1, 1, 2)
    # Đơn vị unavailable và early vẫn là TP nhưng không có latency_ns.
    by_pair = {u.pair: u for u in evaluation.units}
    assert by_pair[pair(6)].outcome is Outcome.TP and by_pair[pair(6)].latency_ns is None
    assert by_pair[pair(7)].outcome is Outcome.TP and by_pair[pair(7)].latency_ns is None
    assert by_pair[pair(1)].latency_ns == 50


def test_latency_without_tp_is_none() -> None:
    evaluation = one(SW, [result(SW, 1)], [truth(1, SCAN, 0, 1000, 100)])

    latency = evaluation.latency
    assert (latency.median_ns, latency.min_ns, latency.max_ns, latency.values_ns) == (None, None, None, ())
    assert (latency.detected, latency.missed) == (0, 1)


def test_latency_zero_when_alert_at_scan_start() -> None:
    evaluation = one(SW, [result(SW, 1, 100)], [truth(1, SCAN, 0, 1000, 100)])

    assert evaluation.latency.values_ns == (0,)         # cảnh báo đúng lúc scan_start: hợp lệ, không phải early
    assert evaluation.latency.early == 0


# ------------------------------------------------------------------ 8. gộp phiên và thứ tự
def test_pooling_runs_and_deterministic_order() -> None:
    # r1: P1, P2 scan có cảnh báo (TP=2); P3 normal không cảnh báo (TN=1).
    # r2: P1 scan không cảnh báo (FN=1); P2 normal có cảnh báo (FP=1); P3, P4 normal không cảnh báo (TN=2).
    # Gộp: TP=2, FN=1, FP=1, TN=3 -> recall 2/3, FPR 1/4, precision 2/3, F1 4/6.
    def r1_results(a): return [result(a, 1, 10), result(a, 2, 10), result(a, 3)]
    def r2_results(a): return [result(a, 1), result(a, 2, 10), result(a, 3), result(a, 4)]
    r1_truths = [truth(3, NORMAL), truth(2, SCAN), truth(1, SCAN)]                     # cố ý xáo trộn
    r2_truths = [truth(4, NORMAL, run_id="r2"), truth(2, NORMAL, run_id="r2"),
                 truth(3, NORMAL, run_id="r2"), truth(1, SCAN, run_id="r2")]
    runs = [
        run({a: r2_results(a) for a in (TRW, SW, CUSUM)}, r2_truths, "r2"),            # r2 đứng trước r1
        run({a: r1_results(a) for a in (TRW, SW, CUSUM)}, r1_truths, "r1"),
    ]
    evaluations = evaluate_runs(runs)

    assert list(evaluations) == [CUSUM, SW, TRW]                                        # theo Algorithm.value
    sw = evaluations[SW]
    assert sw.confusion == Confusion(tp=2, fp=1, tn=3, fn=1)
    assert sw.metrics.recall == pytest.approx(2 / 3)
    assert sw.metrics.fpr == pytest.approx(1 / 4)
    assert sw.metrics.precision == pytest.approx(2 / 3)
    assert sw.metrics.f1 == pytest.approx(4 / 6)
    assert [(u.run_id, u.pair) for u in sw.units] == [
        ("r1", pair(1)), ("r1", pair(2)), ("r1", pair(3)),
        ("r2", pair(1)), ("r2", pair(2)), ("r2", pair(3)), ("r2", pair(4))]


# ------------------------------------------------------------------ 9. InputError
def valid_run(run_id: str = "r1") -> EvaluationRun:
    return run({SW: [result(SW, 1, 10)]}, [truth(1, SCAN, scan_start=5, run_id=run_id)], run_id)


def bad_truths(*truths: GroundTruth) -> EvaluationRun:
    return run({SW: [result(SW, 1, 10)]}, list(truths))


@pytest.mark.parametrize("runs, message", [
    pytest.param([], "ít nhất một phiên", id="runs_rong"),
    pytest.param([valid_run(), valid_run()], "run_id bị trùng", id="run_id_trung"),
    pytest.param([bad_truths(truth(1, SCAN, run_id="khac"))], "khác run_id của phiên", id="truth_run_id_khac"),
    pytest.param([bad_truths(truth(1, SCAN), truth(1, NORMAL))], "hai nhãn", id="hai_nhan_cung_cap"),
    pytest.param([bad_truths(truth(1, SCAN, 100, 100))], "start_ns phải nhỏ hơn end_ns", id="start_bang_end"),
    pytest.param([bad_truths(truth(1, SCAN, 100, 50))], "start_ns phải nhỏ hơn end_ns", id="start_lon_hon_end"),
    pytest.param([bad_truths(truth(1, SCAN, 10, 100, scan_start=100))], "scan_start_ns phải nằm trong",
                 id="scan_start_bang_end"),
    pytest.param([bad_truths(truth(1, SCAN, 10, 100, scan_start=9))], "scan_start_ns phải nằm trong",
                 id="scan_start_truoc_start"),
    pytest.param([bad_truths(truth(1, NORMAL, scan_start=5))], "chỉ nhãn scan", id="scan_start_voi_normal"),
    pytest.param([bad_truths(truth(1, UNKNOWN, scan_start=5))], "chỉ nhãn scan", id="scan_start_voi_unknown"),
    pytest.param([valid_run(), run({CUSUM: [result(CUSUM, 1)]}, [truth(1, SCAN, run_id="r2")], "r2")],
                 "tập thuật toán khác", id="tap_thuat_toan_khac"),
    # Hai tập thuật toán CÓ GIAO nhau nhưng không bằng nhau: phiên 2 là siêu tập {SW, CUSUM} của phiên 1 {SW},
    # và chiều ngược lại (phiên 2 là tập con). Cả hai phải bị từ chối (không chỉ trường hợp rời nhau).
    pytest.param([valid_run(),
                  run({SW: [result(SW, 1)], CUSUM: [result(CUSUM, 1)]}, [truth(1, SCAN, run_id="r2")], "r2")],
                 "tập thuật toán khác", id="tap_thuat_toan_phien_2_la_sieu_tap"),
    pytest.param([run({SW: [result(SW, 1)], CUSUM: [result(CUSUM, 1)]}, [truth(1, SCAN)]), valid_run("r2")],
                 "tập thuật toán khác", id="tap_thuat_toan_phien_2_la_tap_con"),
    # Ba phiên r1, r2, r2: run_id trùng nằm ở phiên 2 và 3, KHÔNG liên quan phiên đầu.
    pytest.param([valid_run("r1"), valid_run("r2"), valid_run("r2")], "run_id bị trùng",
                 id="run_id_trung_khong_o_phien_dau"),
    pytest.param([run({SW: [result(CUSUM, 1)]}, [truth(1, SCAN)])], "algorithm_id", id="khoa_khac_algorithm_id"),
    pytest.param([run({SW: [result(SW, 1), result(SW, 1, 10)]}, [truth(1, SCAN)])], "cặp bị trùng",
                 id="pair_result_trung"),
    pytest.param([run({}, [truth(1, SCAN)])], "không có kết quả", id="khong_co_thuat_toan"),
    # Lỗi nằm ở phiên THỨ HAI / phần tử THỨ HAI (không chỉ kiểm phiên hoặc phần tử đầu).
    pytest.param([valid_run(), run({SW: [result(SW, 1), result(SW, 1, 10)]}, [truth(1, SCAN, run_id="r2")], "r2")],
                 "cặp bị trùng", id="pair_result_trung_o_phien_2"),
    pytest.param([valid_run(), run({SW: [result(SW, 1), result(CUSUM, 2)]}, [truth(1, SCAN, run_id="r2")], "r2")],
                 "algorithm_id", id="algorithm_id_sai_o_phan_tu_2_phien_2"),
    pytest.param([bad_truths(truth(1, UNKNOWN, 100, 100))], "start_ns phải nhỏ hơn end_ns", id="unknown_start_bang_end"),
    pytest.param([bad_truths(truth(1, "Scan"))], "không hợp lệ", id="nhan_sai_hoa_thuong"),
    pytest.param([bad_truths(truth(1, "foo"))], "không hợp lệ", id="nhan_la"),
])
def test_invalid_input_raises(runs: list, message: str) -> None:
    with pytest.raises(InputError, match=message):
        evaluate_runs(runs)


def test_valid_run_passes_validation() -> None:
    assert evaluate_runs([valid_run()])[SW].confusion == Confusion(tp=1, fp=0, tn=0, fn=0)


# ------------------------------------------------------------------ đếm cặp không nhãn, cặp đảo chiều, missed, nhãn dạng chuỗi
def test_unlabeled_counts_accumulate_across_runs() -> None:
    # r1: P1 scan có nhãn (có cảnh báo); P7 không nhãn có cảnh báo.            -> r1: không nhãn 1, có cảnh báo 1.
    # r2: chỉ P2 có nhãn. P1 KHÔNG có nhãn ở r2 (dù có nhãn ở r1) nên là không nhãn, có cảnh báo;
    #     P7 không nhãn có cảnh báo; P8 không nhãn, không cảnh báo.              -> r2: không nhãn 3, có cảnh báo 2.
    # Cộng dồn: unlabeled_pairs = 1 + 3 = 4; unlabeled_alerted_pairs = 1 + 2 = 3.
    r1 = run({SW: [result(SW, 1, 10), result(SW, 7, 10)]}, [truth(1, SCAN)], "r1")
    r2 = run({SW: [result(SW, 1, 10), result(SW, 2), result(SW, 7, 10), result(SW, 8)]},
             [truth(2, SCAN, run_id="r2")], "r2")
    evaluation = evaluate_runs([r1, r2])[SW]

    assert evaluation.diagnostics.unlabeled_pairs == 4
    assert evaluation.diagnostics.unlabeled_alerted_pairs == 3
    assert evaluation.confusion == Confusion(tp=1, fp=0, tn=0, fn=1)      # P1@r1 TP, P2@r2 FN


def test_reversed_pair_is_not_matched() -> None:
    # Nhãn ở (a, b) nhưng detector chỉ có kết quả và cảnh báo ở (b, a): hai cặp khác nhau.
    # -> đơn vị (a, b): không có kết quả => FN, no_detector_result = 1; cặp (b, a) không nhãn có cảnh báo => 1 và 1.
    a, b = pair(1)
    reversed_result = PairResult((b, a), Alert("x", (b, a), 10, 1, 1, 0, SW), 0, SW)
    evaluation = one(SW, [reversed_result], [truth(1, SCAN)])

    assert evaluation.confusion == Confusion(tp=0, fp=0, tn=0, fn=1)
    assert evaluation.diagnostics.no_detector_result == 1
    assert evaluation.diagnostics.unlabeled_pairs == 1
    assert evaluation.diagnostics.unlabeled_alerted_pairs == 1


def test_missed_equals_fn_and_ignores_fp() -> None:
    # P1 scan có cảnh báo (TP), P2 scan không (FN), P3 và P4 normal có cảnh báo (FP = 2).
    # missed phải bằng FN = 1 (KHÔNG cộng FP); detected = 1.
    truths = [truth(1, SCAN, scan_start=5), truth(2, SCAN), truth(3, NORMAL), truth(4, NORMAL)]
    evaluation = one(SW, [result(SW, 1, 20), result(SW, 2), result(SW, 3, 20), result(SW, 4, 30)], truths)

    assert evaluation.confusion == Confusion(tp=1, fp=2, tn=0, fn=1)
    assert (evaluation.latency.missed, evaluation.latency.detected) == (1, 1)


def test_scan_start_equal_to_window_start_is_valid() -> None:
    # scan_start = start_ns = 100 hợp lệ ([start_ns, end_ns) đầu đóng); cảnh báo @150 -> độ trễ 50.
    evaluation = one(SW, [result(SW, 1, 150)], [truth(1, SCAN, 100, 1000, scan_start=100)])

    assert evaluation.latency.values_ns == (50,)


@pytest.mark.parametrize("text, label", [("scan", SCAN), ("normal", NORMAL), ("unknown", UNKNOWN)])
def test_string_label_equals_enum_label(text: str, label: Label) -> None:
    # P1: có cảnh báo @10 và nhãn nằm [0, 100). Chuỗi hợp lệ phải cho kết quả y hệt enum.
    results = [result(SW, 1, 10)]
    by_string = one(SW, results, [truth(1, text)])
    by_enum = one(SW, results, [truth(1, label)])

    assert by_string == by_enum
    assert all(unit.label is label for unit in by_string.units)
    # scan + cảnh báo = TP; normal + cảnh báo = FP; unknown bị loại.
    expected = {SCAN: Confusion(1, 0, 0, 0), NORMAL: Confusion(0, 1, 0, 0), UNKNOWN: Confusion(0, 0, 0, 0)}
    assert by_string.confusion == expected[label]


def test_string_scan_label_with_scan_start_ns_accepted_like_enum() -> None:
    # Dữ liệu TỔNG HỢP: nhãn viết bằng CHUỖI "scan" kèm scan_start_ns=5 phải được chấp nhận (không InputError)
    # và cho kết quả y hệt nhãn enum Label.SCAN. Cảnh báo @20 trong [0, 100): TP; độ trễ tính tay = 20 - 5 = 15.
    results = [result(SW, 1, 20)]
    by_string = one(SW, results, [truth(1, "scan", scan_start=5)])
    by_enum = one(SW, results, [truth(1, SCAN, scan_start=5)])

    assert by_string == by_enum
    assert by_string.confusion == Confusion(tp=1, fp=0, tn=0, fn=0)
    assert by_string.latency.values_ns == (15,)
    assert by_string.units[0].label is SCAN


# ------------------------------------------------------------------ 10. tích hợp với PCAP tổng hợp
SCAN_SRC, NORMAL_SRC, TARGET = "192.0.2.10", "192.0.2.11", "198.51.100.20"
SECOND = 1_000_000_000


def integration_pcap() -> bytes:
    """PCAP tổng hợp: máy scan quét 10 cổng (mọi cổng đóng), máy bình thường chỉ vào cổng 80 hai lần."""
    records = []
    for k in range(10):   # SYN lúc 10,0 + 0,1*k giây; RST-ACK trả lời sau 10 ms
        port = 1000 + k
        records.append((10, k * 100_000, syn(SCAN_SRC, TARGET, 40000, port, seq=k)))
        records.append((10, k * 100_000 + 10_000, reply(RST | ACK, SCAN_SRC, TARGET, 40000, port, seq=k)))
    for j, usec in enumerate((50_000, 550_000)):   # hai SYN tới cùng cổng 80, được SYN-ACK
        records.append((10, usec, syn(NORMAL_SRC, TARGET, 50000 + j, 80, seq=500 + j)))
        records.append((10, usec + 10_000, reply(SYN | ACK, NORMAL_SRC, TARGET, 50000 + j, 80, seq=500 + j)))
    return make_pcap(sorted(records, key=lambda r: (r[0], r[1])))


def test_integration_with_synthetic_pcap() -> None:
    # SW: ngưỡng 5 cổng trong 10 s -> máy scan cảnh báo ở SYN thứ 5 (lúc 10,4 s); máy bình thường chỉ 1 cổng.
    # CUSUM: ngưỡng 20 CỐ Ý quá cao; máy scan chỉ tới điểm tối đa 10 - 0,5 = 9,5 < 20 nên bị bỏ sót (FN).
    # TRW: theta 0,8/0,2 nên mỗi RST cộng ln4 = 1,39; ngưỡng ln9 = 2,2 -> cảnh báo ở RST thứ 2 (10,11 s);
    #      máy bình thường chỉ 1 thành công (L = -1,39), không cảnh báo.
    configs = [
        DetectorConfig(SW, threshold=5, window_ns=10 * SECOND),
        DetectorConfig(CUSUM, threshold=20, bin_width_ns=SECOND, kappa=0.5),
        DetectorConfig(TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.9, p_false_alarm=0.1,
                       response_timeout_ns=SECOND),
    ]
    analysis = analyze_pcap(integration_pcap(), configs, commit="test")
    # Nhãn viết cứng theo cách dựng PCAP, KHÔNG lấy từ detector.
    truths = [
        GroundTruth("it", (SCAN_SRC, TARGET), 9 * SECOND, 20 * SECOND, SCAN, scan_start_ns=10 * SECOND),
        GroundTruth("it", (NORMAL_SRC, TARGET), 9 * SECOND, 20 * SECOND, NORMAL),
    ]
    evaluations = evaluate_runs([EvaluationRun("it", analysis.results, truths)])

    assert evaluations[SW].confusion == Confusion(tp=1, fp=0, tn=1, fn=0)
    assert evaluations[SW].latency.values_ns == (400_000_000,)           # 10,4 s - 10,0 s
    assert evaluations[CUSUM].confusion == Confusion(tp=0, fp=0, tn=1, fn=1)
    assert evaluations[CUSUM].latency.missed == 1 and evaluations[CUSUM].latency.median_ns is None
    assert evaluations[TRW].confusion == Confusion(tp=1, fp=0, tn=1, fn=0)
    assert evaluations[TRW].latency.values_ns == (110_000_000,)          # 10,11 s - 10,0 s (gồm chờ phản hồi)
    assert evaluations[SW].metrics.recall == 1.0 and evaluations[CUSUM].metrics.recall == 0.0
    assert all(e.metrics.fpr == 0.0 for e in evaluations.values())
    assert all(e.diagnostics.unlabeled_pairs == 0 for e in evaluations.values())
