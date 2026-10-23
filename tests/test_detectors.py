"""Kiểm tra SW, CUSUM, TRW: chạy oracle tính tay trong fixture và các ca biên."""

import json
from math import log
from pathlib import Path

import pytest

from portscan_lab.detectors import detect_cusum, detect_sw, detect_trw
from portscan_lab.models import Algorithm, Attempt, ConfigError, DetectorConfig, Trial, TrialOutcome

FIXTURE = json.loads((Path(__file__).parents[1] / "data/fixtures/p02v2_algorithm_oracles.json").read_text("utf-8"))
ORACLE = {case["id"]: case for case in FIXTURE["cases"]}
PAIR_A, PAIR_B = ("192.0.2.10", "198.51.100.20"), ("192.0.2.11", "198.51.100.21")
NAMED_PAIRS = {"pair_a": PAIR_A, "pair_b": PAIR_B}


def attempt(ts: int, index: int, port: int, pair=PAIR_A) -> Attempt:
    return Attempt(ts, index, pair[0], pair[1], 40000, port, index)


def build_attempts(events) -> list[Attempt]:
    """Đổi sự kiện của oracle ``[t, port]`` hoặc ``[t, "pair_x", port]`` thành Attempt (index = vị trí)."""
    out = []
    for index, event in enumerate(events):
        ts, *rest = event
        pair = NAMED_PAIRS[rest[0]] if len(rest) == 2 else PAIR_A
        out.append(attempt(ts, index, rest[-1], pair))
    return out


def by_pair(results) -> dict:
    return {r.pair: r for r in results}


def alert_at(result):
    """Thời điểm cảnh báo đầu tiên, hoặc None nếu không có cảnh báo."""
    return result.first_alert.first_timestamp_ns if result.first_alert else None


# ------------------------------------------------------------------ SW
def sw(threshold: int, window_ns: int) -> DetectorConfig:
    return DetectorConfig(Algorithm.SW, threshold=threshold, window_ns=window_ns)


@pytest.mark.parametrize("case_id", [i for i, c in ORACLE.items() if c["algorithm"] == "SW"])
def test_sw_oracles(case_id: str) -> None:
    case = ORACLE[case_id]
    data, expected = case["input"], case["expected"]
    results = by_pair(detect_sw(build_attempts(data["events"]), sw(data["K"], data["W"])))

    if case_id == "sw_pair_isolation":
        assert alert_at(results[PAIR_A]) == expected["pair_a_alert_at"]
        assert alert_at(results[PAIR_B]) == expected["pair_b_alert_at"]
    else:
        assert alert_at(results[PAIR_A]) == expected["alert_at"]
        assert results[PAIR_A].max_score == expected["active_distinct_ports"]


def test_sw_repeated_syn_keeps_port_active_until_last_copy_expires() -> None:
    # Cổng 80 được thử lúc 0 và 5 nên còn "hoạt động" tới t=15; lúc t=11 có 80 và 81 -> 2 cổng.
    result = detect_sw([attempt(0, 0, 80), attempt(5, 1, 80), attempt(11, 2, 81), attempt(16, 3, 82)], sw(2, 10))[0]

    assert (alert_at(result), result.first_alert.evidence_index, result.first_alert.score) == (11, 2, 2)


def test_sw_threshold_one_and_alert_id_and_int_score() -> None:
    alert = detect_sw([attempt(7, 9, 80)], sw(1, 5))[0].first_alert

    assert alert.alert_id == f"SW:{PAIR_A[0]}:{PAIR_A[1]}:9"
    assert type(alert.score) is int and alert.evidence_index == 9


def test_sw_keeps_first_alert_but_max_score_covers_whole_run() -> None:
    attempts = [attempt(0, 10, 80), attempt(1, 11, 81), attempt(2, 12, 82), attempt(20, 13, 83), attempt(21, 14, 84)]
    result = detect_sw(attempts, sw(2, 10))[0]

    assert (alert_at(result), result.first_alert.evidence_index, result.max_score) == (1, 11, 3)


def test_sw_results_sorted_by_pair_and_empty_input() -> None:
    results = detect_sw([attempt(0, 0, 80, PAIR_B), attempt(1, 1, 81, PAIR_A)], sw(2, 10))

    assert [r.pair for r in results] == [PAIR_A, PAIR_B]
    assert detect_sw([], sw(2, 10)) == ()


# ------------------------------------------------------------------ CUSUM
def cusum(threshold, bin_width_ns, kappa) -> DetectorConfig:
    return DetectorConfig(Algorithm.CUSUM, threshold=threshold, bin_width_ns=bin_width_ns, kappa=kappa)


@pytest.mark.parametrize("case_id", [i for i, c in ORACLE.items() if c["algorithm"] == "CUSUM"])
def test_cusum_oracles(case_id: str) -> None:
    case = ORACLE[case_id]
    data, expected = case["input"], case["expected"]
    results = by_pair(detect_cusum(build_attempts(data["attempts"]), cusum(data["h"], data["Delta"], data["kappa"])))

    if case_id == "cusum_pair_state_isolated":
        assert alert_at(results[PAIR_A]) == expected["pair_a_alert_at"]
        assert alert_at(results[PAIR_B]) == expected["pair_b_alert_at"]
        assert results[PAIR_B].max_score == 0
    else:
        assert alert_at(results[PAIR_A]) == expected["alert_at"]
    if case_id == "cusum_empty_bin_decay":
        # Bin 0 chốt 2, bin 1 rỗng giảm còn 1, bin 2 có 2 cổng mới: tạm thời 1+2-1 = 2 < h=3.
        assert results[PAIR_A].max_score == 2
    if case_id == "cusum_bin_boundary_and_equal_timestamps":
        assert results[PAIR_A].first_alert.score == expected["triggering_temporary_score"]


def test_cusum_late_pair_shares_the_run_origin() -> None:
    # Gốc bin là attempt đầu tiên của CẢ lượt chạy (t=0), không phải của từng cặp:
    # cặp B có t=9 (bin 0), t=10 và t=11 (bin 1) nên không đủ điểm.
    attempts = [attempt(0, 0, 100), attempt(9, 1, 80, PAIR_B), attempt(10, 2, 81, PAIR_B), attempt(11, 3, 82, PAIR_B)]
    pair_b = by_pair(detect_cusum(attempts, cusum(2, 10, 1)))[PAIR_B]

    assert pair_b.first_alert is None and pair_b.max_score == 1


def test_cusum_empty_bins_decay_to_zero_and_ports_count_once() -> None:
    # 3 cổng mới trong bin 0 (điểm tạm 2), rồi nhiều bin rỗng trừ hết; cổng 80 gặp lại không còn "mới".
    attempts = [attempt(0, 0, 80), attempt(1, 1, 81), attempt(2, 2, 82), attempt(1000, 3, 80)]
    result = detect_cusum(attempts, cusum(5, 10, 1))[0]

    assert result.max_score == 2 and result.first_alert is None


def test_cusum_score_types_follow_the_arithmetic() -> None:
    # kappa nguyên -> điểm nguyên; kappa thực -> điểm thực (script đối chiếu coi 3 khác 3.0).
    attempts = [attempt(0, 0, 80), attempt(1, 1, 81), attempt(2, 2, 82)]

    assert type(detect_cusum(attempts, cusum(2, 10, 1))[0].max_score) is int
    assert type(detect_cusum(attempts, cusum(2, 10, 0.5))[0].max_score) is float
    assert detect_cusum(attempts, cusum(2, 10, 0.5))[0].first_alert.alert_id == f"CUSUM:{PAIR_A[0]}:{PAIR_A[1]}:2"


# ------------------------------------------------------------------ TRW
def trw(theta_normal=0.9, theta_scan=0.2, p_detect=0.8, p_false_alarm=0.05) -> DetectorConfig:
    return DetectorConfig(Algorithm.TRW, theta_normal=theta_normal, theta_scan=theta_scan, p_detect=p_detect,
                          p_false_alarm=p_false_alarm, response_timeout_ns=10)


def trial(ts: int, index: int, port: int, outcome: TrialOutcome, event_ns=None, evidence=None, pair=PAIR_A) -> Trial:
    return Trial(attempt(ts, index, port, pair), outcome, event_ns, evidence)


def ok(ts, index, port, event_ns, evidence, pair=PAIR_A) -> Trial:
    return trial(ts, index, port, TrialOutcome.SUCCESS, event_ns, evidence, pair)


def fail(ts, index, port, event_ns, evidence, pair=PAIR_A) -> Trial:
    return trial(ts, index, port, TrialOutcome.FAILURE, event_ns, evidence, pair)


def timeout(ts, index, port, pair=PAIR_A) -> Trial:
    return trial(ts, index, port, TrialOutcome.TIMEOUT, ts + 10, index, pair)  # hạn = ts + 10


def test_trw_likelihood_increments_oracle() -> None:
    # Oracle trw_success_failure_likelihood: log(2/9) + log(8) = log(16/9).
    result = detect_trw([ok(0, 1, 80, 1, 10), fail(2, 2, 81, 3, 11)], trw())[0]

    assert result.max_score == pytest.approx(log(16 / 9), abs=1e-12) and result.first_alert is None


def test_trw_failure_and_timeout_add_positive_increment_censored_is_ignored() -> None:
    trials = [trial(0, 1, 80, TrialOutcome.CENSORED), fail(1, 2, 81, 2, 20), timeout(3, 3, 82),
              trial(4, 4, 83, TrialOutcome.CENSORED)]
    result = detect_trw(trials, trw())[0]

    assert result.max_score == pytest.approx(2 * log(8), abs=1e-12)
    # Cảnh báo ở lần TIMEOUT: thời điểm = hạn (3 + 10), bằng chứng = gói SYN.
    assert (alert_at(result), result.first_alert.evidence_index) == (13, 3)
    assert result.first_alert.alert_id == f"TRW:{PAIR_A[0]}:{PAIR_A[1]}:3"


def test_trw_response_at_deadline_is_processed_before_timeout() -> None:
    # Oracle trw_deadline_inclusive: tại t=10, phản hồi (idx 50) xử lý TRƯỚC timeout của SYN idx 2.
    trials = [fail(0, 1, 80, 1, 10), timeout(0, 2, 81), fail(1, 3, 82, 10, 50)]
    result = detect_trw(trials, trw())[0]

    assert (alert_at(result), result.first_alert.evidence_index) == (10, 50)


def test_trw_observations_are_applied_in_resolution_order_not_attempt_order() -> None:
    # SYN đầu tiên thành công nhưng chỉ biết lúc t=20, sau hai thất bại của các SYN sau.
    config = trw(theta_normal=0.75, theta_scan=0.25, p_detect=0.75, p_false_alarm=0.25)
    result = detect_trw([ok(0, 1, 80, 20, 20), fail(1, 2, 81, 2, 21), fail(2, 3, 82, 3, 22)], config)[0]

    assert (alert_at(result), result.first_alert.evidence_index) == (2, 21)
    assert result.first_alert.score == pytest.approx(log(3), abs=1e-12)


def test_trw_sprt_boundaries_alert_and_reset_inclusively() -> None:
    # Oracle trw_sprt_upper_and_lower_boundaries: với 0.75/0.25 thì A = log 3 và B = log(1/3) chính xác.
    config = trw(theta_normal=0.75, theta_scan=0.25, p_detect=0.75, p_false_alarm=0.25)
    upper = detect_trw([fail(0, 1, 80, 1, 10)], config)[0]
    reset = detect_trw([ok(0, 1, 80, 1, 10), fail(2, 2, 81, 3, 11)], config)[0]

    assert upper.first_alert.score == upper.first_alert.threshold == log(3)   # chạm A thì báo động
    # Thành công đầu đạt đúng B nên reset về 0; thất bại sau đó cộng từ 0 lên log 3 và báo động.
    assert reset.first_alert.score == log(3) and alert_at(reset) == 3
    assert reset.max_score == log(3)


def test_trw_resets_and_keeps_monitoring_after_lower_boundary() -> None:
    # Nhiều thành công liên tiếp luôn bị reset về 0 (điểm không chìm xuống âm sâu),
    # nên 2 thất bại sau đó vẫn đủ để vượt A.
    config = trw(theta_normal=0.75, theta_scan=0.25, p_detect=0.75, p_false_alarm=0.25)
    trials = [ok(i, i, 100 + i, i, i) for i in range(10)] + [fail(20, 20, 200, 21, 21)]
    result = detect_trw(trials, config)[0]

    assert alert_at(result) == 21


def test_trw_tie_at_exact_lower_threshold_keeps_original_rounding() -> None:
    # Ca "hòa" đúng ngưỡng: với 0.15/0.05/0.75/0.25 thì thành công đầu tiên cho
    # L = log(0.05/0.15) = log(1/3), về lý thuyết đúng bằng ngưỡng dưới log(0.25/0.75) nên phải
    # reset về 0. Số thực làm tròn khác nhau giữa log1p(tỉ số - 1) (dạng của bản gốc, được giữ
    # nguyên) và log(tỉ số) thuần: với log thuần L chênh ngưỡng 1 ULP (-1.0986122886681096 so với
    # -1.0986122886681098) nên KHÔNG reset và max_score ra 0, khác mã gốc. Kỳ vọng ở đây khớp
    # mã gốc fcaa963: có reset, rồi 3 thất bại cộng dồn từ 0 lên max_score = 0.3336769053306731
    # (chưa đạt ngưỡng báo động nên không có alert).
    config = trw(theta_normal=0.15, theta_scan=0.05, p_detect=0.75, p_false_alarm=0.25)
    trials = [ok(0, 1, 80, 1, 10), fail(2, 2, 81, 3, 11), fail(4, 3, 82, 5, 12), fail(6, 4, 83, 7, 13)]
    result = detect_trw(trials, config)[0]

    assert result.first_alert is None
    assert result.max_score == 0.3336769053306731


def test_trw_tie_at_exact_upper_threshold_keeps_original_log_formula() -> None:
    # Ca "hòa" ngưỡng TRÊN: với 0.25/0.2/0.8/0.75 thì một thất bại cho điểm = log(0.8/0.75),
    # về lý thuyết bằng ngưỡng trên nên phải báo động. Nhưng bản gốc tính ngưỡng trên bằng
    # công thức log1p, còn công thức `log` thuần của ``upper`` cho giá trị làm tròn khác nên
    # báo động. Kỳ vọng khớp mã gốc fcaa963: KHÔNG có alert, max_score = 0.06453852113757116.
    config = trw(theta_normal=0.25, theta_scan=0.2, p_detect=0.8, p_false_alarm=0.75)
    result = detect_trw([fail(0, 1, 80, 1, 10)], config)[0]

    assert result.first_alert is None
    assert result.max_score == 0.06453852113757116


def test_trw_lower_threshold_keeps_original_log1p_formula() -> None:
    # Khóa công thức ngưỡng DƯỚI ``lower = -log1p(...)``. Với 0.02/0.01/0.52/0.04, thành công
    # đầu tiên cho điểm -0.6931471805599453 còn ``lower`` của bản gốc là -0.6931471805599454
    # (thấp hơn 1 ULP do làm tròn) nên điểm KHÔNG chạm ngưỡng, không reset: điểm giữ âm, thất bại
    # kế tiếp cộng vào vẫn chưa dương, nên max_score = 0.0 (khớp mã gốc fcaa963). Nếu ``lower``
    # đổi sang `log` thuần thì ngưỡng bằng đúng điểm -> reset về 0, thất bại cộng từ 0 và
    # max_score ra 0.010152371464018007.
    config = trw(theta_normal=0.02, theta_scan=0.01, p_detect=0.52, p_false_alarm=0.04)
    result = detect_trw([ok(0, 1, 80, 1, 10), fail(2, 2, 81, 3, 11)], config)[0]

    assert result.first_alert is None
    assert result.max_score == 0.0


def test_trw_only_first_observation_per_port_counts_even_if_censored() -> None:
    trials = [trial(0, 1, 80, TrialOutcome.CENSORED), fail(1, 2, 80, 2, 20)]
    result = detect_trw(trials, trw())[0]

    assert result.first_alert is None and result.max_score == 0


def test_trw_pairs_are_independent_sorted_and_scores_are_float() -> None:
    trials = [fail(0, 1, 80, 1, 10, PAIR_B), fail(1, 2, 80, 2, 11), fail(2, 3, 81, 3, 12)]
    results = detect_trw(trials, trw())

    assert [r.pair for r in results] == [PAIR_A, PAIR_B]
    assert results[0].first_alert is not None and results[1].first_alert is None
    assert type(results[1].max_score) is float
    # Cặp chỉ có CENSORED vẫn xuất hiện với điểm 0.0.
    only_censored = detect_trw([trial(0, 1, 80, TrialOutcome.CENSORED)], trw())
    assert only_censored[0].max_score == 0.0 and type(only_censored[0].max_score) is float
    assert detect_trw([], trw()) == ()


# ------------------------------------------------------------------ Cấu hình
def test_detector_config_requires_own_fields_and_rejects_foreign_ones() -> None:
    with pytest.raises(ConfigError, match="SW cần tham số window_ns"):
        DetectorConfig(Algorithm.SW, threshold=2)
    with pytest.raises(ConfigError, match="SW không dùng tham số kappa"):
        DetectorConfig(Algorithm.SW, threshold=2, window_ns=10, kappa=1)
    with pytest.raises(ConfigError, match="TRW cần tham số p_detect"):
        DetectorConfig(Algorithm.TRW, theta_normal=0.9, theta_scan=0.2, p_false_alarm=0.05, response_timeout_ns=5)
