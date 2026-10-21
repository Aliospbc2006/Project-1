"""Kiểm tra detector TRW dọc bằng các Trial tổng hợp có kết quả tính tay."""

from __future__ import annotations

from math import exp, isclose, isfinite, log, log1p, nextafter

import pytest

from portscan_lab.detectors import detect_trw
from portscan_lab.models import Algorithm, Attempt, ConfigError, DetectorConfig, InputError
from portscan_lab.normalize import Trial, TrialOutcome


def config(
    *,
    theta_normal: float = 0.9,
    theta_scan: float = 0.2,
    p_detect: float = 0.8,
    p_false_alarm: float = 0.05,
    timeout: int = 10,
) -> DetectorConfig:
    return DetectorConfig(
        Algorithm.TRW,
        theta_normal=theta_normal,
        theta_scan=theta_scan,
        p_detect=p_detect,
        p_false_alarm=p_false_alarm,
        response_timeout_ns=timeout,
    )


def trial(
    timestamp: int,
    packet_index: int,
    port: int,
    outcome: TrialOutcome,
    *,
    resolved_at: int | None = None,
    resolved_index: int | None = None,
    timeout_at: int | None = None,
    source: str = "192.0.2.10",
    destination: str = "198.51.100.20",
) -> Trial:
    return Trial(
        Attempt(timestamp, packet_index, source, destination, 40000, port, packet_index),
        outcome,
        resolved_at,
        resolved_index,
        timeout_at,
    )


def test_likelihood_increments_match_hand_calculated_oracle() -> None:
    trials = [
        trial(0, 1, 80, TrialOutcome.SUCCESS, resolved_at=1, resolved_index=10),
        trial(2, 2, 81, TrialOutcome.FAILURE, resolved_at=3, resolved_index=11),
    ]

    result = detect_trw(trials, config())[0]

    expected = log(2 / 9) + log(8)
    assert isclose(result.max_score, expected, rel_tol=0, abs_tol=1e-14)
    assert result.first_alert is None


def test_timeout_and_failure_add_failure_increment_but_censored_is_ignored() -> None:
    trials = [
        trial(0, 1, 80, TrialOutcome.CENSORED),
        trial(1, 2, 81, TrialOutcome.FAILURE, resolved_at=2, resolved_index=20),
        trial(3, 3, 82, TrialOutcome.TIMEOUT, timeout_at=13),
        trial(4, 4, 83, TrialOutcome.CENSORED),
    ]

    result = detect_trw(trials, config())[0]

    assert isclose(result.max_score, 2 * log(8), rel_tol=0, abs_tol=1e-14)
    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 13
    assert result.first_alert.evidence_index == 3


def test_response_at_deadline_is_processed_before_timeout() -> None:
    # Một thất bại trước đó tạo điểm dương; phản hồi thành công cùng mốc
    # deadline được áp dụng trước rồi timeout mới đưa điểm trở lại phía scan.
    boundary = config()
    trials = [
        trial(0, 1, 80, TrialOutcome.FAILURE, resolved_at=1, resolved_index=10),
        trial(0, 2, 81, TrialOutcome.TIMEOUT, timeout_at=10),
        trial(1, 3, 82, TrialOutcome.SUCCESS, resolved_at=10, resolved_index=50),
    ]

    result = detect_trw(trials, boundary)[0]

    assert result.first_alert is None
    assert isclose(result.max_score, log(128 / 9), rel_tol=0, abs_tol=1e-14)


def test_response_events_at_deadline_precede_timeout_evidence() -> None:
    trials = [
        trial(0, 1, 80, TrialOutcome.FAILURE, resolved_at=1, resolved_index=10),
        trial(0, 2, 81, TrialOutcome.TIMEOUT, timeout_at=10),
        trial(1, 3, 82, TrialOutcome.FAILURE, resolved_at=10, resolved_index=50),
    ]

    result = detect_trw(trials, config())[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 10
    assert result.first_alert.evidence_index == 50


def test_observations_are_applied_in_resolution_order() -> None:
    boundary = config(theta_normal=0.75, theta_scan=0.25,
                      p_detect=0.75, p_false_alarm=0.25, timeout=30)
    # Attempt thành công đầu tiên chỉ được biết sau hai thất bại của attempt sau.
    trials = [
        trial(0, 1, 80, TrialOutcome.SUCCESS, resolved_at=20, resolved_index=20),
        trial(1, 2, 81, TrialOutcome.FAILURE, resolved_at=2, resolved_index=21),
        trial(2, 3, 82, TrialOutcome.FAILURE, resolved_at=3, resolved_index=22),
    ]

    result = detect_trw(trials, boundary)[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 2
    assert result.first_alert.evidence_index == 21
    assert isclose(result.first_alert.score, log(3), rel_tol=0, abs_tol=1e-14)


def test_threshold_equalities_alert_and_reset_inclusively() -> None:
    boundary = config(theta_normal=0.75, theta_scan=0.25,
                      p_detect=0.75, p_false_alarm=0.25)
    upper = detect_trw(
        [trial(0, 1, 80, TrialOutcome.FAILURE, resolved_at=1, resolved_index=10)],
        boundary,
    )[0]
    lower_then_alert = detect_trw(
        [
            trial(0, 1, 80, TrialOutcome.SUCCESS, resolved_at=1, resolved_index=10),
            trial(2, 2, 81, TrialOutcome.FAILURE, resolved_at=3, resolved_index=11),
        ],
        boundary,
    )[0]

    assert upper.first_alert is not None
    assert upper.first_alert.score == upper.first_alert.threshold == log(3)
    assert lower_then_alert.first_alert is not None
    assert lower_then_alert.first_alert.score == log(3)
    assert lower_then_alert.first_alert.first_timestamp_ns == 3


def test_unique_port_uses_earliest_trial_even_when_it_is_censored() -> None:
    trials = [
        trial(0, 1, 80, TrialOutcome.CENSORED),
        trial(1, 2, 80, TrialOutcome.FAILURE, resolved_at=2, resolved_index=20),
    ]

    result = detect_trw(trials, config())[0]

    assert result.first_alert is None
    assert result.max_score == 0


def test_pairs_have_independent_state_and_results_are_sorted() -> None:
    trials = [
        trial(0, 1, 80, TrialOutcome.FAILURE, resolved_at=1, resolved_index=10,
              source="192.0.2.11"),
        trial(1, 2, 80, TrialOutcome.FAILURE, resolved_at=2, resolved_index=11,
              source="192.0.2.10"),
        trial(2, 3, 81, TrialOutcome.FAILURE, resolved_at=3, resolved_index=12,
              source="192.0.2.10"),
    ]

    results = detect_trw(trials, config())

    assert [result.pair[0] for result in results] == ["192.0.2.10", "192.0.2.11"]
    assert results[0].first_alert is not None
    assert results[0].first_alert.evidence_index == 12
    assert results[1].first_alert is None
    assert isclose(results[0].max_score, 2 * log(8), rel_tol=0, abs_tol=1e-14)
    assert isclose(results[1].max_score, log(8), rel_tol=0, abs_tol=1e-14)


def test_empty_input_returns_no_pairs() -> None:
    assert detect_trw([], config()) == ()


def test_invalid_config_and_items_are_rejected() -> None:
    with pytest.raises(ConfigError):
        detect_trw([], object())  # type: ignore[arg-type]
    with pytest.raises(ConfigError):
        detect_trw([], DetectorConfig(Algorithm.SW, threshold=2, window_ns=10))
    with pytest.raises(InputError):
        detect_trw([object()], config())  # type: ignore[list-item]


def test_malformed_and_out_of_order_trials_are_rejected() -> None:
    with pytest.raises(InputError):
        detect_trw([trial(0, 1, 80, TrialOutcome.SUCCESS)], config())
    with pytest.raises(InputError):
        detect_trw(
            [trial(0, 1, 80, TrialOutcome.TIMEOUT, timeout_at=9)], config()
        )
    with pytest.raises(InputError):
        detect_trw(
            [trial(0, 1, 80, TrialOutcome.CENSORED, timeout_at=10)], config()
        )
    with pytest.raises(InputError):
        detect_trw(
            [
                trial(1, 2, 80, TrialOutcome.CENSORED),
                trial(0, 3, 81, TrialOutcome.CENSORED),
            ],
            config(),
        )
    with pytest.raises(InputError):
        detect_trw(
            [trial(0, 1, 80, TrialOutcome.SUCCESS, resolved_at=True, resolved_index=2)],
            config(),
        )


def test_subnormal_false_alarm_probability_keeps_threshold_finite_and_alerts() -> None:
    cfg = config(p_false_alarm=5e-324)
    trials = [
        trial(i, i + 1, 1000 + i, TrialOutcome.FAILURE,
              resolved_at=i, resolved_index=1000 + i)
        for i in range(400)
    ]

    result = detect_trw(trials, cfg)[0]

    assert result.first_alert is not None
    assert isfinite(result.first_alert.threshold)
    assert isfinite(result.first_alert.score)
    assert result.first_alert.threshold == log(0.8) - log(5e-324)
    assert result.first_alert.score >= result.first_alert.threshold


def test_tiny_theta_difference_keeps_positive_failure_increment() -> None:
    cfg = config(theta_normal=1e-20, theta_scan=5e-21)
    result = detect_trw(
        [trial(0, 1, 80, TrialOutcome.FAILURE, resolved_at=0, resolved_index=10)],
        cfg,
    )[0]

    expected_increment = log1p((1e-20 - 5e-21) / (1 - 1e-20))
    assert expected_increment > 0
    assert result.max_score == expected_increment
    assert result.first_alert is None


def test_small_success_probability_uses_stable_increment_for_later_alert() -> None:
    cfg = config(
        theta_normal=0.75,
        theta_scan=1e-16,
        p_detect=0.8,
        p_false_alarm=0.8 * exp(-38.2),
    )
    trials = [
        trial(i, i + 1, 1000 + i, TrialOutcome.FAILURE,
              resolved_at=i, resolved_index=1000 + i)
        for i in range(27)
    ]
    trials.append(
        trial(27, 28, 1027, TrialOutcome.SUCCESS,
              resolved_at=27, resolved_index=1027)
    )
    trials.extend(
        trial(i, i + 1, 1000 + i, TrialOutcome.FAILURE,
              resolved_at=i, resolved_index=1000 + i)
        for i in range(28, 55)
    )

    result = detect_trw(trials, cfg)[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 54
    assert result.first_alert.evidence_index == 1054


def test_near_one_detection_probability_uses_stable_lower_threshold() -> None:
    cfg = config(
        theta_normal=0.75,
        theta_scan=0.25,
        p_detect=nextafter(1.0, 0.0),
        p_false_alarm=0.2,
    )
    trials = [
        trial(i, i + 1, 1000 + i, TrialOutcome.SUCCESS,
              resolved_at=i, resolved_index=1000 + i)
        for i in range(33)
    ]
    trials.extend(
        trial(i, i + 1, 1000 + i, TrialOutcome.FAILURE,
              resolved_at=i, resolved_index=1000 + i)
        for i in range(33, 67)
    )

    result = detect_trw(trials, cfg)[0]

    # Điểm sau 33 thành công nằm giữa B chính xác và B bị làm tròn về -36.04;
    # vì vậy điểm chưa được đặt lại và 34 thất bại vẫn chưa đủ để cảnh báo.
    assert result.first_alert is None
    assert 0 < result.max_score < log(cfg.p_detect / cfg.p_false_alarm)


def test_near_one_lower_threshold_does_not_create_false_reset_or_alert() -> None:
    cfg = config(
        theta_normal=0.9,
        theta_scan=0.2,
        p_detect=nextafter(1.0, 0.0),
        p_false_alarm=0.2,
    )
    trials = [
        trial(i, i + 1, 1000 + i, TrialOutcome.SUCCESS,
              resolved_at=i, resolved_index=1000 + i)
        for i in range(24)
    ]
    trials.append(
        trial(24, 25, 1024, TrialOutcome.FAILURE,
              resolved_at=24, resolved_index=1024)
    )

    result = detect_trw(trials, cfg)[0]

    assert result.first_alert is None
    assert result.max_score == 0

