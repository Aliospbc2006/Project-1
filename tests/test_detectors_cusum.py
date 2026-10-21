from __future__ import annotations

import json
from pathlib import Path

import pytest

from portscan_lab.detectors import detect_cusum
from portscan_lab.models import (
    Algorithm,
    Attempt,
    ConfigError,
    DetectorConfig,
    InputError,
)


SRC_A = "192.0.2.10"
DST_A = "198.51.100.20"
SRC_B = "192.0.2.11"
DST_B = "198.51.100.21"


def attempt(
    timestamp_ns: int,
    packet_index: int,
    dst_port: int,
    *,
    src_ip: str = SRC_A,
    dst_ip: str = DST_A,
) -> Attempt:
    return Attempt(
        timestamp_ns=timestamp_ns,
        packet_index=packet_index,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000,
        dst_port=dst_port,
        tcp_seq=packet_index,
    )


def config(threshold: int | float, bin_width_ns: int, kappa: int | float) -> DetectorConfig:
    return DetectorConfig(
        Algorithm.CUSUM,
        threshold=threshold,
        bin_width_ns=bin_width_ns,
        kappa=kappa,
    )


def test_all_cusum_oracles_from_existing_fixture() -> None:
    fixture_path = (
        Path(__file__).parents[1]
        / "data"
        / "fixtures"
        / "p02v2_algorithm_oracles.json"
    )
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    cases = [case for case in fixture["cases"] if case["algorithm"] == "CUSUM"]
    assert len(cases) == 5

    for case in cases:
        data = case["input"]
        built: list[Attempt] = []
        for index, event in enumerate(data["attempts"]):
            if len(event) == 2:
                timestamp, port = event
                src_ip, dst_ip = SRC_A, DST_A
            else:
                timestamp, pair_name, port = event
                src_ip, dst_ip = (
                    (SRC_A, DST_A) if pair_name == "pair_a" else (SRC_B, DST_B)
                )
            built.append(attempt(timestamp, index, port, src_ip=src_ip, dst_ip=dst_ip))

        results = {
            item.pair: item
            for item in detect_cusum(
                built, config(data["h"], data["Delta"], data["kappa"])
            )
        }
        expected = case["expected"]
        if case["id"] == "cusum_pair_state_isolated":
            pair_a = results[(SRC_A, DST_A)]
            pair_b = results[(SRC_B, DST_B)]
            assert pair_a.first_alert is not None
            assert pair_a.first_alert.first_timestamp_ns == expected["pair_a_alert_at"]
            assert pair_a.first_alert.evidence_index == 3
            assert pair_b.first_alert is None
            assert pair_b.max_score == 0
        else:
            observed = results[(SRC_A, DST_A)]
            expected_alert_at = expected["alert_at"]
            if expected_alert_at is None:
                assert observed.first_alert is None
            else:
                assert observed.first_alert is not None
                assert observed.first_alert.first_timestamp_ns == expected_alert_at
            if case["id"] == "cusum_first_bin_exact_threshold":
                assert observed.first_alert is not None
                assert observed.first_alert.evidence_index == 2
                assert observed.first_alert.score == 2
                assert observed.max_score == 2
            elif case["id"] == "cusum_bin_boundary_and_equal_timestamps":
                assert observed.first_alert is not None
                assert observed.first_alert.evidence_index == 3
                assert observed.first_alert.score == 2
                assert observed.max_score == 2
            elif case["id"] == "cusum_empty_bin_decay":
                assert observed.first_alert is None
                assert observed.max_score == 2
            elif case["id"] == "cusum_ports_are_new_once_per_run":
                assert observed.first_alert is None
                assert observed.max_score == 1


def test_late_pair_uses_shared_run_origin_for_bin_alignment() -> None:
    attempts = [
        attempt(0, 0, 100),
        attempt(9, 1, 80, src_ip=SRC_B, dst_ip=DST_B),
        attempt(10, 2, 81, src_ip=SRC_B, dst_ip=DST_B),
        attempt(11, 3, 82, src_ip=SRC_B, dst_ip=DST_B),
    ]

    pair_b = next(
        item
        for item in detect_cusum(attempts, config(2, 10, 1))
        if item.pair == (SRC_B, DST_B)
    )

    assert pair_b.first_alert is None
    assert pair_b.max_score == 1


def test_exact_boundary_starts_new_bin_and_equal_timestamps_share_it() -> None:
    attempts = [
        attempt(0, 0, 80),
        attempt(9, 1, 81),
        attempt(10, 2, 82),
        attempt(10, 3, 83),
    ]

    result = detect_cusum(attempts, config(2, 10, 1))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 10
    assert result.first_alert.evidence_index == 3
    assert result.first_alert.score == 2


def test_large_empty_bin_gap_is_decayed_without_changing_maximum() -> None:
    attempts = [
        attempt(0, 0, 80),
        attempt(1, 1, 81),
        attempt(2, 2, 82),
        attempt(10**18, 3, 83),
    ]

    result = detect_cusum(attempts, config(4, 10, 1))[0]

    assert result.first_alert is None
    assert result.max_score == 2


def test_extreme_timestamp_gap_saturates_before_float_overflow() -> None:
    attempts = [attempt(0, 0, 80), attempt(10**400, 1, 81)]

    result = detect_cusum(attempts, config(2, 1, 0.5))[0]

    assert result.first_alert is None
    assert result.max_score == 0.5


def test_very_large_but_finite_float_gap_keeps_expected_decay() -> None:
    attempts = [attempt(0, 0, 80), attempt(10**300, 1, 81)]

    result = detect_cusum(attempts, config(2, 1, 0.5))[0]

    assert result.first_alert is None
    assert result.max_score == 0.5


def test_extreme_gap_with_subnormal_kappa_decays_without_division() -> None:
    attempts = [attempt(0, 0, 80), attempt(10**400, 1, 81)]

    result = detect_cusum(attempts, config(2, 1, 5e-324))[0]

    assert result.first_alert is None
    assert result.max_score == 1


def test_repeated_port_across_bins_does_not_count_again() -> None:
    attempts = [
        attempt(0, 0, 80),
        attempt(10, 1, 80),
        attempt(11, 2, 80),
        attempt(12, 3, 81),
    ]

    result = detect_cusum(attempts, config(2, 10, 1))[0]

    assert result.first_alert is None
    assert result.max_score == 0


def test_k_like_threshold_triggers_when_new_port_count_reaches_h() -> None:
    attempts = [attempt(0, 4, 80), attempt(1, 5, 81), attempt(2, 6, 82)]

    result = detect_cusum(attempts, config(2, 10, 1))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 2
    assert result.first_alert.evidence_index == 6
    assert result.first_alert.score == 2
    assert result.first_alert.algorithm_id is Algorithm.CUSUM
    assert result.first_alert.alert_id == f"CUSUM:{SRC_A}:{DST_A}:6"


def test_empty_input_returns_empty_tuple() -> None:
    assert detect_cusum([], config(2, 10, 1)) == ()


def test_wrong_algorithm_and_config_type_raise_config_error() -> None:
    with pytest.raises(ConfigError, match="cấu hình CUSUM"):
        detect_cusum([], DetectorConfig(Algorithm.SW, threshold=2, window_ns=10))
    with pytest.raises(ConfigError, match="DetectorConfig"):
        detect_cusum([], object())  # type: ignore[arg-type]


def test_invalid_events_and_order_raise_input_error() -> None:
    with pytest.raises(InputError, match="Attempt"):
        detect_cusum([object()], config(2, 10, 1))  # type: ignore[list-item]
    with pytest.raises(InputError, match="thứ tự"):
        detect_cusum([attempt(2, 2, 80), attempt(1, 3, 81)], config(2, 10, 1))
    with pytest.raises(InputError, match="thứ tự"):
        detect_cusum([attempt(2, 3, 80), attempt(2, 2, 81)], config(2, 10, 1))


def test_first_alert_is_kept_while_maximum_covers_the_full_run() -> None:
    attempts = [
        attempt(0, 0, 80),
        attempt(10, 1, 81),
        attempt(11, 2, 82),
        attempt(12, 3, 83),
    ]

    result = detect_cusum(attempts, config(0.5, 10, 0.5))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 0
    assert result.first_alert.evidence_index == 0
    assert result.first_alert.score == 0.5
    assert result.max_score == 3


def test_results_are_sorted_and_deterministic() -> None:
    attempts = [
        attempt(0, 0, 80, src_ip=SRC_B, dst_ip=DST_B),
        attempt(1, 1, 81, src_ip=SRC_A, dst_ip=DST_A),
    ]

    first = detect_cusum(attempts, config(1, 10, 0.5))
    second = detect_cusum(iter(attempts), config(1, 10, 0.5))

    assert tuple(item.pair for item in first) == ((SRC_A, DST_A), (SRC_B, DST_B))
    assert first == second
