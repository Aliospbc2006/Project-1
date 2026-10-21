from __future__ import annotations

import json
from pathlib import Path

import pytest

from portscan_lab.detectors import detect_sw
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
    """Tạo một attempt nhỏ để kiểm tra detector."""
    return Attempt(
        timestamp_ns=timestamp_ns,
        packet_index=packet_index,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=40000,
        dst_port=dst_port,
        tcp_seq=packet_index,
    )


def config(threshold: int, window_ns: int) -> DetectorConfig:
    return DetectorConfig(Algorithm.SW, threshold=threshold, window_ns=window_ns)


def result_by_pair(attempts: list[Attempt], cfg: DetectorConfig):
    """Tra kết quả theo cặp để assertion dễ đọc."""
    return {item.pair: item for item in detect_sw(attempts, cfg)}


def test_all_sw_oracles_from_existing_fixture() -> None:
    """Đối chiếu trực tiếp bốn ví dụ SW đặc tả mà không sửa fixture."""
    fixture_path = (
        Path(__file__).parents[1]
        / "data"
        / "fixtures"
        / "p02v2_algorithm_oracles.json"
    )
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    cases = [case for case in fixture["cases"] if case["algorithm"] == "SW"]
    assert len(cases) == 4

    for case in cases:
        data = case["input"]
        events = data["events"]
        built: list[Attempt] = []
        expected_pair = (SRC_A, DST_A)
        for index, event in enumerate(events):
            timestamp, *parts = event
            if len(parts) == 1:
                port = parts[0]
            elif parts[0] == "pair_a":
                expected_pair = (SRC_A, DST_A)
                port = parts[1]
            else:
                expected_pair = (SRC_B, DST_B)
                port = parts[1]
            built.append(
                attempt(
                    timestamp,
                    index,
                    port,
                    src_ip=expected_pair[0],
                    dst_ip=expected_pair[1],
                )
            )

        results = result_by_pair(built, config(data["K"], data["W"]))
        expected = case["expected"]
        if case["id"] == "sw_pair_isolation":
            pair_a = results[(SRC_A, DST_A)]
            pair_b = results[(SRC_B, DST_B)]
            assert pair_a.first_alert is not None
            assert pair_a.first_alert.first_timestamp_ns == expected["pair_a_alert_at"]
            assert pair_a.first_alert.evidence_index == 2
            assert pair_b.first_alert is None
            assert pair_a.max_score == 2
            assert pair_b.max_score == 1
        else:
            observed = results[(SRC_A, DST_A)]
            expected_alert_at = expected["alert_at"]
            if expected_alert_at is None:
                assert observed.first_alert is None
            else:
                assert observed.first_alert is not None
                assert observed.first_alert.first_timestamp_ns == expected_alert_at
                assert observed.first_alert.evidence_index == expected_alert_at
            assert observed.max_score == expected["active_distinct_ports"]


def test_duplicate_attempts_keep_port_active_until_last_copy_expires() -> None:
    attempts = [
        attempt(0, 0, 80),
        attempt(5, 1, 80),
        attempt(11, 2, 81),
        attempt(16, 3, 82),
    ]

    result = detect_sw(attempts, config(2, 10))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 11
    assert result.first_alert.evidence_index == 2
    assert result.first_alert.score == 2
    assert result.max_score == 2


def test_threshold_one_alerts_on_first_attempt() -> None:
    result = detect_sw([attempt(7, 9, 80)], config(1, 5))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 7
    assert result.first_alert.evidence_index == 9
    assert result.first_alert.score == 1
    assert result.max_score == 1


def test_empty_input_returns_empty_tuple() -> None:
    assert detect_sw([], config(2, 10)) == ()


def test_wrong_algorithm_and_config_type_raise_config_error() -> None:
    with pytest.raises(ConfigError, match="cấu hình SW"):
        detect_sw([], DetectorConfig(Algorithm.CUSUM, threshold=2, bin_width_ns=5, kappa=1))
    with pytest.raises(ConfigError, match="DetectorConfig"):
        detect_sw([], object())  # type: ignore[arg-type]


def test_non_attempt_and_unsorted_input_raise_input_error() -> None:
    with pytest.raises(InputError, match="Attempt"):
        detect_sw([object()], config(2, 10))  # type: ignore[list-item]
    with pytest.raises(InputError, match="thứ tự"):
        detect_sw([attempt(2, 2, 80), attempt(1, 3, 81)], config(2, 10))


def test_equal_timestamp_packet_indexes_must_be_stable() -> None:
    with pytest.raises(InputError, match="thứ tự"):
        detect_sw([attempt(2, 3, 80), attempt(2, 2, 81)], config(2, 10))


def test_only_first_alert_is_kept_and_maximum_covers_full_run() -> None:
    attempts = [
        attempt(0, 10, 80),
        attempt(1, 11, 81),
        attempt(2, 12, 82),
        attempt(20, 13, 83),
        attempt(21, 14, 84),
    ]

    result = detect_sw(attempts, config(2, 10))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 1
    assert result.first_alert.evidence_index == 11
    assert result.first_alert.alert_id == f"SW:{SRC_A}:{DST_A}:11"
    assert result.max_score == 3


def test_pair_results_and_alert_ids_are_deterministic() -> None:
    attempts = [
        attempt(0, 0, 80, src_ip=SRC_B, dst_ip=DST_B),
        attempt(1, 1, 81, src_ip=SRC_A, dst_ip=DST_A),
    ]

    first = detect_sw(attempts, config(2, 10))
    second = detect_sw(attempts, config(2, 10))

    assert tuple(item.pair for item in first) == ((SRC_A, DST_A), (SRC_B, DST_B))
    assert first == second


def test_repeated_port_does_not_realert_after_first_threshold_crossing() -> None:
    attempts = [attempt(0, 0, 80), attempt(1, 1, 81), attempt(2, 2, 82)]

    result = detect_sw(attempts, config(2, 10))[0]

    assert result.first_alert is not None
    assert result.first_alert.first_timestamp_ns == 1
    assert result.first_alert.evidence_index == 1
    assert result.max_score == 3
