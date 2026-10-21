from __future__ import annotations

import pytest

from portscan_lab.models import Attempt, InputError, ParseStatus, ParseSummary, Response, ResponseKind
from portscan_lab.normalize import TrialOutcome, normalize_events


def attempt(
    timestamp_ns: int,
    packet_index: int,
    *,
    src_port: int = 40000,
    dst_port: int = 443,
    tcp_seq: int = 7,
) -> Attempt:
    return Attempt(
        timestamp_ns=timestamp_ns,
        packet_index=packet_index,
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=src_port,
        dst_port=dst_port,
        tcp_seq=tcp_seq,
    )


def response(
    timestamp_ns: int,
    packet_index: int,
    *,
    src_port: int = 443,
    dst_port: int = 40000,
    ack_number: int = 8,
    kind: ResponseKind = ResponseKind.SYN_ACK,
) -> Response:
    return Response(
        timestamp_ns=timestamp_ns,
        packet_index=packet_index,
        src_ip="198.51.100.20",
        dst_ip="192.0.2.10",
        src_port=src_port,
        dst_port=dst_port,
        kind=kind,
        ack_number=ack_number,
    )


def test_sequence_wrap_and_reversed_tuple_match() -> None:
    request = attempt(10, 2, tcp_seq=0xFFFFFFFF)
    reply = response(15, 3, ack_number=0)

    result = normalize_events([request], [reply], capture_end_ns=20, response_timeout_ns=5)

    assert result.trials[0].outcome is TrialOutcome.SUCCESS
    assert result.trials[0].resolving_timestamp_ns == 15
    assert result.trials[0].resolving_packet_index == 3
    assert result.unmatched_responses == 0


def test_inclusive_deadline_and_rst_is_failure() -> None:
    result = normalize_events(
        [attempt(10, 1)],
        [response(15, 2, kind=ResponseKind.RST_ACK)],
        capture_end_ns=15,
        response_timeout_ns=5,
    )

    assert result.trials[0].outcome is TrialOutcome.FAILURE
    assert result.trials[0].timeout_timestamp_ns is None


def test_same_timestamp_packet_index_precedes_timeout_processing() -> None:
    old = attempt(0, 1, dst_port=443)
    new = attempt(10, 20, dst_port=444, tcp_seq=9)
    old_reply = response(10, 30)

    result = normalize_events(
        [new, old], [old_reply], capture_end_ns=10, response_timeout_ns=10
    )

    assert [(trial.attempt.dst_port, trial.outcome) for trial in result.trials] == [
        (443, TrialOutcome.SUCCESS),
        (444, TrialOutcome.CENSORED),
    ]


def test_late_and_duplicate_responses_resolve_once() -> None:
    result = normalize_events(
        [attempt(10, 1)],
        [response(15, 2), response(16, 3, kind=ResponseKind.RST_ACK), response(17, 4)],
        capture_end_ns=17,
        response_timeout_ns=5,
    )

    assert len(result.trials) == 1
    assert result.trials[0].outcome is TrialOutcome.SUCCESS
    assert result.unmatched_responses == 2


def test_attempt_past_capture_deadline_is_censored() -> None:
    result = normalize_events(
        [attempt(10, 1)], [], capture_end_ns=14, response_timeout_ns=5
    )

    assert result.trials[0].outcome is TrialOutcome.CENSORED
    assert result.trials[0].timeout_timestamp_ns is None


def test_deadline_equal_to_capture_end_is_timeout() -> None:
    result = normalize_events(
        [attempt(10, 1)], [], capture_end_ns=15, response_timeout_ns=5
    )

    assert result.trials[0].outcome is TrialOutcome.TIMEOUT
    assert result.trials[0].timeout_timestamp_ns == 15


def test_deduplication_uses_strict_interval_boundary() -> None:
    items = [attempt(10, 3), attempt(0, 1), attempt(9, 2)]

    result = normalize_events(items, [], capture_end_ns=20, dedup_interval_ns=10)

    assert [(item.timestamp_ns, item.packet_index) for item in result.attempts] == [
        (0, 1),
        (10, 3),
    ]
    assert result.duplicate_attempts == 1


def test_ignored_duplicate_does_not_move_dedup_anchor() -> None:
    result = normalize_events(
        [attempt(11, 3), attempt(0, 1), attempt(9, 2)],
        [],
        capture_end_ns=20,
        dedup_interval_ns=10,
    )

    assert [item.timestamp_ns for item in result.attempts] == [0, 11]
    assert result.duplicate_attempts == 1


def test_distinct_ports_and_sequences_are_kept_and_sorted() -> None:
    items = [
        attempt(8, 3, dst_port=82, tcp_seq=11),
        attempt(3, 2, dst_port=81, tcp_seq=10),
        attempt(1, 1, dst_port=80, tcp_seq=9),
    ]

    result = normalize_events(items, [], capture_end_ns=10, dedup_interval_ns=10)

    assert [item.dst_port for item in result.attempts] == [80, 81, 82]
    assert result.duplicate_attempts == 0


def test_repeated_port_with_unique_attempt_identity_is_kept() -> None:
    result = normalize_events(
        [attempt(0, 1, dst_port=80, tcp_seq=9), attempt(1, 2, dst_port=80, tcp_seq=10)],
        [],
        capture_end_ns=2,
    )

    assert [item.dst_port for item in result.attempts] == [80, 80]
    assert result.duplicate_attempts == 0


def test_out_of_order_inputs_are_processed_by_time_and_packet_index() -> None:
    items = [attempt(5, 9, dst_port=82), attempt(5, 2, dst_port=81), attempt(1, 8, dst_port=80)]

    result = normalize_events(items, [], capture_end_ns=10, dedup_interval_ns=0)

    assert [(item.timestamp_ns, item.packet_index) for item in result.attempts] == [
        (1, 8),
        (5, 2),
        (5, 9),
    ]


@pytest.mark.parametrize(
    "reply",
    [
        response(2, 2, src_port=444),
        response(2, 2, ack_number=9),
        response(0, 2),
    ],
)
def test_wrong_tuple_ack_or_pre_attempt_response_does_not_match(reply: Response) -> None:
    result = normalize_events(
        [attempt(1, 1)], [reply], capture_end_ns=3, response_timeout_ns=5
    )

    assert result.trials[0].outcome is TrialOutcome.CENSORED
    assert result.unmatched_responses == 1


def test_one_response_resolves_oldest_fifo_attempt_once() -> None:
    first = attempt(0, 1)
    second = attempt(1, 2)
    result = normalize_events(
        [second, first],
        [response(2, 3)],
        capture_end_ns=3,
        dedup_interval_ns=0,
        response_timeout_ns=10,
    )

    assert [trial.outcome for trial in result.trials] == [
        TrialOutcome.SUCCESS,
        TrialOutcome.CENSORED,
    ]
    assert result.trials[0].attempt is first


def test_response_at_capture_end_is_processed_before_timeout() -> None:
    result = normalize_events(
        [attempt(0, 1)],
        [response(5, 2)],
        capture_end_ns=5,
        response_timeout_ns=5,
    )

    assert result.trials[0].outcome is TrialOutcome.SUCCESS


def test_empty_capture_returns_empty_result() -> None:
    result = normalize_events([], [], capture_end_ns=0)

    assert result.attempts == ()
    assert result.trials == ()
    assert result.duplicate_attempts == result.unmatched_responses == 0


def test_empty_parse_summary_end_time_can_be_passed_to_normalizer() -> None:
    summary = ParseSummary(
        packet_count=0,
        byte_count=0,
        protocol_counts=(),
        start_ns=None,
        end_ns=None,
        skipped=(),
        status=ParseStatus.EMPTY,
    )

    result = normalize_events((), (), capture_end_ns=summary.end_ns)

    assert result.attempts == ()
    assert result.trials == ()
    assert result.duplicate_attempts == result.unmatched_responses == 0


@pytest.mark.parametrize(
    "attempts, responses",
    [([attempt(0, 1)], []), ([], [response(0, 1)])],
)
def test_missing_capture_end_is_rejected_when_events_exist(
    attempts: list[Attempt], responses: list[Response]
) -> None:
    with pytest.raises(InputError, match="None khi không có sự kiện"):
        normalize_events(attempts, responses, capture_end_ns=None)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"capture_end_ns": -1},
        {"capture_end_ns": True},
        {"capture_end_ns": 0, "dedup_interval_ns": -1},
        {"capture_end_ns": 0, "dedup_interval_ns": True},
        {"capture_end_ns": 0, "response_timeout_ns": 0},
        {"capture_end_ns": 0, "response_timeout_ns": False},
    ],
)
def test_invalid_time_configuration_is_rejected(kwargs: dict[str, object]) -> None:
    with pytest.raises(InputError):
        normalize_events([], [], **kwargs)


def test_event_after_capture_end_is_rejected() -> None:
    with pytest.raises(InputError, match="sau capture_end_ns"):
        normalize_events([attempt(1, 1)], [], capture_end_ns=0)
