"""Kiểm tra ``normalize_events``: loại lặp, ghép phản hồi, TIMEOUT/CENSORED và các ca biên."""

import json
from pathlib import Path

from portscan_lab.models import Attempt, Response, ResponseKind, TrialOutcome
from portscan_lab.normalize import normalize_events

S = 1_000_000_000          # 1 giây tính bằng ns
CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
FIXTURE = json.loads((Path(__file__).parents[1] / "data/fixtures/p02v2_algorithm_oracles.json").read_text("utf-8"))
ORACLE = {case["id"]: case for case in FIXTURE["cases"]}


def syn(ts: int, index: int, dport: int = 80, seq: int = 100, sport: int = 40000) -> Attempt:
    return Attempt(ts, index, CLIENT, SERVER, sport, dport, seq)


def reply(ts: int, index: int, ack: int = 101, kind=ResponseKind.SYN_ACK,
          dport: int = 80, cport: int = 40000) -> Response:
    """Phản hồi từ server về client (cổng đảo chiều so với SYN)."""
    return Response(ts, index, SERVER, CLIENT, dport, cport, kind, ack)


def run(attempts, responses, end, **kw):
    """Chạy chuẩn hóa với timeout 5 s, trả ``(kết quả, danh sách (outcome, event_ns, evidence))``."""
    result = normalize_events(attempts, responses, capture_end_ns=end, response_timeout_ns=5 * S, **kw)
    return result, [(t.outcome, t.event_ns, t.evidence_index) for t in result.trials]


def test_success_and_failure_record_response_time_and_packet() -> None:
    _, trials = run([syn(0, 0), syn(0, 1, dport=81)],
                    [reply(S, 2), reply(2 * S, 3, kind=ResponseKind.RST_ACK, dport=81, ack=101)], 10 * S)

    assert trials == [(TrialOutcome.SUCCESS, S, 2), (TrialOutcome.FAILURE, 2 * S, 3)]


def test_ack_wraps_around_modulo_2_pow_32() -> None:
    # Oracle trw_sequence_wrap: seq = 2^32-1 thì ack = 0; seq sai một đơn vị thì không khớp.
    wrap = ORACLE["trw_sequence_wrap"]["input"]
    assert wrap["attempt"]["seq"] == 0xFFFFFFFF and wrap["response"]["ack"] == 0
    result, trials = run([syn(0, 0, seq=0xFFFFFFFF)], [reply(S, 1, ack=0)], 10 * S)
    assert trials == [(TrialOutcome.SUCCESS, S, 1)] and result.unmatched_responses == 0

    result, _ = run([syn(0, 0, seq=0xFFFFFFFF)], [reply(S, 1, ack=1)], 10 * S)
    assert result.unmatched_responses == 1


def test_reversed_tuple_must_match() -> None:
    # Oracle trw_reversed_tuple_required: sai cổng nguồn của phản hồi thì không ghép.
    result, trials = run([syn(0, 0)], [reply(S, 1, cport=40001)], 10 * S)

    assert result.unmatched_responses == 1
    assert trials == [(TrialOutcome.TIMEOUT, 5 * S, 0)]


def test_response_exactly_at_deadline_is_timely_and_late_one_is_not() -> None:
    # Oracle trw_deadline_inclusive: phản hồi tại đúng deadline (0 + 5 s) vẫn hợp lệ.
    _, on_time = run([syn(0, 0)], [reply(5 * S, 1)], 10 * S)
    result, late = run([syn(0, 0)], [reply(5 * S + 1, 1)], 10 * S)

    assert on_time == [(TrialOutcome.SUCCESS, 5 * S, 1)]
    assert late == [(TrialOutcome.TIMEOUT, 5 * S, 0)]   # timeout: bằng chứng là gói SYN
    assert result.unmatched_responses == 1


def test_same_timestamp_orders_by_packet_index() -> None:
    # Oracle trw_same_timestamp_packet_index_order: SYN mới (idx 20) cùng t=10 đứng trước
    # phản hồi (idx 30); phản hồi của SYN cũ tại đúng deadline vẫn thắng timeout.
    old, new = syn(0, 1, dport=443, seq=7), syn(10 * S, 20, dport=444, seq=9)
    response = reply(10 * S, 30, ack=8, dport=443)
    result = normalize_events([old, new], [response], capture_end_ns=10 * S, response_timeout_ns=10 * S)

    assert [(t.outcome, t.event_ns) for t in result.trials] == [
        (TrialOutcome.SUCCESS, 10 * S), (TrialOutcome.CENSORED, None)]


def test_response_before_its_syn_in_packet_order_is_unmatched() -> None:
    # Cùng timestamp nhưng gói phản hồi có packet_index NHỎ hơn SYN -> đến trước, không ghép.
    result, trials = run([syn(S, 5)], [reply(S, 4)], 10 * S)

    assert result.unmatched_responses == 1
    assert trials == [(TrialOutcome.TIMEOUT, 6 * S, 5)]


def test_duplicate_and_unmatched_responses_do_not_update_resolved_trial() -> None:
    # Oracle trw_late_or_duplicate_response_ignored: chỉ phản hồi đầu tiên có tác dụng.
    result, trials = run([syn(10 * S, 0)],
                         [reply(15 * S, 1), reply(16 * S, 2, kind=ResponseKind.RST_ACK), reply(17 * S, 3)],
                         20 * S)

    assert trials == [(TrialOutcome.SUCCESS, 15 * S, 1)]
    assert result.unmatched_responses == 2


def test_censored_when_deadline_after_capture_end_timeout_when_on_or_before() -> None:
    # Oracle trw_capture_censoring: hạn nằm sau cuối capture thì CENSORED (không phải thất bại).
    _, after = run([syn(10, 0)], [], 10 + 5 * S - 1)
    _, equal = run([syn(10, 0)], [], 10 + 5 * S)

    assert after == [(TrialOutcome.CENSORED, None, None)]
    assert equal == [(TrialOutcome.TIMEOUT, 10 + 5 * S, 0)]   # deadline đúng bằng cuối capture


def test_dedup_boundary_is_two_seconds_and_dropped_copy_does_not_move_reference() -> None:
    # Cách 1.999999999 s -> loại; đúng 2 s -> giữ.
    result, _ = run([syn(0, 0), syn(2 * S - 1, 1), syn(2 * S, 2)], [], 20 * S)
    assert [a.packet_index for a in result.attempts] == [0, 2] and result.duplicate_attempts == 1

    # Bản bị loại (t=1.5 s) không dời mốc: t=3 s cách mốc 0 là 3 s nên được giữ.
    result, _ = run([syn(0, 0), syn(S + S // 2, 1), syn(3 * S, 2)], [], 20 * S)
    assert [a.packet_index for a in result.attempts] == [0, 2]

    # Khác seq hoặc khác cổng không phải bản lặp.
    result, _ = run([syn(0, 0), syn(1, 1, seq=101), syn(2, 2, dport=81)], [], 20 * S)
    assert len(result.attempts) == 3 and result.duplicate_attempts == 0


def test_same_key_attempts_are_matched_first_in_first_out() -> None:
    # Hai SYN cùng khóa cách nhau 2 s (không bị loại lặp); phản hồi thứ nhất ghép SYN thứ nhất.
    _, trials = run([syn(0, 0), syn(2 * S, 1)],
                    [reply(3 * S, 2), reply(4 * S, 3, kind=ResponseKind.RST_ACK)], 20 * S)

    assert trials == [(TrialOutcome.SUCCESS, 3 * S, 2), (TrialOutcome.FAILURE, 4 * S, 3)]


def test_expired_attempt_is_skipped_so_response_goes_to_next_attempt() -> None:
    # SYN 0 hết hạn tại 5 s; phản hồi lúc 6 s thuộc về SYN thứ hai (t=3 s, hạn 8 s).
    _, trials = run([syn(0, 0), syn(3 * S, 1)], [reply(6 * S, 2)], 20 * S, dedup_interval_ns=S)

    assert trials == [(TrialOutcome.TIMEOUT, 5 * S, 0), (TrialOutcome.SUCCESS, 6 * S, 2)]


def test_input_not_in_time_order_is_sorted() -> None:
    result, trials = run([syn(4 * S, 7, dport=82), syn(0, 3, dport=80), syn(S, 5, dport=81)],
                         [reply(6 * S, 9, dport=81, ack=101), reply(S + 1, 8)], 20 * S)

    assert [a.packet_index for a in result.attempts] == [3, 5, 7]
    assert trials == [(TrialOutcome.SUCCESS, S + 1, 8), (TrialOutcome.SUCCESS, 6 * S, 9),
                      (TrialOutcome.TIMEOUT, 9 * S, 7)]


def test_empty_input_with_no_capture_end() -> None:
    result = normalize_events([], [], capture_end_ns=None)

    assert (result.attempts, result.trials, result.duplicate_attempts, result.unmatched_responses) == ((), (), 0, 0)
