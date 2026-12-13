from __future__ import annotations

from collections import defaultdict, deque

from .models import Attempt, NormalizationResult, ResponseKind, Trial, TrialOutcome

DEFAULT_DEDUP_INTERVAL_NS = 2_000_000_000     # SYN gửi lại cùng khóa (src_ip, dst_ip, src_port, dst_port, tcp_seq; không có giao thức) trong < 2 giây bị coi là lặp
DEFAULT_RESPONSE_TIMEOUT_NS = 5_000_000_000   # chờ phản hồi tối đa 5 giây

# Tạo khóa 5 thành phần để nhận diện cùng một lần thử SYN.
def _key(attempt: Attempt) -> tuple[str, str, int, int, int]:
    return attempt.src_ip, attempt.dst_ip, attempt.src_port, attempt.dst_port, attempt.tcp_seq

# Loại các gói SYN gửi lặp lại quá gần nhau (nhỏ hơn dedup_interval_ns).
def _dedup(attempts: list[Attempt], dedup_interval_ns: int) -> tuple[list[Attempt], int]:
    last_kept: dict[tuple, int] = {}
    kept: list[Attempt] = []
    for attempt in attempts:
        previous = last_kept.get(_key(attempt))
        if previous is not None and attempt.timestamp_ns - previous < dedup_interval_ns:
            continue
        kept.append(attempt)
        last_kept[_key(attempt)] = attempt.timestamp_ns
    return kept, len(attempts) - len(kept)

# Sắp thời gian, bỏ SYN lặp và ghép phản hồi với SYN thành danh sách Trial.
def normalize_events(
    attempts,
    responses,
    *,
    capture_end_ns: int | None,
    dedup_interval_ns: int = DEFAULT_DEDUP_INTERVAL_NS,
    response_timeout_ns: int = DEFAULT_RESPONSE_TIMEOUT_NS,
) -> NormalizationResult:
    if not attempts and not responses:  # PCAP rỗng: capture_end_ns có thể là None
        return NormalizationResult((), (), 0, 0)

    # PCAP có thể không theo thứ tự thời gian; packet_index phân xử khi cùng timestamp.
    by_time = lambda item: (item.timestamp_ns, item.packet_index)
    ordered, duplicates = _dedup(sorted(attempts, key=by_time), dedup_interval_ns)

    # Mỗi khóa có một hàng đợi các SYN (lưu chỉ số trong ``ordered``) chờ phản hồi.
    waiting: dict[tuple, deque[int]] = defaultdict(deque)
    for index, attempt in enumerate(ordered):
        waiting[_key(attempt)].append(index)

    resolved: dict[int, Trial] = {}  # chỉ số attempt -> trial đã có phản hồi
    unmatched = 0
    for response in sorted(responses, key=by_time):
        # Đảo chiều: khóa của SYN gốc; SYN có seq = ack - 1 (mod 2^32, nên ack = 0 ứng seq = 2^32-1).
        queue = waiting[(response.dst_ip, response.src_ip, response.dst_port,
                         response.src_port, (response.ack_number - 1) & 0xFFFFFFFF)]
        # SYN đã quá hạn TRƯỚC phản hồi này thì không còn nhận được nó. Phản hồi đúng
        # tại deadline vẫn hợp lệ (xử lý trước timeout), nên chỉ loại khi deadline < thời điểm.
        while queue and ordered[queue[0]].timestamp_ns + response_timeout_ns < response.timestamp_ns:
            queue.popleft()
        # SYN đứng đầu hàng đợi phải xuất hiện không sau phản hồi (cùng timestamp thì
        # SYN được xử lý trước). Nếu không, phản hồi này không có SYN nào để ghép.
        if queue and by_time(ordered[queue[0]]) <= by_time(response):
            outcome = TrialOutcome.SUCCESS if response.kind is ResponseKind.SYN_ACK else TrialOutcome.FAILURE
            index = queue.popleft()
            resolved[index] = Trial(ordered[index], outcome, response.timestamp_ns, response.packet_index)
        else:
            unmatched += 1

    trials = []
    for index, attempt in enumerate(ordered):
        deadline = attempt.timestamp_ns + response_timeout_ns
        if index in resolved:
            trials.append(resolved[index])
        elif deadline <= capture_end_ns:
            # Đã chờ đủ hạn trong thời gian capture mà không có phản hồi: TIMEOUT.
            trials.append(Trial(attempt, TrialOutcome.TIMEOUT, deadline, attempt.packet_index))
        else:
            # Hạn nằm sau cuối capture: chưa thể kết luận thất bại, đánh dấu CENSORED.
            trials.append(Trial(attempt, TrialOutcome.CENSORED, None, None))
    return NormalizationResult(tuple(ordered), tuple(trials), duplicates, unmatched)
