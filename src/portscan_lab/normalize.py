"""Sắp thứ tự, loại lần thử lặp và ghép kết quả TCP cho lõi phân tích."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from enum import Enum
import heapq
from typing import Iterable

from .models import Attempt, InputError, Response, ResponseKind


DEFAULT_DEDUP_INTERVAL_NS = 2_000_000_000
DEFAULT_RESPONSE_TIMEOUT_NS = 5_000_000_000


class TrialOutcome(str, Enum):
    """Kết quả của một lần thử sau khi đã chờ đủ hoặc hết dữ liệu capture."""

    SUCCESS = "success"
    FAILURE = "failure"
    TIMEOUT = "timeout"
    CENSORED = "censored"


@dataclass(frozen=True, slots=True)
class Trial:
    """Kết quả ghép của một attempt, kèm mốc gói để truy nguyên."""

    attempt: Attempt
    outcome: TrialOutcome
    resolving_timestamp_ns: int | None = None
    resolving_packet_index: int | None = None
    timeout_timestamp_ns: int | None = None


@dataclass(frozen=True, slots=True)
class NormalizationResult:
    """Dữ liệu đã sắp thứ tự cùng kết quả và số lượng sự kiện không dùng được."""

    attempts: tuple[Attempt, ...]
    trials: tuple[Trial, ...]
    duplicate_attempts: int
    unmatched_responses: int


def _validate_nonnegative_integer(name: str, value: object) -> None:
    if type(value) is not int or value < 0:
        raise InputError(f"{name} phải là số nguyên không âm.")


def _validate_positive_integer(name: str, value: object) -> None:
    if type(value) is not int or value <= 0:
        raise InputError(f"{name} phải là số nguyên dương.")


def _deduplicate_attempts(
    attempts: Iterable[Attempt], dedup_interval_ns: int
) -> tuple[tuple[Attempt, ...], int]:
    ordered = sorted(attempts, key=lambda item: (item.timestamp_ns, item.packet_index))
    if dedup_interval_ns == 0:
        return tuple(ordered), 0

    last_kept: dict[tuple[str, str, int, int, int], int] = {}
    kept: list[Attempt] = []
    duplicates = 0
    for attempt in ordered:
        identity = (
            attempt.src_ip,
            attempt.dst_ip,
            attempt.src_port,
            attempt.dst_port,
            attempt.tcp_seq,
        )
        previous_time = last_kept.get(identity)
        if previous_time is not None and attempt.timestamp_ns - previous_time < dedup_interval_ns:
            duplicates += 1
            continue
        kept.append(attempt)
        last_kept[identity] = attempt.timestamp_ns
    return tuple(kept), duplicates


def normalize_events(
    attempts: Iterable[Attempt],
    responses: Iterable[Response],
    *,
    capture_end_ns: int | None,
    dedup_interval_ns: int = DEFAULT_DEDUP_INTERVAL_NS,
    response_timeout_ns: int = DEFAULT_RESPONSE_TIMEOUT_NS,
) -> NormalizationResult:
    """Chuẩn hóa attempt và response theo thời gian của gói capture.

    Các response được xét đúng một lần. Mỗi attempt được ghép tối đa một lần;
    attempt còn chờ khi capture kết thúc sẽ bị kiểm duyệt nếu hạn của nó ở tương lai.
    """
    try:
        attempt_items = tuple(attempts)
        response_items = tuple(responses)
    except TypeError as exc:
        raise InputError("attempts và responses phải là các dãy sự kiện.") from exc
    if any(not isinstance(item, Attempt) for item in attempt_items):
        raise InputError("attempts chỉ được chứa Attempt.")
    if any(not isinstance(item, Response) for item in response_items):
        raise InputError("responses chỉ được chứa Response.")
    _validate_nonnegative_integer("dedup_interval_ns", dedup_interval_ns)
    _validate_positive_integer("response_timeout_ns", response_timeout_ns)
    if capture_end_ns is None:
        if attempt_items or response_items:
            raise InputError("capture_end_ns chỉ có thể None khi không có sự kiện.")
        return NormalizationResult((), (), 0, 0)
    _validate_nonnegative_integer("capture_end_ns", capture_end_ns)
    if any(item.timestamp_ns > capture_end_ns for item in (*attempt_items, *response_items)):
        raise InputError("Sự kiện không được nằm sau capture_end_ns.")

    ordered_attempts, duplicate_count = _deduplicate_attempts(
        attempt_items, dedup_interval_ns
    )
    events: list[tuple[int, int, int, Attempt | Response]] = []
    for input_order, attempt in enumerate(ordered_attempts):
        events.append((attempt.timestamp_ns, attempt.packet_index, input_order, attempt))
    response_offset = len(events)
    for input_order, response in enumerate(response_items):
        events.append(
            (response.timestamp_ns, response.packet_index, response_offset + input_order, response)
        )
    events.sort(key=lambda event: (event[0], event[1]))

    # Mỗi trial được tạo theo thứ tự packet; các hàng đợi giữ thứ tự FIFO theo khóa ghép.
    pending_by_key: dict[tuple[str, str, int, int, int], deque[int]] = defaultdict(deque)
    deadlines: list[tuple[int, int]] = []
    trial_attempts: list[Attempt] = []
    outcomes: list[Trial | None] = []
    unmatched_responses = 0

    def expire(deadline_limit: int, *, inclusive: bool) -> None:
        while deadlines and (
            deadlines[0][0] <= deadline_limit
            if inclusive
            else deadlines[0][0] < deadline_limit
        ):
            deadline, trial_index = heapq.heappop(deadlines)
            if outcomes[trial_index] is None:
                outcomes[trial_index] = Trial(
                    attempt=trial_attempts[trial_index],
                    outcome=TrialOutcome.TIMEOUT,
                    timeout_timestamp_ns=deadline,
                )

    position = 0
    while position < len(events):
        timestamp_ns = events[position][0]
        # Hạn nhỏ hơn thời điểm này đã qua; hạn bằng thời điểm này chờ hết nhóm gói.
        expire(timestamp_ns, inclusive=False)
        group_end = position + 1
        while group_end < len(events) and events[group_end][0] == timestamp_ns:
            group_end += 1

        for _event_time, _packet_index, _input_order, event in events[position:group_end]:
            if isinstance(event, Attempt):
                trial_index = len(trial_attempts)
                trial_attempts.append(event)
                outcomes.append(None)
                deadline = event.timestamp_ns + response_timeout_ns
                key = (
                    event.src_ip,
                    event.dst_ip,
                    event.src_port,
                    event.dst_port,
                    event.tcp_seq,
                )
                pending_by_key[key].append(trial_index)
                heapq.heappush(deadlines, (deadline, trial_index))
                continue

            key = (
                event.dst_ip,
                event.src_ip,
                event.dst_port,
                event.src_port,
                (event.ack_number - 1) & 0xFFFFFFFF,
            )
            queue = pending_by_key.get(key)
            while queue and outcomes[queue[0]] is not None:
                queue.popleft()
            if not queue:
                unmatched_responses += 1
                continue

            trial_index = queue.popleft()
            outcome = (
                TrialOutcome.SUCCESS
                if event.kind is ResponseKind.SYN_ACK
                else TrialOutcome.FAILURE
            )
            outcomes[trial_index] = Trial(
                attempt=trial_attempts[trial_index],
                outcome=outcome,
                resolving_timestamp_ns=event.timestamp_ns,
                resolving_packet_index=event.packet_index,
            )

        expire(timestamp_ns, inclusive=True)
        position = group_end

    # Hết packet event: các hạn đến trước hoặc đúng cuối capture là timeout;
    # các hạn muộn hơn capture_end_ns bị kiểm duyệt thay vì ghi nhận thất bại.
    expire(capture_end_ns, inclusive=True)
    for trial_index, outcome in enumerate(outcomes):
        if outcome is None:
            outcomes[trial_index] = Trial(
                attempt=trial_attempts[trial_index], outcome=TrialOutcome.CENSORED
            )

    return NormalizationResult(
        attempts=ordered_attempts,
        trials=tuple(outcome for outcome in outcomes if outcome is not None),
        duplicate_attempts=duplicate_count,
        unmatched_responses=unmatched_responses,
    )
