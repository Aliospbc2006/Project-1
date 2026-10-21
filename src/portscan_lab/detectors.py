"""Bộ phát hiện port scan dùng cửa sổ trượt cho các attempt đã chuẩn hóa."""

from __future__ import annotations

from collections import Counter, deque
from fractions import Fraction
from math import isfinite, log, log1p
from typing import Iterable

from .models import (
    Alert,
    Algorithm,
    Attempt,
    ConfigError,
    DetectorConfig,
    InputError,
    PairResult,
)
from .normalize import Trial, TrialOutcome


def detect_sw(
    attempts: Iterable[Attempt], config: DetectorConfig
) -> tuple[PairResult, ...]:
    """Đếm cổng đích khác nhau trong cửa sổ (t-W, t] cho từng cặp nguồn/đích.

    Đầu vào phải theo thứ tự ổn định do P04 tạo ra. Mỗi attempt, kể cả bản
    lặp tới cùng cổng, được giữ trong hàng đợi để cổng còn hoạt động tới khi
    lần thử cuối cùng trong cửa sổ hết hạn.
    """
    if not isinstance(config, DetectorConfig):
        raise ConfigError("config phải là DetectorConfig.")
    if config.algorithm_id is not Algorithm.SW:
        raise ConfigError("detect_sw chỉ chấp nhận cấu hình SW.")

    try:
        iterator = iter(attempts)
    except TypeError as exc:
        raise InputError("attempts phải là một dãy Attempt.") from exc

    threshold = config.threshold
    window_ns = config.window_ns
    # DetectorConfig đã kiểm tra hai giá trị này là số nguyên dương.
    assert isinstance(threshold, int) and isinstance(window_ns, int)

    # Hàng đợi chung giữ đúng thứ tự thời gian để mỗi attempt chỉ bị xóa một lần.
    queued: deque[tuple[int, tuple[str, str], int]] = deque()
    active_counts: Counter[tuple[tuple[str, str], int]] = Counter()
    active_ports: Counter[tuple[str, str]] = Counter()
    max_scores: Counter[tuple[str, str]] = Counter()
    first_alerts: dict[tuple[str, str], Alert] = {}
    previous_order: tuple[int, int] | None = None

    for item in iterator:
        if not isinstance(item, Attempt):
            raise InputError("attempts chỉ được chứa Attempt.")
        order = (item.timestamp_ns, item.packet_index)
        if previous_order is not None and order < previous_order:
            raise InputError("attempts phải theo thứ tự (timestamp_ns, packet_index).")
        previous_order = order

        cutoff = item.timestamp_ns - window_ns
        while queued and queued[0][0] <= cutoff:
            old_timestamp, old_pair, old_port = queued.popleft()
            key = (old_pair, old_port)
            active_counts[key] -= 1
            if active_counts[key] == 0:
                del active_counts[key]
                active_ports[old_pair] -= 1

        pair = item.pair
        key = (pair, item.dst_port)
        if active_counts[key] == 0:
            active_ports[pair] += 1
        active_counts[key] += 1
        queued.append((item.timestamp_ns, pair, item.dst_port))

        score = active_ports[pair]
        if score > max_scores[pair]:
            max_scores[pair] = score
        if score >= threshold and pair not in first_alerts:
            first_alerts[pair] = Alert(
                alert_id=f"SW:{pair[0]}:{pair[1]}:{item.packet_index}",
                pair=pair,
                first_timestamp_ns=item.timestamp_ns,
                score=score,
                threshold=threshold,
                evidence_index=item.packet_index,
                algorithm_id=Algorithm.SW,
            )

    return tuple(
        PairResult(
            pair=pair,
            first_alert=first_alerts.get(pair),
            max_score=max_scores[pair],
            algorithm_id=Algorithm.SW,
        )
        for pair in sorted(max_scores)
    )


def detect_cusum(
    attempts: Iterable[Attempt], config: DetectorConfig
) -> tuple[PairResult, ...]:
    """Cộng dồn cổng mới theo bin thời gian cố định cho từng cặp nguồn/đích."""
    if not isinstance(config, DetectorConfig):
        raise ConfigError("config phải là DetectorConfig.")
    if config.algorithm_id is not Algorithm.CUSUM:
        raise ConfigError("detect_cusum chỉ chấp nhận cấu hình CUSUM.")

    try:
        iterator = iter(attempts)
    except TypeError as exc:
        raise InputError("attempts phải là một dãy Attempt.") from exc

    threshold = config.threshold
    bin_width_ns = config.bin_width_ns
    kappa = config.kappa
    # DetectorConfig đã kiểm tra các tham số này là dương và hữu hạn.
    assert isinstance(threshold, (int, float))
    assert isinstance(bin_width_ns, int)
    assert isinstance(kappa, (int, float))

    # Mỗi cặp giữ bin hiện tại, điểm đã chốt và số cổng mới trong bin đó.
    states: dict[tuple[str, str], list[int | float]] = {}
    seen_ports: dict[tuple[str, str], set[int]] = {}
    max_scores: dict[tuple[str, str], int | float] = {}
    first_alerts: dict[tuple[str, str], Alert] = {}
    origin_ns: int | None = None
    previous_order: tuple[int, int] | None = None

    for item in iterator:
        if not isinstance(item, Attempt):
            raise InputError("attempts chỉ được chứa Attempt.")
        order = (item.timestamp_ns, item.packet_index)
        if previous_order is not None and order < previous_order:
            raise InputError("attempts phải theo thứ tự (timestamp_ns, packet_index).")
        previous_order = order

        if origin_ns is None:
            origin_ns = item.timestamp_ns
        bin_index = (item.timestamp_ns - origin_ns) // bin_width_ns
        pair = item.pair
        if pair not in states:
            states[pair] = [bin_index, 0, 0]
            seen_ports[pair] = set()
            max_scores[pair] = 0

        state = states[pair]
        current_bin = int(state[0])
        if bin_index > current_bin:
            score = max(0, state[1] + state[2] - kappa)
            empty_bins = bin_index - current_bin - 1
            if empty_bins:
                try:
                    score = max(0, score - empty_bins * kappa)
                except OverflowError:
                    # Suy giảm chính xác để số bin rất lớn không làm tràn số thực.
                    score = float(
                        max(
                            Fraction(0),
                            Fraction(score) - empty_bins * Fraction(kappa),
                        )
                    )
            state[0] = bin_index
            state[1] = score
            state[2] = 0

        if item.dst_port not in seen_ports[pair]:
            seen_ports[pair].add(item.dst_port)
            state[2] += 1

        temporary_score = max(0, state[1] + state[2] - kappa)
        if temporary_score > max_scores[pair]:
            max_scores[pair] = temporary_score
        if temporary_score >= threshold and pair not in first_alerts:
            first_alerts[pair] = Alert(
                alert_id=f"CUSUM:{pair[0]}:{pair[1]}:{item.packet_index}",
                pair=pair,
                first_timestamp_ns=item.timestamp_ns,
                score=temporary_score,
                threshold=threshold,
                evidence_index=item.packet_index,
                algorithm_id=Algorithm.CUSUM,
            )

    return tuple(
        PairResult(
            pair=pair,
            first_alert=first_alerts.get(pair),
            max_score=max_scores[pair],
            algorithm_id=Algorithm.CUSUM,
        )
        for pair in sorted(max_scores)
    )


def detect_trw(
    trials: Iterable[Trial], config: DetectorConfig
) -> tuple[PairResult, ...]:
    """Theo dõi điểm TRW dọc từ kết quả đã chuẩn hóa của từng cổng mới."""
    if not isinstance(config, DetectorConfig):
        raise ConfigError("config phải là DetectorConfig.")
    if config.algorithm_id is not Algorithm.TRW:
        raise ConfigError("detect_trw chỉ chấp nhận cấu hình TRW.")

    try:
        iterator = iter(trials)
    except TypeError as exc:
        raise InputError("trials phải là một dãy Trial.") from exc

    theta_normal = config.theta_normal
    theta_scan = config.theta_scan
    p_detect = config.p_detect
    p_false_alarm = config.p_false_alarm
    response_timeout_ns = config.response_timeout_ns
    # Cấu hình hợp lệ bảo đảm các giá trị này là số hữu hạn trong miền xác suất.
    probabilities = (theta_normal, theta_scan, p_detect, p_false_alarm)
    if any(type(value) not in (int, float) for value in probabilities):
        raise ConfigError("tham số TRW phải là các xác suất dạng số.")
    if (not 0 < theta_scan < theta_normal < 1
            or not 0 < p_false_alarm < p_detect < 1):
        raise ConfigError("cấu hình TRW phải có các xác suất nằm đúng thứ tự.")
    if type(response_timeout_ns) is not int or response_timeout_ns <= 0:
        raise ConfigError("response_timeout_ns phải là số nguyên dương.")

    success_ratio = (theta_normal - theta_scan) / theta_scan
    success_increment = (
        -log1p(success_ratio)
        if isfinite(success_ratio)
        else log(theta_scan) - log(theta_normal)
    )
    failure_delta = (theta_normal - theta_scan) / (1 - theta_normal)
    failure_increment = log1p(failure_delta)

    upper_delta = (p_detect - p_false_alarm) / p_false_alarm
    upper_threshold = (
        log1p(upper_delta)
        if isfinite(upper_delta)
        else log(p_detect) - log(p_false_alarm)
    )
    lower_ratio = (p_detect - p_false_alarm) / (1 - p_detect)
    lower_threshold = -log1p(lower_ratio)

    # Chỉ giữ quan sát đầu tiên của mỗi cổng trong từng cặp nguồn/đích.
    seen_ports: set[tuple[tuple[str, str], int]] = set()
    pairs: set[tuple[str, str]] = set()
    # Mỗi sự kiện gồm thời gian, loại ưu tiên, chỉ mục gói, thứ tự ổn định,
    # cặp, kết quả và chỉ mục gói làm bằng chứng.
    observations: list[
        tuple[int, int, int, int, tuple[str, str], TrialOutcome, int]
    ] = []
    previous_order: tuple[int, int] | None = None

    for input_order, item in enumerate(iterator):
        if not isinstance(item, Trial):
            raise InputError("trials chỉ được chứa Trial.")
        if not isinstance(item.attempt, Attempt):
            raise InputError("mỗi Trial phải chứa một Attempt hợp lệ.")
        if not isinstance(item.outcome, TrialOutcome):
            raise InputError("mỗi Trial phải có outcome thuộc TrialOutcome.")

        attempt = item.attempt
        order = (attempt.timestamp_ns, attempt.packet_index)
        if previous_order is not None and order < previous_order:
            raise InputError(
                "trials phải theo thứ tự (attempt.timestamp_ns, attempt.packet_index)."
            )
        previous_order = order
        pair = attempt.pair
        pairs.add(pair)

        resolving_time = item.resolving_timestamp_ns
        resolving_index = item.resolving_packet_index
        timeout_time = item.timeout_timestamp_ns
        deadline = attempt.timestamp_ns + response_timeout_ns

        if item.outcome in (TrialOutcome.SUCCESS, TrialOutcome.FAILURE):
            if (type(resolving_time) is not int or resolving_time < 0
                    or type(resolving_index) is not int or resolving_index < 0
                    or timeout_time is not None):
                raise InputError(
                    "Trial kết quả SUCCESS/FAILURE cần metadata phản hồi hợp lệ và không có timeout."
                )
            if not attempt.timestamp_ns <= resolving_time <= deadline:
                raise InputError(
                    "thời điểm phản hồi phải nằm từ attempt tới hết response_timeout_ns."
                )
            event_time = resolving_time
            event_index = resolving_index
            priority = 0
            outcome = item.outcome
            evidence_index = resolving_index
        elif item.outcome is TrialOutcome.TIMEOUT:
            if (resolving_time is not None or resolving_index is not None
                    or type(timeout_time) is not int or timeout_time < 0):
                raise InputError(
                    "Trial TIMEOUT cần timeout_timestamp_ns và không có metadata phản hồi."
                )
            if timeout_time != deadline:
                raise InputError(
                    "timeout_timestamp_ns phải bằng attempt.timestamp_ns + response_timeout_ns."
                )
            event_time = timeout_time
            # Gói hết hạn không có gói phản hồi làm chứng cứ; dùng chỉ mục SYN gốc.
            event_index = attempt.packet_index
            priority = 1
            outcome = TrialOutcome.TIMEOUT
            evidence_index = attempt.packet_index
        else:
            if resolving_time is not None or resolving_index is not None or timeout_time is not None:
                raise InputError("Trial CENSORED không được có metadata kết quả hoặc timeout.")
            outcome = TrialOutcome.CENSORED

        port_key = (pair, attempt.dst_port)
        if port_key in seen_ports:
            continue
        seen_ports.add(port_key)
        if outcome is TrialOutcome.CENSORED:
            continue
        observations.append(
            (event_time, priority, event_index, input_order, pair, outcome, evidence_index)
        )

    observations.sort(key=lambda event: event[:4])
    scores: dict[tuple[str, str], float] = {pair: 0.0 for pair in pairs}
    max_scores: dict[tuple[str, str], float] = {pair: 0.0 for pair in pairs}
    first_alerts: dict[tuple[str, str], Alert] = {}

    for event_time, _, _, _, pair, outcome, evidence_index in observations:
        increment = (
            success_increment
            if outcome is TrialOutcome.SUCCESS
            else failure_increment
        )
        score = scores[pair] + increment
        if score > max_scores[pair]:
            max_scores[pair] = score
        if score >= upper_threshold and pair not in first_alerts:
            first_alerts[pair] = Alert(
                alert_id=f"TRW:{pair[0]}:{pair[1]}:{evidence_index}",
                pair=pair,
                first_timestamp_ns=event_time,
                score=score,
                threshold=upper_threshold,
                evidence_index=evidence_index,
                algorithm_id=Algorithm.TRW,
            )
        if score <= lower_threshold:
            scores[pair] = 0.0
        else:
            scores[pair] = score

    return tuple(
        PairResult(
            pair=pair,
            first_alert=first_alerts.get(pair),
            max_score=max_scores[pair],
            algorithm_id=Algorithm.TRW,
        )
        for pair in sorted(pairs)
    )
