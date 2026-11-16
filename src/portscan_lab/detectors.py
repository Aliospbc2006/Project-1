"""Ba detector quét cổng dọc: SW, CUSUM và TRW. Mỗi detector xử lý riêng từng cặp (nguồn, đích).

Quy ước chung:
* "điểm" (score) càng cao càng giống quét cổng; điểm >= ngưỡng thì báo động;
* chỉ giữ cảnh báo ĐẦU TIÊN của mỗi cặp, nhưng ``max_score`` là điểm cao nhất cả lượt chạy;
* kết quả trả về là tuple ``PairResult`` sắp theo cặp.
"""

from __future__ import annotations

from collections import Counter, deque
from math import isfinite, log, log1p

from .models import Alert, Algorithm, DetectorConfig, PairResult, TrialOutcome


def _alert(algo: Algorithm, pair, timestamp_ns, score, threshold, evidence_index) -> Alert:
    """Tạo ``Alert``; mã cảnh báo có dạng ``<THUẬT TOÁN>:<nguồn>:<đích>:<gói bằng chứng>``."""
    return Alert(
        alert_id=f"{algo.value}:{pair[0]}:{pair[1]}:{evidence_index}",
        pair=pair,
        first_timestamp_ns=timestamp_ns,
        score=score,
        threshold=threshold,
        evidence_index=evidence_index,
        algorithm_id=algo,
    )


def _results(algo: Algorithm, max_scores: dict, first_alerts: dict) -> tuple[PairResult, ...]:
    """Gom điểm cao nhất và cảnh báo đầu tiên của từng cặp thành tuple ``PairResult``."""
    return tuple(
        PairResult(pair, first_alerts.get(pair), max_scores[pair], algo)
        for pair in sorted(max_scores)
    )


def detect_sw(attempts, config: DetectorConfig) -> tuple[PairResult, ...]:
    """Sliding Window: điểm = số cổng đích KHÁC NHAU mà cặp đã thử trong cửa sổ (t-W, t].

    ``attempts`` phải theo thứ tự thời gian (``normalize_events`` đã làm). Cửa sổ nửa mở:
    SYN đúng tại thời điểm t-W đã hết hạn. Mỗi SYN (kể cả gửi lại tới cùng cổng) được
    giữ trong hàng đợi để cổng còn được tính cho tới khi SYN cuối cùng tới cổng đó hết hạn.
    """
    queued: deque = deque()          # (timestamp, pair, port) theo thứ tự thời gian
    syn_count: Counter = Counter()   # (pair, port) -> số SYN còn trong cửa sổ
    active_ports: Counter = Counter()  # pair -> số cổng khác nhau còn trong cửa sổ
    max_scores: dict = {}
    first_alerts: dict = {}

    for item in attempts:
        # Loại các SYN đã trượt ra khỏi cửa sổ: timestamp <= t - W.
        while queued and queued[0][0] <= item.timestamp_ns - config.window_ns:
            _, old_pair, old_port = queued.popleft()
            syn_count[old_pair, old_port] -= 1
            if syn_count[old_pair, old_port] == 0:  # cổng này không còn SYN nào trong cửa sổ
                active_ports[old_pair] -= 1

        pair = item.pair
        if syn_count[pair, item.dst_port] == 0:  # cổng mới trong cửa sổ -> thêm 1 cổng khác nhau
            active_ports[pair] += 1
        syn_count[pair, item.dst_port] += 1
        queued.append((item.timestamp_ns, pair, item.dst_port))

        score = active_ports[pair]
        max_scores[pair] = max(max_scores.get(pair, 0), score)
        if score >= config.threshold and pair not in first_alerts:
            first_alerts[pair] = _alert(Algorithm.SW, pair, item.timestamp_ns, score,
                                        config.threshold, item.packet_index)
    return _results(Algorithm.SW, max_scores, first_alerts)


def detect_cusum(attempts, config: DetectorConfig) -> tuple[PairResult, ...]:
    """CUSUM một phía: cộng dồn số cổng MỚI theo từng bin thời gian.

    Công thức mỗi bin: ``S = max(0, S + x - kappa)`` với ``x`` là số cổng mới trong bin
    và ``kappa`` là mức "bình thường cho phép"; chỉ khi liên tục có nhiều cổng mới hơn
    kappa thì S mới tăng đủ lớn để vượt ngưỡng. Bin rỗng chỉ trừ kappa (S giảm dần).
    Một cổng chỉ được coi là "mới" ở lần đầu cặp đó chạm tới nó trong cả lượt chạy.
    Gốc thời gian của các bin là attempt đầu tiên, dùng chung cho mọi cặp.
    """
    origin_ns = None
    bin_of: dict = {}        # pair -> chỉ số bin hiện tại
    score_of: dict = {}      # pair -> điểm S đã chốt ở các bin trước
    new_ports_of: dict = {}  # pair -> số cổng mới trong bin hiện tại (x)
    seen_ports: dict = {}    # pair -> tập cổng đã thấy
    max_scores: dict = {}
    first_alerts: dict = {}

    for item in attempts:
        if origin_ns is None:
            origin_ns = item.timestamp_ns
        bin_index = (item.timestamp_ns - origin_ns) // config.bin_width_ns
        pair = item.pair
        if pair not in bin_of:  # lần đầu thấy cặp này: khởi tạo trạng thái
            bin_of[pair], score_of[pair], new_ports_of[pair] = bin_index, 0, 0
            seen_ports[pair] = set()
            max_scores[pair] = 0

        if bin_index > bin_of[pair]:
            # Sang bin mới: chốt bin cũ, rồi trừ kappa cho từng bin rỗng ở giữa.
            score = max(0, score_of[pair] + new_ports_of[pair] - config.kappa)
            empty_bins = bin_index - bin_of[pair] - 1
            score_of[pair] = max(0, score - empty_bins * config.kappa)
            bin_of[pair], new_ports_of[pair] = bin_index, 0

        if item.dst_port not in seen_ports[pair]:
            seen_ports[pair].add(item.dst_port)
            new_ports_of[pair] += 1

        # Điểm tạm thời: nếu bin hiện tại kết thúc ngay lúc này thì S bằng bao nhiêu.
        score = max(0, score_of[pair] + new_ports_of[pair] - config.kappa)
        if score > max_scores[pair]:
            max_scores[pair] = score
        if score >= config.threshold and pair not in first_alerts:
            first_alerts[pair] = _alert(Algorithm.CUSUM, pair, item.timestamp_ns, score,
                                        config.threshold, item.packet_index)
    return _results(Algorithm.CUSUM, max_scores, first_alerts)


def detect_trw(trials, config: DetectorConfig) -> tuple[PairResult, ...]:
    """TRW (kiểm định tỉ số xác suất tuần tự, SPRT) cho từng cặp.

    Mỗi cổng đích mới là một "quan sát": kết nối thành công xảy ra với xác suất
    ``theta_normal`` ở máy bình thường nhưng chỉ ``theta_scan`` ở máy quét (quét hay
    đụng cổng đóng). Điểm L là log-tỉ số khả dĩ cộng dồn (scan so với normal):
      * SUCCESS:  L += log(theta_scan / theta_normal)             (âm, kéo L xuống)
      * FAILURE hoặc TIMEOUT: L += log((1-theta_scan) / (1-theta_normal))  (dương, kéo L lên)
    Báo động khi L >= log(p_detect / p_false_alarm); khi L <= log((1-p_detect)/(1-p_false_alarm))
    thì kết luận "bình thường" và reset L về 0 để tiếp tục theo dõi. CENSORED bị bỏ qua.
    """
    # Các hằng số toán học (log-tỉ-số hợp lý và hai ngưỡng Wald):
    #   success_inc = log(theta_scan / theta_normal)            (< 0)
    #   failure_inc = log((1-theta_scan) / (1-theta_normal))    (> 0)
    #   upper       = log(p_detect / p_false_alarm)             (ngưỡng báo động)
    #   lower       = log((1-p_detect) / (1-p_false_alarm))     (ngưỡng "bình thường")
    # Code viết các biểu thức đó dưới dạng log1p(tỉ số - 1) thay vì log(a / b). Hai dạng
    # bằng nhau về toán học nhưng số thực làm tròn khác nhau ở vài chữ số cuối; khi điểm L
    # rơi đúng ngưỡng thì chênh lệch đó có thể làm quyết định (báo động/reset) đổi chiều.
    # Vì vậy dạng log1p được giữ cố định; ba test `test_trw_*_threshold_keeps_original_*` trong tests/test_detectors.py khóa lại.
    success_ratio = (config.theta_normal - config.theta_scan) / config.theta_scan
    success_inc = (
        -log1p(success_ratio)
        if isfinite(success_ratio)
        else log(config.theta_scan) - log(config.theta_normal)  # dự phòng khi tỉ số tràn số
    )
    failure_delta = (config.theta_normal - config.theta_scan) / (1 - config.theta_normal)
    failure_inc = log1p(failure_delta)

    upper_delta = (config.p_detect - config.p_false_alarm) / config.p_false_alarm
    upper = (
        log1p(upper_delta)
        if isfinite(upper_delta)
        else log(config.p_detect) - log(config.p_false_alarm)  # dự phòng khi tỉ số tràn số
    )
    lower_ratio = (config.p_detect - config.p_false_alarm) / (1 - config.p_detect)
    lower = -log1p(lower_ratio)

    seen_ports: set = set()
    pairs: set = set()
    observations = []  # (khóa sắp xếp, pair, outcome, evidence_index)
    for order, trial in enumerate(trials):
        pair, port = trial.attempt.pair, trial.attempt.dst_port
        pairs.add(pair)
        # Chỉ quan sát đầu tiên của mỗi cổng (kể cả khi nó CENSORED thì vẫn đánh dấu đã thấy).
        if (pair, port) in seen_ports:
            continue
        seen_ports.add((pair, port))
        if trial.outcome is TrialOutcome.CENSORED:
            continue
        # Xử lý theo thời điểm biết kết quả; cùng thời điểm thì phản hồi (SUCCESS/FAILURE)
        # trước TIMEOUT (phản hồi đúng deadline vẫn hợp lệ); rồi theo gói bằng chứng, rồi thứ tự vào.
        sort_key = (trial.event_ns, trial.outcome is TrialOutcome.TIMEOUT, trial.evidence_index, order)
        observations.append((sort_key, pair, trial.outcome, trial.evidence_index, trial.event_ns))
    observations.sort(key=lambda obs: obs[0])

    scores = {pair: 0.0 for pair in pairs}
    max_scores = {pair: 0.0 for pair in pairs}
    first_alerts: dict = {}
    for _, pair, outcome, evidence_index, event_ns in observations:
        score = scores[pair] + (success_inc if outcome is TrialOutcome.SUCCESS else failure_inc)
        max_scores[pair] = max(max_scores[pair], score)
        if score >= upper and pair not in first_alerts:
            first_alerts[pair] = _alert(Algorithm.TRW, pair, event_ns, score, upper, evidence_index)
        scores[pair] = 0.0 if score <= lower else score  # chạm ngưỡng dưới: reset
    return _results(Algorithm.TRW, max_scores, first_alerts)
