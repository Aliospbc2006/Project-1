from __future__ import annotations

from dataclasses import dataclass

from .detectors import detect_cusum, detect_sw, detect_trw
from .models import (
    Algorithm, ConfigError, DetectorConfig, NormalizationResult, PairResult, ParseSummary,
)
from .normalize import DEFAULT_DEDUP_INTERVAL_NS, DEFAULT_RESPONSE_TIMEOUT_NS, normalize_events
from .pcap import read_pcap

# Gói toàn bộ kết quả của một lần phân tích PCAP để đưa sang xuất JSON/CSV hoặc hiển thị.
@dataclass(frozen=True)
class AnalysisRun:
    summary: ParseSummary
    normalization: NormalizationResult
    configs: tuple[DetectorConfig, ...]                  # sắp theo algorithm_id.value
    results: dict[Algorithm, tuple[PairResult, ...]]     # kết quả theo từng thuật toán

# Chạy trọn chuỗi: đọc PCAP -> chuẩn hóa -> chạy các detector.
def analyze_pcap(
    data: bytes,
    configs,
    *,
    dedup_interval_ns: int = DEFAULT_DEDUP_INTERVAL_NS,
) -> AnalysisRun:
    configs = tuple(sorted(configs, key=lambda config: config.algorithm_id.value))
    if not configs or len({c.algorithm_id for c in configs}) != len(configs):
        raise ConfigError("Cần ít nhất một cấu hình detector, và mỗi thuật toán "
                          "chỉ được có đúng một cấu hình (không trùng algorithm_id).")
    # Chỉ TRW có timeout trong cấu hình; nếu không có TRW thì dùng timeout mặc định.
    timeout_ns = next((c.response_timeout_ns for c in configs if c.algorithm_id is Algorithm.TRW),
                      DEFAULT_RESPONSE_TIMEOUT_NS)

    summary, attempts, responses = read_pcap(data)
    normalization = normalize_events(
        attempts, responses,
        capture_end_ns=summary.end_ns,
        dedup_interval_ns=dedup_interval_ns,
        response_timeout_ns=timeout_ns,
    )

    # SW và CUSUM đếm theo attempt; TRW dùng kết quả ghép (trial) của từng attempt.
    results = {}
    for config in configs:
        if config.algorithm_id is Algorithm.SW:
            results[Algorithm.SW] = detect_sw(normalization.attempts, config)
        elif config.algorithm_id is Algorithm.CUSUM:
            results[Algorithm.CUSUM] = detect_cusum(normalization.attempts, config)
        else:
            results[Algorithm.TRW] = detect_trw(normalization.trials, config)

    return AnalysisRun(summary, normalization, configs, results)
