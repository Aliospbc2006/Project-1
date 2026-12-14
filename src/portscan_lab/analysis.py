from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import platform
import subprocess

from . import __version__
from .detectors import detect_cusum, detect_sw, detect_trw
from .models import (
    Algorithm, ConfigError, DetectorConfig, InputError, NormalizationResult, PairResult, ParseSummary,
    RunMetadata,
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
    metadata: RunMetadata

# Lấy mã commit Git hiện tại (kèm +dirty nếu có thay đổi chưa commit).
def read_git_commit(repo_dir: Path | None = None) -> str | None:
    root = repo_dir or Path(__file__).resolve().parents[2]
    try:
        run = lambda *args: subprocess.run(["git", *args], cwd=root, capture_output=True,
                                           text=True, timeout=10, check=True).stdout.strip()
        sha = run("rev-parse", "HEAD")
        dirty = run("status", "--porcelain", "--untracked-files=normal")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return f"{sha}+dirty" if dirty else sha

# Chạy trọn chuỗi: đọc PCAP -> chuẩn hóa -> chạy các detector -> tạo metadata.
def analyze_pcap(
    data: bytes,
    configs,
    *,
    dedup_interval_ns: int = DEFAULT_DEDUP_INTERVAL_NS,
    now: datetime | None = None,
    commit: str | None = None,
) -> AnalysisRun:
    configs = tuple(sorted(configs, key=lambda config: config.algorithm_id.value))
    if not configs or len({c.algorithm_id for c in configs}) != len(configs):
        raise ConfigError("Cần ít nhất một cấu hình detector, và mỗi thuật toán "
                          "chỉ được có đúng một cấu hình (không trùng algorithm_id).")
    # ``utcoffset() is None`` bao luôn trường hợp ``tzinfo is None`` và cả tzinfo "rỗng"
    # (có đối tượng múi giờ nhưng không cho biết độ lệch) -> đều bị coi là giờ máy, từ chối.
    if now is not None and now.utcoffset() is None:
        raise InputError("Thời điểm `now` phải có múi giờ (timezone-aware), "
                         "ví dụ datetime(..., tzinfo=timezone.utc).")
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

    metadata = RunMetadata(
        input_sha256=hashlib.sha256(data).hexdigest(),
        commit=read_git_commit() if commit is None else commit,
        configs=configs,
        runtime=f"Python {platform.python_version()} ({platform.system()} {platform.release()})",
        dependencies=(("portscan-lab", __version__),),
        # Đổi sang giờ UTC trước khi ghi hậu tố "Z" (nếu ``now`` có múi giờ khác).
        created_at=(now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    return AnalysisRun(summary, normalization, configs, results, metadata)
