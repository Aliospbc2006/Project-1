"""Ghép chuỗi PCAP -> chuẩn hóa -> detector và tạo RunMetadata thật cho một lần chạy.

Module này chỉ là "lớp keo": mọi bước tính toán đã có sẵn ở ``pcap``,
``normalize`` và ``detectors``. Việc mới duy nhất ở đây là:

* chạy tuần tự các bước trên một PCAP với đúng một handle tệp;
* tính SHA-256 của chính những byte đã được phân tích;
* thu thập thông tin tái lập (commit Git, runtime, phiên bản thư viện, giờ UTC).

Module không đặt tham số mặc định cho detector: bên gọi phải đưa ``configs``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import os
from pathlib import Path
import platform
import re
import subprocess
from types import MappingProxyType
from typing import BinaryIO

from . import __version__
from .detectors import detect_cusum, detect_sw, detect_trw
from .models import (
    Algorithm,
    ConfigError,
    DetectorConfig,
    InputError,
    PairResult,
    ParseSummary,
    RunMetadata,
)
from .normalize import DEFAULT_DEDUP_INTERVAL_NS, DEFAULT_RESPONSE_TIMEOUT_NS, NormalizationResult, normalize_events
from .pcap import DEFAULT_MAX_BYTES, DEFAULT_MAX_PACKETS, read_pcap


# Đọc tệp theo từng khối 1 MiB để tính SHA-256 mà không nạp cả tệp vào bộ nhớ.
_HASH_CHUNK_BYTES = 1024 * 1024
# Git SHA-1 dài 40 ký tự hex, SHA-256 dài 64 ký tự hex; chỉ nhận chữ thường.
_GIT_SHA_PATTERN = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
_GIT_TIMEOUT_SECONDS = 10
# Biến môi trường có thể đổi repo mà git đang đọc; phải xóa để chỉ đọc repo của dự án.
_GIT_REDIRECT_VARIABLES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
)
_CREATED_AT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass(frozen=True, slots=True)
class AnalysisRun:
    """Toàn bộ kết quả của một lần phân tích, đủ để đưa thẳng vào ``export_json``/``export_csv``."""

    summary: ParseSummary
    normalization: NormalizationResult
    results: Mapping[Algorithm, tuple[PairResult, ...]]
    metadata: RunMetadata


def read_git_commit(repo_dir: Path | None = None) -> str | None:
    """Đọc commit hiện tại của kho Git của dự án, hoặc ``None`` nếu không xác định được.

    * Mặc định ``repo_dir`` là thư mục gốc của repo chứa package này, không bao giờ
      là thư mục chứa PCAP, để commit ghi lại luôn là phiên bản mã đã chạy.
    * Trả ``"<sha>"`` nếu cây làm việc sạch, ``"<sha>+dirty"`` nếu còn thay đổi
      (kể cả tệp chưa được theo dõi).
    * Trả ``None`` khi git không cài, chạy quá hạn, thư mục không phải repo,
      repo chưa có commit nào, hoặc đầu ra của git không hợp lệ.
    """
    root = Path(__file__).resolve().parents[2] if repo_dir is None else Path(repo_dir)

    # Đặt "trần" ngay trên thư mục repo để git không leo lên một repo cha khác.
    env = dict(os.environ)
    env["GIT_CEILING_DIRECTORIES"] = str(root.parent)
    # Các biến môi trường này có thể làm git trỏ sang repo khác (ví dụ khi chạy trong hook).
    for name in _GIT_REDIRECT_VARIABLES:
        env.pop(name, None)
    # ``git status`` mặc định có thể ghi lại ``.git/index``. Tắt các khóa tùy chọn để việc
    # chỉ đọc commit không giữ khóa index khi người dùng đang chạy lệnh git song song.
    env["GIT_OPTIONAL_LOCKS"] = "0"

    def run_git(*args: str) -> subprocess.CompletedProcess[str] | None:
        """Chạy một lệnh git (không qua shell); mọi lỗi môi trường đều quy về ``None``."""
        try:
            return subprocess.run(
                ["git", *args],
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=_GIT_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            # OSError: không có git hoặc thư mục không tồn tại; SubprocessError gồm
            # TimeoutExpired; ValueError gồm lỗi giải mã đầu ra không phải UTF-8.
            return None

    head = run_git("rev-parse", "HEAD")
    if head is None or head.returncode != 0:
        return None
    sha = head.stdout.strip()
    if _GIT_SHA_PATTERN.fullmatch(sha) is None:
        return None

    # Ép git luôn liệt kê tệp chưa theo dõi, bất kể cấu hình máy có đặt
    # ``status.showUntrackedFiles=no`` hay không; nếu không, module mới chưa ``git add``
    # sẽ bị bỏ sót và commit bị ghi nhầm là "sạch".
    status = run_git("status", "--porcelain", "--untracked-files=normal")
    if status is None or status.returncode != 0:
        return None
    return f"{sha}+dirty" if status.stdout.strip() else sha


def _validate_configs(configs: Sequence[DetectorConfig]) -> tuple[DetectorConfig, ...]:
    """Kiểm tra ``configs`` rồi trả về bản sắp theo ``algorithm_id.value``."""
    if not isinstance(configs, Sequence) or isinstance(configs, (str, bytes, bytearray)):
        raise ConfigError("configs phải là một dãy DetectorConfig.")
    if not configs:
        raise ConfigError("configs không được rỗng; cần ít nhất một thuật toán.")
    if any(not isinstance(config, DetectorConfig) for config in configs):
        raise ConfigError("configs chỉ được chứa DetectorConfig.")
    if len({config.algorithm_id for config in configs}) != len(configs):
        raise ConfigError("configs không được lặp thuật toán.")
    # Sắp xếp để kết quả không phụ thuộc thứ tự bên gọi truyền vào.
    return tuple(sorted(configs, key=lambda config: config.algorithm_id.value))


def _resolve_response_timeout(
    ordered_configs: Sequence[DetectorConfig], response_timeout_ns: int | None
) -> int:
    """Chọn đúng một giá trị timeout phản hồi cho bước chuẩn hóa.

    TRW là thuật toán duy nhất có timeout trong cấu hình, nên nếu có TRW thì giá trị
    của nó là nguồn sự thật; tham số riêng chỉ được phép trùng giá trị đó.
    """
    trw_timeout = next(
        (config.response_timeout_ns for config in ordered_configs
         if config.algorithm_id is Algorithm.TRW),
        None,
    )
    if trw_timeout is not None:
        if response_timeout_ns is not None and response_timeout_ns != trw_timeout:
            raise ConfigError(
                "response_timeout_ns khác response_timeout_ns của cấu hình TRW; "
                "chỉ dùng một nguồn timeout."
            )
        return trw_timeout
    if response_timeout_ns is not None:
        return response_timeout_ns
    return DEFAULT_RESPONSE_TIMEOUT_NS


def _format_created_at(now: datetime | None) -> str:
    """Đổi ``now`` sang giờ UTC dạng ``YYYY-MM-DDTHH:MM:SSZ``."""
    if now is None:
        now = datetime.now(timezone.utc)
    if not isinstance(now, datetime):
        raise InputError("now phải là datetime có múi giờ.")
    if now.tzinfo is None or now.utcoffset() is None:
        raise InputError("now phải có múi giờ (tzinfo); không nhận datetime naive.")
    return now.astimezone(timezone.utc).strftime(_CREATED_AT_FORMAT)


def _sha256_of_stream(stream: BinaryIO) -> str:
    """Tính SHA-256 của luồng từ byte 0 đến hết, đọc theo khối."""
    digest = hashlib.sha256()
    try:
        stream.seek(0)
        while True:
            chunk = stream.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise InputError("Nguồn PCAP phải là luồng nhị phân.")
            digest.update(chunk)
    except (OSError, ValueError) as exc:
        raise InputError(f"Không đọc được PCAP để tính SHA-256: {exc}") from exc
    return digest.hexdigest()


def _is_stream_like(source: object) -> bool:
    """Luồng hợp lệ phải có đủ ``read``, ``seek`` và ``tell`` gọi được."""
    return all(callable(getattr(source, name, None)) for name in ("read", "seek", "tell"))


def analyze_pcap(
    source: str | Path | BinaryIO,
    configs: Sequence[DetectorConfig],
    *,
    dedup_interval_ns: int = DEFAULT_DEDUP_INTERVAL_NS,
    response_timeout_ns: int | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_packets: int = DEFAULT_MAX_PACKETS,
    now: datetime | None = None,
    commit_provider: Callable[[], str | None] = read_git_commit,
) -> AnalysisRun:
    """Chạy một PCAP qua chuỗi đọc -> chuẩn hóa -> detector và trả ``AnalysisRun``.

    ``source`` là đường dẫn (hàm tự mở và đóng) hoặc luồng nhị phân (hàm không đóng,
    và trả vị trí luồng về đúng chỗ ban đầu). Chỉ các thuật toán có trong ``configs``
    được chạy. ``now`` và ``commit_provider`` cho phép test cố định giờ và commit
    để cùng đầu vào luôn cho cùng kết quả xuất.
    """
    # Kiểm tra mọi tham số rẻ tiền trước khi chạm vào tệp.
    ordered_configs = _validate_configs(configs)
    timeout_ns = _resolve_response_timeout(ordered_configs, response_timeout_ns)
    created_at = _format_created_at(now)

    owns_stream = isinstance(source, (str, Path))
    if owns_stream:
        try:
            stream = open(source, "rb")
        except OSError as exc:
            raise InputError(f"Không thể mở PCAP: {exc}") from exc
    elif _is_stream_like(source):
        stream = source
    else:
        raise InputError("source phải là đường dẫn hoặc luồng nhị phân có thể tua lại.")

    initial_position: int | None = None
    succeeded = False
    try:
        try:
            initial_position = stream.tell()
        except (OSError, ValueError) as exc:
            raise InputError("Nguồn PCAP phải cho phép đọc vị trí hiện tại.") from exc

        # read_pcap kiểm tra kích thước và định dạng trước; chỉ khi đạt mới tính hash,
        # và hash dùng đúng handle này để khớp với những byte đã được phân tích.
        summary, attempts, responses = read_pcap(
            stream, max_bytes=max_bytes, max_packets=max_packets
        )
        input_sha256 = _sha256_of_stream(stream)
        succeeded = True
    finally:
        if owns_stream:
            stream.close()
        elif initial_position is not None:
            # Trả luồng của bên gọi về vị trí cũ, kể cả khi có lỗi.
            try:
                stream.seek(initial_position)
            except (OSError, ValueError) as exc:
                # Nếu đang có lỗi gốc thì giữ lỗi gốc; chỉ báo lỗi tua khi mọi thứ khác đã xong.
                if succeeded:
                    raise InputError("Không trả được luồng PCAP về vị trí ban đầu.") from exc

    normalization = normalize_events(
        attempts,
        responses,
        capture_end_ns=summary.end_ns,
        dedup_interval_ns=dedup_interval_ns,
        response_timeout_ns=timeout_ns,
    )

    # SW và CUSUM đếm theo attempt; TRW dùng kết quả ghép (trial) của từng attempt.
    results: dict[Algorithm, tuple[PairResult, ...]] = {}
    for config in ordered_configs:
        if config.algorithm_id is Algorithm.SW:
            results[Algorithm.SW] = detect_sw(normalization.attempts, config)
        elif config.algorithm_id is Algorithm.CUSUM:
            results[Algorithm.CUSUM] = detect_cusum(normalization.attempts, config)
        else:
            results[Algorithm.TRW] = detect_trw(normalization.trials, config)

    metadata = RunMetadata(
        input_sha256=input_sha256,
        commit=commit_provider(),
        configs=ordered_configs,
        runtime=f"Python {platform.python_version()} ({platform.system()} {platform.release()})",
        dependencies=(
            ("portscan-lab", __version__),
            ("scapy", importlib.metadata.version("scapy")),
        ),
        created_at=created_at,
    )
    return AnalysisRun(
        summary=summary,
        normalization=normalization,
        results=MappingProxyType(results),
        metadata=metadata,
    )
