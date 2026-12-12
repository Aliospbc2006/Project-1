"""Benchmark thời gian và bộ nhớ của chuỗi xử lý PCAP (script nghiên cứu, KHÔNG phải CLI).

Cách dùng: chạy ``python experiments/benchmark.py``. Script không đọc tham số dòng lệnh;
mọi lựa chọn nằm trong ``BenchmarkConfig`` (mặc định: PCAP tổng hợp 1_000 / 10_000 /
100_000 gói, 1 lần warm-up, 5 lần đo). Muốn đổi cấu hình thì sửa ``BenchmarkConfig`` hoặc
gọi ``run_benchmark(BenchmarkConfig(...))`` từ mã khác.

LƯU Ý về số lần đo: mặc định ``measured_runs=5`` chỉ phù hợp cho checkpoint/chạy thử. Benchmark
CUỐI cần 10 lần đo: chạy ``run_benchmark(BenchmarkConfig(measured_runs=10))``.

Bốn công đoạn được đo RIÊNG trên cùng một đầu vào và cùng cấu hình detector:
  1. ``read_parse``  : ``read_pcap(data)``.
  2. ``normalize``   : ``normalize_events(...)`` (đầu vào lấy từ bước 1, chuẩn bị NGOÀI vùng đo).
  3. ``detect_sw`` / ``detect_cusum`` / ``detect_trw``: mỗi detector đo riêng (đầu vào là
     attempt/trial đã chuẩn hóa), cộng ``detect_total``: chạy tuần tự cả ba trong MỘT vùng
     đo (không chạy chồng, không phải tổng các median).
  4. ``end_to_end``  : ``analyze_pcap(data, configs, now=<cố định>, commit="benchmark")``.

Quy trình đo: đồng hồ ``time.perf_counter_ns`` (số nguyên ns); mỗi (đầu vào, công đoạn)
chạy ``warmup_runs`` lần (ghi vào file thô với ``is_warmup=1`` nhưng bỏ khỏi thống kê) rồi
``measured_runs`` lần. Trước mỗi lần chạy gọi ``gc.collect()`` và TẮT bộ gom rác trong vùng
đo (bật lại trong ``finally`` nếu trước đó đang bật). Việc tính digest kết quả, đếm... đều
nằm ngoài vùng đo. Các lần chạy phải cho CÙNG kết quả; khác nhau thì báo ``BenchmarkError``.

Thống kê (chỉ các lần đo, không tính warm-up): median, phân vị Q1/Q3 theo
``statistics.quantiles(n=4, method="inclusive")``, IQR = Q3 - Q1, min, max. Khi chỉ có 1 điểm
dữ liệu thì Q1 = Q3 = giá trị đó (IQR = 0) vì không thể ước lượng độ phân tán; dãy rỗng
là lỗi. Throughput (gói/giây, MiB/giây) tính trên MEDIAN, theo số gói / số byte của TỆP
PCAP gốc (kể cả cho công đoạn detector, để so sánh cùng một mẫu số).

Peak memory: đo trong TIẾN TRÌNH CON MỚI (``subprocess`` chạy ``sys.executable``) cho từng
đầu vào, chỉ chạy end-to-end một lần. Số đo là peak RSS CẢ TIẾN TRÌNH con: gồm trình thông
dịch, các module đã import, byte của tệp PCAP đọc vào bộ nhớ và mọi kết quả. Để người đọc
thấy phần tăng thêm, tiến trình con ghi lại RSS hiện tại và peak ngay sau khi import (trước
khi đọc PCAP); ``peak_rss_growth_bytes`` = peak cuối - peak lúc nền. Nguồn số liệu:
  * Linux: ``VmHWM`` trong ``/proc/self/status`` (mức cao nhất của bộ nhớ vật lý của tiến
    trình SAU khi exec; tránh việc ``ru_maxrss`` có thể thừa hưởng peak của tiến trình cha
    qua fork/exec), dự phòng ``resource.getrusage(RUSAGE_SELF).ru_maxrss`` (KiB trên Linux);
  * macOS: ``ru_maxrss`` (đơn vị BYTE, khác Linux);
  * Windows: ``psutil.Process().memory_info().peak_wset`` (cần psutil, extra ``benchmark``);
    không có psutil thì KHÔNG đo (``None`` kèm lý do), không có nhánh dự phòng khác.
Không đo được thì ghi ``None`` kèm lý do; tuyệt đối không bịa số.

Dữ liệu đầu vào có ba nguồn, luôn được đánh dấu trong metadata:
  * ``synthetic``: PCAP TỔNG HỢP do ``generate_synthetic_pcap`` tạo; KHÔNG phải PCAP lab
    và không phải PCAP công khai; checksum IP/TCP đặt bằng 0 vì parser của dự án không
    kiểm tra; chỉ dùng để đo tốc độ, không có nhãn và không dùng để đánh giá detector;
  * ``public``: PCAP công khai trong ``data/raw/public/`` (benchmark không cần nhãn);
  * ``lab``: PCAP lab thật (chỉ khi chủ dự án cung cấp).

Tham số detector mặc định là THAM SỐ MINH HỌA, CHƯA TUNE (SW K=8, W=10 s; CUSUM bin 1 s,
kappa=1, ngưỡng 8; TRW theta 0,8/0,2, P_D=0,99, P_F=0,01, timeout 3 s). Big-O KHÔNG được suy ra từ
benchmark này.

Phạm vi thời gian đo: KHÔNG gồm việc đọc tệp PCAP từ đĩa. Mỗi tệp được đọc vào bộ nhớ MỘT lần
(ngoài vùng đo); ``read_parse`` và ``end_to_end`` đều chạy trên ``bytes`` đã có trong bộ nhớ.

Số đo trên Windows chỉ là SƠ BỘ; benchmark cuối do chủ dự án chạy trên Linux.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import csv
import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import struct
import subprocess
import sys
import time
from typing import Any, Callable, Sequence

from portscan_lab import __version__ as PORTSCAN_LAB_VERSION
from portscan_lab.analysis import analyze_pcap, read_git_commit
from portscan_lab.detectors import detect_cusum, detect_sw, detect_trw
from portscan_lab.models import Algorithm, ConfigError, DetectorConfig, InputError, TrialOutcome
from portscan_lab.normalize import DEFAULT_RESPONSE_TIMEOUT_NS, normalize_events
from portscan_lab.pcap import read_pcap

try:  # psutil là phụ thuộc tùy chọn (extras "benchmark"); thiếu thì trên Windows peak RSS là None kèm lý do
    import psutil
except ImportError:  # pragma: no cover - phụ thuộc môi trường
    psutil = None

try:  # module ``resource`` chỉ có trên Unix (Linux/macOS)
    import resource
except ImportError:  # pragma: no cover - phụ thuộc môi trường
    resource = None


BENCHMARK_SCHEMA_VERSION = 1
SECOND_NS = 1_000_000_000
_EXPERIMENTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EXPERIMENTS_DIR.parent

# Thời điểm cố định truyền cho ``analyze_pcap`` để kết quả không phụ thuộc đồng hồ máy.
FIXED_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

SOURCE_SYNTHETIC, SOURCE_PUBLIC, SOURCE_LAB = "synthetic", "public", "lab"

GC_POLICY = (
    "Trước mỗi lần chạy (kể cả warm-up) gọi gc.collect(); trong vùng đo gc bị tắt "
    "(gc.disable()) và được bật lại trong finally nếu trước đó đang bật."
)
STATISTICS_METHOD = (
    "median = statistics.median; Q1/Q3 = statistics.quantiles(n=4, method='inclusive'); "
    "IQR = Q3 - Q1; chỉ có 1 điểm dữ liệu thì Q1 = Q3 = giá trị đó (IQR = 0); dãy rỗng là lỗi. "
    "Throughput tính trên median, theo số gói và số byte của tệp PCAP gốc."
)
DETECTOR_PARAMS_NOTE = (
    "Tham số detector là tham số minh họa, chưa tune (SW K=8, W=10 s; CUSUM bin 1 s, kappa=1, ngưỡng 8; "
    "TRW theta 0,8/0,2, P_D=0,99, P_F=0,01, timeout 3 s)."
)
TIMING_SCOPE_NOTE = (
    "Thời gian đo KHÔNG gồm việc đọc tệp PCAP từ đĩa: tệp được đọc vào bộ nhớ một lần, ngoài vùng đo; "
    "read_parse và end_to_end đều chạy trên bytes đã có trong bộ nhớ."
)
# Tên thiết bị đặc biệt của Windows: không được dùng làm tên thư mục kết quả (kể cả khi có đuôi).
_WINDOWS_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)] + [f"LPT{i}" for i in range(1, 10)]
    # Chữ số mũ ¹ ² ³ (U+00B9, U+00B2, U+00B3) cũng bị Windows coi là tên thiết bị (COM¹, LPT²...).
    + [f"COM{c}" for c in "¹²³"] + [f"LPT{c}" for c in "¹²³"])


class BenchmarkError(RuntimeError):
    """Lỗi khi đo: dãy số liệu rỗng, kết quả khác nhau giữa các lần chạy, v.v."""


# --------------------------------------------------------------------------
# Cấu hình
# --------------------------------------------------------------------------
def default_detector_configs() -> tuple[DetectorConfig, ...]:
    """Ba cấu hình detector minh họa (đơn vị ns); CHƯA tune."""
    return (
        DetectorConfig(Algorithm.SW, threshold=8, window_ns=10 * SECOND_NS),
        DetectorConfig(Algorithm.CUSUM, threshold=8, bin_width_ns=1 * SECOND_NS, kappa=1),
        DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99,
                       p_false_alarm=0.01, response_timeout_ns=3 * SECOND_NS),
    )


@dataclass(frozen=True)
class BenchmarkConfig:
    """Mọi lựa chọn của một lần benchmark.

    * ``synthetic_packet_counts``: số gói của từng PCAP tổng hợp cần tạo (mỗi số >= 1);
    * ``public_pcaps`` / ``lab_pcaps``: đường dẫn PCAP có sẵn (phải tồn tại);
    * ``warmup_runs`` (>= 0) và ``measured_runs`` (>= 1): số lần chạy bỏ/giữ;
    * ``seed``: hạt giống sinh PCAP tổng hợp;
    * ``results_root``: nơi tạo thư mục ``<run_id>/`` chứa kết quả (không ghi đè);
    * ``tmp_dir``: nơi ghi tạm PCAP tổng hợp (được dọn sau khi chạy);
    * ``detector_configs``: mỗi thuật toán tối đa một cấu hình, ít nhất một;
    * ``measure_memory``/``memory_timeout_s``: bật đo peak memory ở tiến trình con;
    * ``run_id``: mặc định lấy từ giờ UTC lúc bắt đầu (dạng ``20261025T101500Z``).

    Mặc định ``measured_runs=5`` dành cho checkpoint/chạy thử; benchmark CUỐI cần 10 lần đo:
    ``BenchmarkConfig(measured_runs=10)``.
    """

    synthetic_packet_counts: tuple[int, ...] = (1_000, 10_000, 100_000)
    public_pcaps: tuple[Path, ...] = ()
    lab_pcaps: tuple[Path, ...] = ()
    warmup_runs: int = 1
    measured_runs: int = 5
    seed: int = 20261025
    results_root: Path = _EXPERIMENTS_DIR / "results" / "benchmark"
    tmp_dir: Path = _EXPERIMENTS_DIR / ".tmp"
    detector_configs: tuple[DetectorConfig, ...] = field(default_factory=default_detector_configs)
    measure_memory: bool = True
    memory_timeout_s: float = 600.0
    run_id: str | None = None

    def __post_init__(self) -> None:
        """Kiểm tra cấu hình; sai thì báo lỗi tiếng Việt."""
        # Ép về tuple/Path để cấu hình thật sự bất biến và so sánh được.
        object.__setattr__(self, "synthetic_packet_counts", tuple(self.synthetic_packet_counts))
        object.__setattr__(self, "public_pcaps", tuple(Path(p) for p in self.public_pcaps))
        object.__setattr__(self, "lab_pcaps", tuple(Path(p) for p in self.lab_pcaps))
        object.__setattr__(self, "results_root", Path(self.results_root))
        object.__setattr__(self, "tmp_dir", Path(self.tmp_dir))
        object.__setattr__(self, "detector_configs", tuple(self.detector_configs))

        if self.measured_runs < 1:
            raise ConfigError("measured_runs phải >= 1 (cần ít nhất một lần đo để có thống kê).")
        if self.warmup_runs < 0:
            raise ConfigError("warmup_runs phải >= 0.")
        for size in self.synthetic_packet_counts:
            if not isinstance(size, int) or isinstance(size, bool) or size < 1:
                raise ConfigError(f"Kích thước PCAP tổng hợp phải là số nguyên >= 1 (nhận {size!r}).")
        if not isinstance(self.seed, int) or isinstance(self.seed, bool):
            raise ConfigError("seed phải là số nguyên.")
        for path in (*self.public_pcaps, *self.lab_pcaps):
            if not path.is_file():
                raise InputError(f"Không tìm thấy tệp PCAP: {path}")
        if not (self.synthetic_packet_counts or self.public_pcaps or self.lab_pcaps):
            raise ConfigError("Cần ít nhất một đầu vào (PCAP tổng hợp, công khai hoặc lab).")
        if not self.detector_configs or len({c.algorithm_id for c in self.detector_configs}) != len(
                self.detector_configs):
            raise ConfigError("Cần ít nhất một cấu hình detector, và mỗi thuật toán chỉ một cấu hình.")
        if self.memory_timeout_s <= 0:
            raise ConfigError("memory_timeout_s phải > 0.")
        if self.run_id is not None:
            valid = self.run_id and all(ch.isalnum() or ch in "-_." for ch in self.run_id)
            if not valid:
                raise ConfigError("run_id chỉ được gồm chữ, số, '-', '_', '.' và không rỗng.")
            if set(self.run_id) == {"."}:
                raise ConfigError("run_id không được chỉ gồm dấu chấm (ví dụ '.', '..', '...').")
            if self.run_id.split(".")[0].upper() in _WINDOWS_RESERVED_NAMES:
                raise ConfigError(f"run_id không được là tên thiết bị của Windows (CON, PRN, AUX, NUL, "
                                  f"COM1-COM9, LPT1-LPT9, kể cả COM¹/COM²/COM³, LPT¹/LPT²/LPT³): "
                                  f"{self.run_id!r}.")


# --------------------------------------------------------------------------
# Thống kê
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class RunStatistics:
    """Thống kê của một dãy thời gian (ns); xem ``compute_statistics``."""

    count: int
    median_ns: float
    q1_ns: float
    q3_ns: float
    iqr_ns: float
    min_ns: int
    max_ns: int


def compute_statistics(values_ns: Sequence[int]) -> RunStatistics:
    """Tính median, Q1, Q3, IQR, min, max của dãy thời gian (số nguyên ns).

    Phân vị dùng ``statistics.quantiles(n=4, method="inclusive")``. Dãy 1 phần tử:
    Q1 = Q3 = giá trị đó, IQR = 0. Dãy rỗng: ``BenchmarkError``.
    """
    values = sorted(values_ns)
    if not values:
        raise BenchmarkError("Không có lần đo nào để tính thống kê (dãy rỗng).")
    if len(values) == 1:
        q1 = q3 = float(values[0])
    else:
        q1, _, q3 = statistics.quantiles(values, n=4, method="inclusive")
    return RunStatistics(
        count=len(values), median_ns=statistics.median(values), q1_ns=q1, q3_ns=q3,
        iqr_ns=q3 - q1, min_ns=values[0], max_ns=values[-1],
    )


def compute_throughput(packet_count: int, pcap_bytes: int, median_ns: float) -> tuple[float | None, float | None]:
    """Trả ``(gói/giây, MiB/giây)`` tính trên median; ``(None, None)`` nếu không tính được.

    Công thức: gói/giây = số gói / (median_ns / 1e9); MiB/giây = (byte / 2**20) / (median_ns / 1e9).
    Median <= 0 (không đo được) hoặc đầu vào rỗng thì trả ``None`` thay vì chia cho 0.
    """
    if median_ns <= 0 or packet_count <= 0:
        return None, None
    seconds = median_ns / SECOND_NS
    return packet_count / seconds, (pcap_bytes / (1024 * 1024)) / seconds


# --------------------------------------------------------------------------
# PCAP tổng hợp
# --------------------------------------------------------------------------
# Khung Ethernet(14) + IPv4(20, không option) + TCP(20, không payload) = 54 byte.
_FRAME = struct.Struct("!6s6sHBBHHHBBHIIHHIIHHHH")
_MAC_DST = bytes.fromhex("0200000000aa")
_MAC_SRC = bytes.fromhex("0200000000bb")
_FLAG_SYN, _FLAG_SYN_ACK, _FLAG_RST_ACK = 0x02, 0x12, 0x14
_OPEN_PORTS = frozenset((22, 80, 443, 3306, 8080))
_SCAN_STEPS = (7, 11, 13, 19, 23)  # nguyên tố cùng nhau với 65535 -> cổng quét không lặp sớm
_BASE_TIME_NS = 1_700_000_000 * SECOND_NS


def _ip(a: int, b: int, c: int, d: int) -> int:
    """Địa chỉ IPv4 dạng số nguyên 32 bit."""
    return (a << 24) | (b << 16) | (c << 8) | d


def _tcp_frame(src: int, dst: int, sport: int, dport: int, seq: int, ack: int, flags: int) -> bytes:
    """Khung Ethernet/IPv4/TCP 54 byte (checksum = 0 vì parser không kiểm tra)."""
    return _FRAME.pack(_MAC_DST, _MAC_SRC, 0x0800, 0x45, 0, 40, 0, 0, 64, 6, 0, src, dst,
                       sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)


def generate_synthetic_pcap(packet_count: int, seed: int) -> bytes:
    """Tạo PCAP cổ điển TỔNG HỢP có đúng ``packet_count`` gói (Ethernet/IPv4/TCP, micro-giây).

    ĐÂY LÀ DỮ LIỆU TỔNG HỢP, không phải PCAP lab và không phải PCAP công khai. Địa chỉ
    thuộc dải tài liệu (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

    Nội dung: vài cặp "quét" (mỗi cặp thăm rất nhiều cổng, cách nhau vài ms), nhiều cặp
    "bình thường" (chỉ vài cổng, cách nhau 0,1-1,5 s); SYN-ACK cho cổng mở, RST-ACK cho
    đa số cổng đóng, một số SYN không có phản hồi, và khoảng 4% SYN bị gửi lại sau 1 s
    (bị bước chuẩn hóa loại vì lặp). Mọi lựa chọn ngẫu nhiên đều lấy từ ``random.Random(seed)``
    nên cùng ``seed`` (và cùng phiên bản Python) cho ra đúng cùng các byte.
    Lỗi ``ConfigError`` nếu ``packet_count < 1``.
    """
    if not isinstance(packet_count, int) or isinstance(packet_count, bool) or packet_count < 1:
        raise ConfigError(f"Số gói của PCAP tổng hợp phải là số nguyên >= 1 (nhận {packet_count!r}).")
    rng = random.Random(seed)

    def new_pair(kind: str, index: int) -> dict:
        """Một cặp (nguồn, đích) cùng đồng hồ riêng; ``kind`` là 'scan' hoặc 'normal'."""
        if kind == "scan":
            src, dst = _ip(192, 0, 2, 1 + index), _ip(198, 51, 100, 10 + index)
        else:
            src, dst = _ip(203, 0, 113, 1 + index), _ip(198, 51, 100, 1 + rng.randrange(9))
        return {
            "src": src, "dst": dst, "clock": _BASE_TIME_NS + rng.randrange(5 * SECOND_NS), "k": 0,
            "offset": rng.randrange(65535), "step": rng.choice(_SCAN_STEPS),
            "ports": tuple(rng.sample((22, 80, 443, 3306, 8080), 3)),
        }

    scan_pairs = [new_pair("scan", i) for i in range(min(16, 3 + packet_count // 30_000))]
    normal_pairs = [new_pair("normal", i) for i in range(min(200, 10 + packet_count // 1_000))]

    records: list[tuple[int, int, bytes]] = []  # (micro-giây, thứ tự phát, khung)

    def emit(time_ns: int, frame: bytes) -> None:
        records.append((time_ns // 1000, len(records), frame))

    while len(records) < packet_count:
        is_scan = rng.randrange(100) < 60  # 60% số lần thử đến từ các cặp quét
        pair = rng.choice(scan_pairs if is_scan else normal_pairs)
        if is_scan:
            pair["clock"] += rng.randrange(2_000_000, 40_000_000)            # 2-40 ms
            dport = 1 + (pair["offset"] + pair["k"] * pair["step"]) % 65535   # cổng khác nhau
        else:
            pair["clock"] += rng.randrange(100_000_000, 1_500_000_000)       # 0,1-1,5 s
            dport = rng.choice(pair["ports"])                                 # ít cổng
        pair["k"] += 1
        sport, seq = 32768 + rng.randrange(28000), rng.getrandbits(32)
        syn_frame = _tcp_frame(pair["src"], pair["dst"], sport, dport, seq, 0, _FLAG_SYN)
        emit(pair["clock"], syn_frame)

        roll = rng.randrange(100)
        if is_scan:
            reply_flags = (_FLAG_SYN_ACK if dport in _OPEN_PORTS
                           else _FLAG_RST_ACK if roll < 85 else None)        # 15% cổng đóng im lặng
        else:
            reply_flags = _FLAG_SYN_ACK if roll < 95 else _FLAG_RST_ACK if roll < 98 else None
        if reply_flags is not None:
            reply_ns = pair["clock"] + rng.randrange(200_000, 2_000_000)      # 0,2-2 ms
            emit(reply_ns, _tcp_frame(pair["dst"], pair["src"], dport, sport, rng.getrandbits(32),
                                      (seq + 1) & 0xFFFFFFFF, reply_flags))
        if rng.randrange(100) < 4:                                            # SYN gửi lại sau 1 s
            emit(pair["clock"] + SECOND_NS, syn_frame)

    records.sort(key=lambda r: (r[0], r[1]))
    out = bytearray(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
    for micros, _, frame in records[:packet_count]:
        out += struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000, len(frame), len(frame))
        out += frame
    return bytes(out)


# --------------------------------------------------------------------------
# Đo bộ nhớ
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class MemoryReading:
    """Một lần đọc bộ nhớ của CHÍNH tiến trình đang chạy (đơn vị byte).

    ``peak_rss_bytes``/``current_rss_bytes`` là ``None`` nếu không đo được; khi đó
    ``reason`` giải thích. ``method`` ghi nguồn số liệu.
    """

    peak_rss_bytes: int | None
    current_rss_bytes: int | None
    method: str
    reason: str | None = None


def _normalize_ru_maxrss(value: int, system: str) -> int:
    """Đổi ``ru_maxrss`` sang byte: macOS (Darwin) đã là byte, các Unix khác là KiB."""
    return value if system == "Darwin" else value * 1024


def _parse_proc_status_kib(text: str, key: str) -> int | None:
    """Đọc dòng ``<key>:   <số> kB`` trong nội dung ``/proc/self/status``; trả byte hoặc ``None``."""
    for line in text.splitlines():
        if line.startswith(key + ":"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return None


def read_memory_usage() -> MemoryReading:
    """Đọc peak RSS và RSS hiện tại của tiến trình này theo từng hệ điều hành (xem docstring module)."""
    system = platform.system()
    peak: int | None = None
    current: int | None = None
    method = "không có"
    notes: list[str] = []

    if system == "Windows":
        if psutil is not None:
            try:
                info = psutil.Process().memory_info()
                peak = getattr(info, "peak_wset", None)
                current = info.rss
                method = "psutil.Process().memory_info() (peak_wset, rss)"
                if peak is None:
                    notes.append("psutil không cung cấp peak_wset")
            except Exception as exc:  # noqa: BLE001 - chỉ để ghi lý do (không đo được thì trả None)
                notes.append(f"psutil lỗi: {exc}")
        else:
            notes.append("Windows cần psutil (cài extra 'benchmark') để đo peak RSS; không có psutil nên không đo")
    else:
        status_text = None
        try:
            status_text = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
        except OSError:
            notes.append("không đọc được /proc/self/status")
        if status_text is not None:
            peak = _parse_proc_status_kib(status_text, "VmHWM")
            current = _parse_proc_status_kib(status_text, "VmRSS")
            if peak is not None:
                method = "/proc/self/status (VmHWM, VmRSS)"
        if peak is None and resource is not None:
            try:
                peak = _normalize_ru_maxrss(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, system)
                method = "resource.getrusage(RUSAGE_SELF).ru_maxrss"
            except (OSError, ValueError) as exc:
                notes.append(f"getrusage lỗi: {exc}")
        if current is None and psutil is not None:
            try:
                current = psutil.Process().memory_info().rss
                method += " + psutil rss"
            except Exception as exc:  # noqa: BLE001
                notes.append(f"psutil lỗi: {exc}")

    # Chỉ nhận số dương; số 0/âm nghĩa là nguồn không đáng tin -> coi như không đo được.
    if peak is not None and peak <= 0:
        notes.append(f"nguồn trả peak không hợp lệ ({peak})")
        peak = None
    if current is not None and current <= 0:
        current = None
    reason = None
    if peak is None:
        reason = "; ".join(notes) or f"hệ điều hành {system} chưa có cách đo peak RSS"
    return MemoryReading(peak, current, method, reason)


@dataclass(frozen=True)
class MemoryMeasurement:
    """Kết quả đo peak memory của một đầu vào, đo ở tiến trình con.

    * ``peak_rss_bytes``: peak RSS cả tiến trình con sau khi chạy end-to-end;
    * ``baseline_rss_bytes`` / ``baseline_peak_rss_bytes``: RSS hiện tại và peak ngay sau import;
    * ``peak_rss_growth_bytes``: peak cuối - peak nền (>= 0), ``None`` nếu không tính được;
    * ``reason``: lý do khi có trường ``None`` (không bao giờ bịa số).
    """

    peak_rss_bytes: int | None
    baseline_rss_bytes: int | None
    baseline_peak_rss_bytes: int | None
    peak_rss_growth_bytes: int | None
    method: str
    reason: str | None


# Mã chạy trong tiến trình con (``python -c``): nạp chính tệp này theo đường dẫn rồi gọi
# ``_memory_child``. Yêu cầu nhận qua stdin (JSON); kết quả in ra một dòng có tiền tố cố định
# để không lẫn với thông báo khác.
_CHILD_MARKER = "BENCHMARK_MEMORY_JSON:"
_CHILD_BOOTSTRAP = """
import importlib.util, json, sys
request = json.loads(sys.stdin.read())
spec = importlib.util.spec_from_file_location("benchmark_memory_child", request["module_path"])
module = importlib.util.module_from_spec(spec)
sys.modules["benchmark_memory_child"] = module
spec.loader.exec_module(module)
print(module._CHILD_MARKER + json.dumps(module._memory_child(request)))
"""


def _config_to_plain(config: DetectorConfig) -> dict[str, Any]:
    """Đổi ``DetectorConfig`` sang dict thuần (chỉ field có giá trị) để gửi sang tiến trình con/ghi JSON."""
    plain: dict[str, Any] = {"algorithm_id": config.algorithm_id.value}
    for name, value in asdict(config).items():
        if name != "algorithm_id" and value is not None:
            plain[name] = value
    return plain


def _config_from_plain(plain: dict[str, Any]) -> DetectorConfig:
    """Ngược lại của ``_config_to_plain``."""
    values = dict(plain)
    return DetectorConfig(Algorithm(values.pop("algorithm_id")), **values)


def _memory_child(request: dict[str, Any]) -> dict[str, Any]:
    """Chạy TRONG tiến trình con: đọc RSS nền, chạy end-to-end một lần, đọc peak."""
    baseline = read_memory_usage()  # sau import, trước khi đọc PCAP
    data = Path(request["pcap_path"]).read_bytes()
    configs = tuple(_config_from_plain(c) for c in request["configs"])
    analyze_pcap(data, configs, now=FIXED_NOW, commit="benchmark")
    return {"baseline": asdict(baseline), "final": asdict(read_memory_usage())}


def measure_peak_memory(pcap_path: Path, configs: Sequence[DetectorConfig], *,
                        timeout_s: float = 600.0) -> MemoryMeasurement:
    """Đo peak RSS của chuỗi end-to-end trên ``pcap_path`` trong MỘT tiến trình con mới.

    Không bao giờ ném lỗi vì tiến trình con hỏng: khi đó trả số đo ``None`` kèm ``reason``.
    """
    request = {
        "module_path": str(Path(__file__).resolve()),
        "pcap_path": str(pcap_path),
        "configs": [_config_to_plain(c) for c in configs],
    }

    def unavailable(reason: str) -> MemoryMeasurement:
        return MemoryMeasurement(None, None, None, None, "không đo được", reason)

    try:
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", _CHILD_BOOTSTRAP], input=json.dumps(request),
            capture_output=True, text=True, encoding="utf-8", timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return unavailable(f"không chạy được tiến trình con: {exc}")
    if done.returncode != 0:
        tail = (done.stderr or "").strip().splitlines()[-1:] or ["(không có thông báo lỗi)"]
        return unavailable(f"tiến trình con thoát với mã {done.returncode}: {tail[0]}")
    lines = [ln for ln in done.stdout.splitlines() if ln.startswith(_CHILD_MARKER)]
    if not lines:
        return unavailable("tiến trình con không trả kết quả đo")
    try:
        payload = json.loads(lines[-1][len(_CHILD_MARKER):])
        base, final = MemoryReading(**payload["baseline"]), MemoryReading(**payload["final"])
    except (ValueError, KeyError, TypeError) as exc:
        return unavailable(f"không đọc được kết quả của tiến trình con: {exc}")

    peak = final.peak_rss_bytes
    if peak is None:
        return MemoryMeasurement(None, base.current_rss_bytes, base.peak_rss_bytes, None, final.method,
                                 final.reason or "không đo được peak RSS")
    growth, reason = None, None
    if base.peak_rss_bytes is None:
        reason = "không đo được peak lúc nền nên không tính được phần tăng thêm"
    elif peak < base.peak_rss_bytes:
        reason = "peak cuối nhỏ hơn peak nền (nguồn số liệu không nhất quán); bỏ phần tăng thêm"
    else:
        growth = peak - base.peak_rss_bytes
    return MemoryMeasurement(peak, base.current_rss_bytes, base.peak_rss_bytes, growth, final.method, reason)


# --------------------------------------------------------------------------
# Thông tin máy
# --------------------------------------------------------------------------
def _read_text(path: str) -> str | None:
    """Đọc tệp văn bản nhỏ; lỗi thì ``None``."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _cpu_name(system: str) -> str | None:
    """Tên CPU nếu lấy được (không bịa)."""
    if system == "Linux":
        for line in (_read_text("/proc/cpuinfo") or "").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip() or None
    elif system == "Windows":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip() or None
        except (ImportError, OSError):
            pass
    return platform.processor() or None


def _ram_total_bytes(system: str) -> int | None:
    """Tổng RAM vật lý (byte) nếu lấy được."""
    if psutil is not None:
        try:
            return int(psutil.virtual_memory().total)
        except Exception:  # noqa: BLE001 - dùng nhánh dự phòng bên dưới
            pass
    if system == "Linux":
        return _parse_proc_status_kib(_read_text("/proc/meminfo") or "", "MemTotal")
    if system == "Windows":
        try:
            import ctypes

            class MemoryStatus(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = MemoryStatus()
            status.dwLength = ctypes.sizeof(status)
            if ctypes.WinDLL("kernel32").GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.ullTotalPhys)
        except (AttributeError, OSError):
            pass
    return None


def platform_note_for(system: str) -> str:
    """Ghi chú về giá trị của số đo theo hệ điều hành (không khẳng định đã xác minh máy)."""
    if system != "Linux":
        return (f"Hệ điều hành là {system}: số đo sơ bộ, không phải benchmark cuối "
                "(benchmark cuối do chủ dự án chạy trên Linux).")
    return ("Hệ điều hành là Linux, nhưng cần xác minh máy, CPU governor và tải nền trước khi "
            "dùng làm benchmark cuối; script không tự xác minh các điều này.")


def collect_system_info() -> dict[str, Any]:
    """Thông tin OS/phần cứng/phiên bản để tái lập; trường không lấy được thì ``None``."""
    system = platform.system()
    governor = _read_text("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor") if system == "Linux" else None
    try:
        load_average = list(os.getloadavg())
    except (AttributeError, OSError):
        load_average = None
    return {
        "os": system,
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "cpu_name": _cpu_name(system),
        "cpu_logical_cores": os.cpu_count(),
        "ram_total_bytes": _ram_total_bytes(system),
        "cpu_governor": governor.strip() if governor else None,
        "load_average_at_start": load_average,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "psutil_version": getattr(psutil, "__version__", None),
        "portscan_lab_version": PORTSCAN_LAB_VERSION,
    }


# --------------------------------------------------------------------------
# Dấu vân tay kết quả (chứng cứ "cùng một công việc")
# --------------------------------------------------------------------------
def _digest(text: str) -> str:
    """16 ký tự đầu của SHA-256 (đủ để phát hiện kết quả khác nhau)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _fp_parse(parsed) -> dict[str, Any]:
    """Dấu vân tay kết quả ``read_pcap``."""
    summary, attempts, responses = parsed
    return {"packet_count": summary.packet_count, "raw_attempts": len(attempts),
            "raw_responses": len(responses), "digest": _digest(repr((summary, len(attempts), len(responses))))}


def _fp_normalize(norm) -> dict[str, Any]:
    """Dấu vân tay kết quả ``normalize_events``: các số đếm và digest thứ tự attempt/kết quả trial."""
    packet_indexes = ",".join(str(a.packet_index) for a in norm.attempts)
    outcomes = ",".join(t.outcome.value for t in norm.trials)
    return {"attempts_after_dedup": len(norm.attempts), "trial_count": len(norm.trials),
            "duplicate_attempts": norm.duplicate_attempts, "unmatched_responses": norm.unmatched_responses,
            "digest": _digest(f"{packet_indexes}|{outcomes}|{norm.duplicate_attempts}|{norm.unmatched_responses}")}


def _fp_results(results: dict) -> dict[str, Any]:
    """Dấu vân tay kết quả detector: số cặp, số cặp có cảnh báo, digest theo từng thuật toán."""
    algo_digests, pairs, alerted = {}, {}, {}
    for algo in Algorithm:
        if algo in results:
            algo_digests[algo.value] = _digest("\n".join(repr(r) for r in results[algo]))
            pairs[algo.value] = len(results[algo])
            alerted[algo.value] = sum(1 for r in results[algo] if r.first_alert is not None)
    return {"pairs": pairs, "alerted_pairs": alerted, "algo_digests": algo_digests,
            "digest": _digest(json.dumps(algo_digests, sort_keys=True))}


def _fp_end_to_end(run) -> dict[str, Any]:
    """Dấu vân tay kết quả ``analyze_pcap``: chuẩn hóa + detector + số gói/attempt/phản hồi thô.

    ``raw_attempts`` = attempt sau loại lặp + số bản lặp bị loại; ``raw_responses`` = số trial đã
    ghép được phản hồi (SUCCESS/FAILURE) + số phản hồi không ghép được. Hai số này phải bằng số
    đếm của ``read_pcap`` nếu cả hai công đoạn cùng xử lý một công việc.

    Khóa ``"digest"`` (ghi đè bởi ``_fp_results``) là digest KẾT QUẢ DETECTOR; digest chuẩn hóa
    (thứ tự ``packet_index`` và outcome từng trial) được giữ riêng ở ``"normalize_digest"`` để
    ``_verify_cross_stage`` so với công đoạn ``normalize``.
    """
    norm = run.normalization
    answered = sum(1 for t in norm.trials if t.outcome in (TrialOutcome.SUCCESS, TrialOutcome.FAILURE))
    return {**_fp_normalize(norm), **_fp_results(run.results),
            "normalize_digest": _fp_normalize(norm)["digest"],
            "packet_count": run.summary.packet_count,
            "raw_attempts": len(norm.attempts) + norm.duplicate_attempts,
            "raw_responses": answered + norm.unmatched_responses}


def _ensure_same_work(input_id: str, stage: str, reference: dict, current: dict, run_label: str) -> None:
    """Báo ``BenchmarkError`` nếu một lần chạy cho kết quả khác lần đầu của cùng công đoạn."""
    if current != reference:
        raise BenchmarkError(
            f"Kết quả công đoạn {stage} của đầu vào {input_id} khác nhau giữa các lần chạy "
            f"({run_label}): lần đầu {reference} khác {current}. Số đo không còn so sánh được."
        )


def _verify_cross_stage(input_id: str, configs, fingerprints: dict[str, dict]) -> None:
    """Kiểm tra các công đoạn khác nhau cùng xử lý một công việc (cùng số gói/attempt/phản hồi, cùng kết quả detector)."""
    e2e, norm = fingerprints["end_to_end"], fingerprints["normalize"]
    for key in ("attempts_after_dedup", "trial_count", "duplicate_attempts", "unmatched_responses"):
        if e2e[key] != norm[key]:
            raise BenchmarkError(f"Đầu vào {input_id}: end_to_end và normalize khác nhau ở {key} "
                                 f"({e2e[key]} != {norm[key]}).")
    # Số đếm giống nhau chưa đủ: outcome (SUCCESS/FAILURE/TIMEOUT/CENSORED) và thứ tự packet_index
    # cũng phải giống, nếu không hai công đoạn đang xử lý hai công việc khác nhau.
    if e2e["normalize_digest"] != norm["digest"]:
        raise BenchmarkError(f"Đầu vào {input_id}: normalize và end_to_end khác nhau ở digest chuẩn hóa "
                             f"(thứ tự attempt hoặc outcome của trial): {norm['digest']} != "
                             f"{e2e['normalize_digest']}.")
    parse =fingerprints["read_parse"]
    for key in ("packet_count", "raw_attempts", "raw_responses"):
        if parse[key] != e2e[key]:
            raise BenchmarkError(f"Đầu vào {input_id}: read_parse và end_to_end khác nhau ở {key} "
                                 f"({parse[key]} != {e2e[key]}).")
    for config in configs:
        algo = config.algorithm_id.value
        stage = f"detect_{algo.lower()}"
        if fingerprints[stage]["algo_digests"][algo] != e2e["algo_digests"][algo]:
            raise BenchmarkError(f"Đầu vào {input_id}: kết quả {stage} khác kết quả {algo} trong end_to_end.")
    if fingerprints["detect_total"]["digest"] != e2e["digest"]:
        raise BenchmarkError(f"Đầu vào {input_id}: detect_total khác kết quả detector trong end_to_end.")


# --------------------------------------------------------------------------
# Đo thời gian
# --------------------------------------------------------------------------
def _time_call(function: Callable[[], Any]) -> tuple[int, Any]:
    """Chạy ``function()`` một lần và trả ``(ns, kết quả)``; gc.collect() trước, gc tắt trong vùng đo.

    Trạng thái gc cũ được khôi phục trong ``finally`` (kể cả khi ``function`` ném lỗi): đang bật
    thì bật lại, đang tắt thì để nguyên tắt.
    """
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        start = time.perf_counter_ns()
        result = function()
        elapsed = time.perf_counter_ns() - start
    finally:
        if was_enabled:
            gc.enable()
    return elapsed, result


def stage_names(configs: Sequence[DetectorConfig]) -> tuple[str, ...]:
    """Tên các công đoạn theo thứ tự đo, tùy các thuật toán có trong ``configs``."""
    present = {c.algorithm_id for c in configs}
    detectors = tuple(f"detect_{a.value.lower()}" for a in Algorithm if a in present)
    return ("read_parse", "normalize", *detectors, "detect_total", "end_to_end")


def _call_detector(algo: Algorithm, normalization, config: DetectorConfig):
    """Gọi đúng detector như ``analyze_pcap``: SW/CUSUM dùng attempt, TRW dùng trial."""
    if algo is Algorithm.SW:
        return detect_sw(normalization.attempts, config)
    if algo is Algorithm.CUSUM:
        return detect_cusum(normalization.attempts, config)
    return detect_trw(normalization.trials, config)


def _build_stage_runners(data: bytes, configs: tuple[DetectorConfig, ...]):
    """Chuẩn bị đầu vào (NGOÀI vùng đo) và trả ``(runners, dấu_vân_tay_chuẩn_hóa, summary)``.

    ``runners`` là dict ``tên công đoạn -> (hàm_chạy, hàm_lấy_dấu_vân_tay)`` theo thứ tự đo.
    """
    by_algo = {c.algorithm_id: c for c in configs}
    timeout_ns = (by_algo[Algorithm.TRW].response_timeout_ns if Algorithm.TRW in by_algo
                  else DEFAULT_RESPONSE_TIMEOUT_NS)
    summary, attempts, responses = read_pcap(data)
    normalization = normalize_events(attempts, responses, capture_end_ns=summary.end_ns,
                                     response_timeout_ns=timeout_ns)
    order = [a for a in Algorithm if a in by_algo]

    runners: dict[str, tuple[Callable[[], Any], Callable[[Any], dict]]] = {
        "read_parse": (lambda: read_pcap(data), _fp_parse),
        "normalize": (lambda: normalize_events(attempts, responses, capture_end_ns=summary.end_ns,
                                               response_timeout_ns=timeout_ns), _fp_normalize),
    }
    for algo in order:
        runners[f"detect_{algo.value.lower()}"] = (
            (lambda algo=algo: _call_detector(algo, normalization, by_algo[algo])),
            (lambda result, algo=algo: _fp_results({algo: result})),
        )
    runners["detect_total"] = (
        lambda: {algo: _call_detector(algo, normalization, by_algo[algo]) for algo in order},  # tuần tự
        _fp_results,
    )
    runners["end_to_end"] = (
        lambda: analyze_pcap(data, configs, now=FIXED_NOW, commit="benchmark"),
        _fp_end_to_end,
    )
    return runners, _fp_normalize(normalization), summary


RAW_COLUMNS = (
    "sequence", "input_id", "source", "stage", "run_index", "is_warmup", "elapsed_ns", "packet_count",
    "pcap_bytes", "attempts_after_dedup", "trial_count", "alerted_pairs", "result_digest",
)
SUMMARY_COLUMNS = (
    "input_id", "source", "stage", "measured_runs", "packet_count", "pcap_bytes", "median_ns", "q1_ns",
    "q3_ns", "iqr_ns", "min_ns", "max_ns", "packets_per_second", "mib_per_second",
    "peak_rss_bytes", "baseline_rss_bytes", "baseline_peak_rss_bytes", "peak_rss_growth_bytes",
    "peak_rss_note",
)


@dataclass(frozen=True)
class BenchmarkInput:
    """Một đầu vào đã sẵn sàng: id, nguồn, đường dẫn tệp (tạm với PCAP tổng hợp)."""

    input_id: str
    source: str
    path: Path
    is_temporary: bool
    generator: dict[str, Any] | None = None


@dataclass(frozen=True)
class BenchmarkResult:
    """Kết quả một lần benchmark: thư mục đã ghi, các dòng thô/tóm tắt và metadata."""

    run_dir: Path
    raw_rows: list[dict[str, Any]]
    summary_rows: list[dict[str, Any]]
    metadata: dict[str, Any]


def _measure_stage(input_id: str, stage: str, run: Callable[[], Any], fingerprint_of: Callable[[Any], dict],
                   common: dict, config: BenchmarkConfig, sequence_start: int) -> tuple[list[dict], list[int], dict]:
    """Đo một công đoạn, giữ mọi dòng thô và chỉ đưa lượt sau làm nóng vào thống kê."""
    rows: list[dict] = []
    measured: list[int] = []
    reference: dict | None = None
    for run_index in range(config.warmup_runs + config.measured_runs):
        is_warmup = run_index < config.warmup_runs
        elapsed, result = _time_call(run)
        current = fingerprint_of(result)  # Kiểm tra kết quả sau khi đồng hồ đã dừng.
        del result
        if reference is None:
            reference = current
        else:
            label = f"lần chạy #{run_index}{' (warm-up)' if is_warmup else ''}"
            _ensure_same_work(input_id, stage, reference, current, label)

        rows.append({
            **common, "sequence": sequence_start + run_index, "stage": stage, "run_index": run_index,
            "is_warmup": int(is_warmup), "elapsed_ns": elapsed,
            "alerted_pairs": json.dumps(current.get("alerted_pairs", {}), sort_keys=True),
            "result_digest": current["digest"],
        })
        if not is_warmup:
            measured.append(elapsed)

    assert reference is not None  # Cấu hình yêu cầu ít nhất một lượt đo.
    return rows, measured, reference


def measure_input(item: BenchmarkInput, data: bytes, config: BenchmarkConfig, sequence_start: int,
                  progress: Callable[[str], None]) -> tuple[list[dict], list[dict], dict, int]:
    """Đo mọi công đoạn của một đầu vào; trả ``(dòng_thô, dòng_tóm_tắt, thông_tin_đầu_vào, sequence_kế)``."""
    runners, norm_fp, summary = _build_stage_runners(data, config.detector_configs)
    common = {"input_id": item.input_id, "source": item.source, "packet_count": summary.packet_count,
              "pcap_bytes": len(data), "attempts_after_dedup": norm_fp["attempts_after_dedup"],
              "trial_count": norm_fp["trial_count"]}
    raw_rows: list[dict] = []
    summary_rows: list[dict] = []
    fingerprints: dict[str, dict] = {}
    sequence = sequence_start

    for stage, (run, fingerprint_of) in runners.items():
        progress(f"  đo {item.input_id} / {stage} ...")
        rows, measured, reference = _measure_stage(
            item.input_id, stage, run, fingerprint_of, common, config, sequence,
        )
        raw_rows.extend(rows)
        sequence += len(rows)
        fingerprints[stage] = reference
        stats = compute_statistics(measured)
        per_second, mib_per_second = compute_throughput(summary.packet_count, len(data), stats.median_ns)
        summary_rows.append({
            "input_id": item.input_id, "source": item.source, "stage": stage, "measured_runs": stats.count,
            "packet_count": summary.packet_count, "pcap_bytes": len(data), "median_ns": stats.median_ns,
            "q1_ns": stats.q1_ns, "q3_ns": stats.q3_ns, "iqr_ns": stats.iqr_ns, "min_ns": stats.min_ns,
            "max_ns": stats.max_ns, "packets_per_second": per_second, "mib_per_second": mib_per_second,
        })

    _verify_cross_stage(item.input_id, config.detector_configs, fingerprints)

    memory = None
    if config.measure_memory:
        progress(f"  đo peak memory của {item.input_id} (tiến trình con mới) ...")
        memory = measure_peak_memory(item.path, config.detector_configs, timeout_s=config.memory_timeout_s)
        for row in summary_rows:
            if row["stage"] == "end_to_end":
                row.update(peak_rss_bytes=memory.peak_rss_bytes, baseline_rss_bytes=memory.baseline_rss_bytes,
                           baseline_peak_rss_bytes=memory.baseline_peak_rss_bytes,
                           peak_rss_growth_bytes=memory.peak_rss_growth_bytes,
                           peak_rss_note=memory.reason or "")
    info = {
        "input_id": item.input_id, "source": item.source, "packet_count": summary.packet_count,
        "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "work": {k: norm_fp[k] for k in ("attempts_after_dedup", "trial_count", "duplicate_attempts",
                                         "unmatched_responses")},
        "alerted_pairs": fingerprints["end_to_end"]["alerted_pairs"],
        "memory": None if memory is None else asdict(memory),
    }
    return raw_rows, summary_rows, info, sequence


# --------------------------------------------------------------------------
# Chạy toàn bộ và ghi kết quả
# --------------------------------------------------------------------------
def _relative_path(path: Path) -> str:
    """Đường dẫn tương đối so với gốc dự án (dùng ``/``); ngoài dự án thì giữ đường dẫn tuyệt đối."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(_REPO_ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


def _write_csv(path: Path, columns: Sequence[str], rows: Sequence[dict]) -> None:
    """Ghi CSV UTF-8, ``None`` thành ô trống."""
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(columns), lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: ("" if row.get(column) is None else row[column]) for column in columns})


def _git_info() -> dict[str, Any]:
    """Commit Git thật của mã nguồn và cờ working tree có thay đổi chưa commit hay không."""
    raw = read_git_commit()
    if raw is None:
        return {"commit": None, "working_tree_dirty": None, "note": "không đọc được Git"}
    dirty = raw.endswith("+dirty")
    return {"commit": raw.removesuffix("+dirty"), "working_tree_dirty": dirty, "note": None}


def _utc_text(moment: datetime) -> str:
    """Giờ UTC dạng ISO 8601 có hậu tố Z."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_benchmark(config: BenchmarkConfig | None = None, *,
                  progress: Callable[[str], None] | None = None) -> BenchmarkResult:
    """Chạy toàn bộ benchmark theo ``config`` và ghi ``raw_runs.csv``, ``summary.csv``, ``metadata.json``.

    Thư mục kết quả là ``results_root/<run_id>``; nếu đã tồn tại thì báo ``ConfigError`` và
    KHÔNG ghi đè. PCAP tổng hợp được ghi tạm vào ``tmp_dir`` và xóa khi xong.
    """
    config = config or BenchmarkConfig()
    log = progress or (lambda message: None)
    started = datetime.now(timezone.utc)
    run_id = config.run_id or started.strftime("%Y%m%dT%H%M%SZ")
    run_dir = config.results_root / run_id
    if run_dir.exists():
        raise ConfigError(f"Thư mục kết quả đã tồn tại, không ghi đè: {run_dir}")

    git = _git_info()                        # đọc Git trước khi tạo tệp mới
    system_info = collect_system_info()
    started_perf = time.perf_counter()

    items: list[BenchmarkInput] = []
    created: list[Path] = []
    raw_rows: list[dict] = []
    summary_rows: list[dict] = []
    infos: list[dict] = []
    try:
        for count in config.synthetic_packet_counts:
            input_id = f"synthetic_{count}pkts_seed{config.seed}"
            config.tmp_dir.mkdir(parents=True, exist_ok=True)
            path = config.tmp_dir / f"{run_id}_{input_id}.pcap"
            path.write_bytes(generate_synthetic_pcap(count, config.seed))
            created.append(path)
            items.append(BenchmarkInput(input_id, SOURCE_SYNTHETIC, path, True, {
                "function": "generate_synthetic_pcap", "packet_count": count, "seed": config.seed,
                "note": "Dữ liệu TỔNG HỢP, không phải PCAP lab hay PCAP công khai."}))
        for source, paths in ((SOURCE_PUBLIC, config.public_pcaps), (SOURCE_LAB, config.lab_pcaps)):
            for path in paths:
                items.append(BenchmarkInput(f"{source}__{path.name}", source, path, False))
        ids = [item.input_id for item in items]
        if len(set(ids)) != len(ids):
            raise ConfigError("Có hai đầu vào trùng input_id (trùng tên tệp hoặc trùng kích thước).")

        sequence = 0
        for item in items:
            log(f"Đầu vào {item.input_id} ({item.source})")
            data = item.path.read_bytes()
            rows, summaries, info, sequence = measure_input(item, data, config, sequence, log)
            del data
            info["relative_path"] = None if item.is_temporary else _relative_path(item.path)
            if item.generator is not None:
                info["generator"] = item.generator
            raw_rows += rows
            summary_rows += summaries
            infos.append(info)
    finally:
        for path in created:
            path.unlink(missing_ok=True)
        try:
            config.tmp_dir.rmdir()  # chỉ xóa được khi rỗng
        except OSError:
            pass

    finished = datetime.now(timezone.utc)
    stages = stage_names(config.detector_configs)
    metadata = {
        "benchmark_schema_version": BENCHMARK_SCHEMA_VERSION,
        "run_id": run_id,
        "started_at_utc": _utc_text(started),
        "finished_at_utc": _utc_text(finished),
        "duration_seconds": round(time.perf_counter() - started_perf, 3),
        "platform_note": platform_note_for(platform.system()),
        "data_note": ("Nguồn 'synthetic' là dữ liệu TỔNG HỢP; không phải PCAP lab hay PCAP công khai; "
                      "không có nhãn và không dùng để đánh giá detector."),
        "config": {
            "warmup_runs": config.warmup_runs, "measured_runs": config.measured_runs, "seed": config.seed,
            "synthetic_packet_counts": list(config.synthetic_packet_counts),
            "public_pcaps": [_relative_path(p) for p in config.public_pcaps],
            "lab_pcaps": [_relative_path(p) for p in config.lab_pcaps],
            "detector_configs": [_config_to_plain(c) for c in config.detector_configs],
            "detector_params_note": DETECTOR_PARAMS_NOTE,
            "measure_memory": config.measure_memory,
        },
        "inputs": infos,
        "git": git,
        "system": system_info,
        "timing": {
            "clock": "time.perf_counter_ns", "gc_policy": GC_POLICY, "statistics_method": STATISTICS_METHOD,
            "scope_note": TIMING_SCOPE_NOTE,
            "stages": list(stages),
            "measurement_order": {
                "description": ("Tuần tự: với từng đầu vào lần lượt từng công đoạn (warm-up rồi các lần đo), "
                                "sau đó đo peak memory ở tiến trình con; không chạy chồng."),
                "inputs": [item.input_id for item in items],
                "stages": list(stages),
            },
            "end_to_end_options": {"now": _utc_text(FIXED_NOW), "commit": "benchmark"},
        },
        "memory_scope": ("Peak RSS CẢ tiến trình con mới (gồm trình thông dịch, module đã import, byte tệp PCAP "
                         "và kết quả), chỉ chạy end-to-end một lần mỗi đầu vào; peak_rss_growth_bytes = "
                         "peak cuối - peak ngay sau import."),
        "big_o_note": "Big-O không được suy ra từ benchmark này.",
    }

    run_dir.parent.mkdir(parents=True, exist_ok=True)
    run_dir.mkdir(exist_ok=False)  # nguyên tử: thất bại nếu thư mục vừa xuất hiện
    _write_csv(run_dir / "raw_runs.csv", RAW_COLUMNS, raw_rows)
    _write_csv(run_dir / "summary.csv", SUMMARY_COLUMNS, summary_rows)
    (run_dir / "metadata.json").write_text(
        json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return BenchmarkResult(run_dir, raw_rows, summary_rows, metadata)


def _configure_output_encoding() -> None:
    """Đặt stdout sang UTF-8 (lỗi ký tự thì thay '?') để in tiếng Việt không chết trên Windows.

    Khi stdout bị chuyển hướng ra pipe/tệp, Python trên Windows dùng bảng mã cp1252 và ``print``
    chữ có dấu sẽ ném ``UnicodeEncodeError``. Luồng không có ``reconfigure`` (ví dụ ``StringIO``)
    hoặc không đổi được thì giữ nguyên.
    """
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is None:
        return
    try:
        reconfigure(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass


def main() -> None:
    """Điểm vào khi chạy trực tiếp: dùng ``BenchmarkConfig`` mặc định, không đọc tham số dòng lệnh."""
    _configure_output_encoding()
    result = run_benchmark(BenchmarkConfig(), progress=print)
    print()
    print(result.metadata["platform_note"])
    print(f"{'đầu vào':<34}{'công đoạn':<14}{'median (ms)':>13}{'IQR (ms)':>11}{'gói/giây':>13}")
    for row in result.summary_rows:
        per_second = row["packets_per_second"]
        print(f"{row['input_id']:<34}{row['stage']:<14}{row['median_ns'] / 1e6:>13.3f}"
              f"{row['iqr_ns'] / 1e6:>11.3f}{'' if per_second is None else format(per_second, ',.0f'):>13}")
    print(f"Đã ghi kết quả vào: {result.run_dir}")


if __name__ == "__main__":
    main()
