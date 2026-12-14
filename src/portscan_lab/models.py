from __future__ import annotations

from dataclasses import dataclass, fields
from enum import Enum
from typing import Any

# Lỗi dữ liệu đầu vào (tệp PCAP không hợp lệ hoặc không đọc được).
class InputError(ValueError):
    pass

# Lỗi cấu hình thuật toán (thiếu tham số, thừa tham số hoặc giá trị ngoài miền).
class ConfigError(ValueError):
    pass

# --------------------------------------------------------------------------
# Các kiểu liệt kê (Enum). Kế thừa ``str`` để khi ghi JSON ra đúng chuỗi.
# --------------------------------------------------------------------------
# Ba thuật toán phát hiện quét cổng dọc của dự án.
class Algorithm(str, Enum):
    SW = "SW"        # Sliding Window: đếm cổng khác nhau trong cửa sổ trượt
    CUSUM = "CUSUM"  # Cộng dồn cổng mới theo từng khoảng thời gian (bin)
    TRW = "TRW"      # Threshold Random Walk: kiểm định tuần tự theo kết quả kết nối

# Hai loại gói phản hồi TCP mà TRW dùng để đánh giá cổng mở hay đóng.
class ResponseKind(str, Enum):
    SYN_ACK = "SYN_ACK"  # cổng mở  -> kết nối "thành công"
    RST_ACK = "RST_ACK"  # cổng đóng -> kết nối "thất bại"

# Trạng thái sau khi đọc tệp PCAP (bình thường, rỗng, hoặc một phần).
class ParseStatus(str, Enum):
    OK = "ok"
    EMPTY = "empty"
    PARTIAL = "partial"

# Kết quả của một lần thử SYN sau khi ghép với phản hồi hoặc hết hạn chờ.
class TrialOutcome(str, Enum):
    SUCCESS = "success"    # nhận SYN-ACK đúng hạn
    FAILURE = "failure"    # nhận RST-ACK đúng hạn
    TIMEOUT = "timeout"    # hết hạn mà capture vẫn còn -> coi như không phản hồi
    CENSORED = "censored"  # hạn nằm sau cuối capture -> chưa biết kết quả, bỏ qua

# --------------------------------------------------------------------------
# to_dict() dùng chung cho các model được xuất ra JSON/CSV.
# --------------------------------------------------------------------------
# Đổi đệ quy model/tuple/Enum sang kiểu thuần (dict/list/str) để ghi JSON.
def _plain(value: Any) -> Any:
    if isinstance(value, _Exportable):
        return {"schema_version": 2, **{f.name: _plain(getattr(value, f.name)) for f in fields(value)}}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, Enum):
        return value.value
    return value

# Lớp cha dùng chung hàm to_dict() cho các model cần xuất ra JSON/CSV.
class _Exportable:
    # Chuyển đối tượng thành dict kèm schema_version = 2.
    def to_dict(self) -> dict[str, Any]:
        return _plain(self)

# --------------------------------------------------------------------------
# Dữ liệu trích từ PCAP
# --------------------------------------------------------------------------
# Một gói SYN (một lần thử kết nối) trích từ tệp PCAP.
@dataclass(frozen=True)
class Attempt:
    timestamp_ns: int
    packet_index: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_seq: int

    # Trả về cặp (IP nguồn, IP đích) mà detector theo dõi.
    @property
    def pair(self) -> tuple[str, str]:
        return self.src_ip, self.dst_ip

# Một gói phản hồi SYN-ACK hoặc RST-ACK trích từ tệp PCAP, chưa ghép với SYN.
@dataclass(frozen=True)
class Response:
    timestamp_ns: int
    packet_index: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    kind: ResponseKind
    ack_number: int

# Bảng thống kê tổng kết sau khi đọc tệp PCAP (số gói, byte, giao thức, gói bỏ qua).
@dataclass(frozen=True)
class ParseSummary(_Exportable):
    packet_count: int
    byte_count: int
    protocol_counts: tuple[tuple[str, int], ...]
    start_ns: int | None
    end_ns: int | None
    skipped: tuple[tuple[str, int], ...]
    status: ParseStatus

# --------------------------------------------------------------------------
# Cấu hình và kết quả detector
# --------------------------------------------------------------------------
# Mỗi thuật toán cần đúng các tham số này (và không được có tham số khác).
fields_by_algorithm = {
    Algorithm.SW: {"threshold", "window_ns"},
    Algorithm.CUSUM: {"threshold", "bin_width_ns", "kappa"},
    Algorithm.TRW: {"theta_normal", "theta_scan", "p_detect", "p_false_alarm", "response_timeout_ns"},
}

# Cấu hình tham số cho một thuật toán; tham số của thuật toán khác phải để None.
@dataclass(frozen=True)
class DetectorConfig(_Exportable):
    algorithm_id: Algorithm
    threshold: int | float | None = None        # SW, CUSUM: ngưỡng báo động
    window_ns: int | None = None                # SW: độ dài cửa sổ trượt W
    bin_width_ns: int | None = None             # CUSUM: độ rộng mỗi bin
    kappa: int | float | None = None            # CUSUM: mức "cho phép" mỗi bin (drift)
    theta_normal: int | float | None = None     # TRW: xác suất kết nối thành công của máy bình thường
    theta_scan: int | float | None = None       # TRW: xác suất thành công của máy quét
    p_detect: int | float | None = None         # TRW: xác suất phát hiện mong muốn
    p_false_alarm: int | float | None = None    # TRW: xác suất báo động giả cho phép
    response_timeout_ns: int | None = None      # TRW: chờ phản hồi tối đa bao lâu
    version: str = "1"

    # Kiểm tra cấu hình có đủ tham số cần thiết và không dư tham số lạ.
    def __post_init__(self) -> None:
        needed = fields_by_algorithm[self.algorithm_id]
        for name in set().union(*fields_by_algorithm.values()):
            has_value = getattr(self, name) is not None
            if name in needed and not has_value:
                raise ConfigError(f"Thuật toán {self.algorithm_id.value} cần tham số {name}.")
            if name not in needed and has_value:
                raise ConfigError(f"Thuật toán {self.algorithm_id.value} không dùng tham số {name}.")

# Cảnh báo đầu tiên của một cặp (nguồn, đích) khi điểm đạt hoặc vượt ngưỡng.
@dataclass(frozen=True)
class Alert(_Exportable):
    alert_id: str
    pair: tuple[str, str]
    first_timestamp_ns: int
    score: int | float
    threshold: int | float
    evidence_index: int
    algorithm_id: Algorithm

# Kết quả của một thuật toán cho một cặp: cảnh báo đầu tiên (nếu có) và điểm cao nhất.
@dataclass(frozen=True)
class PairResult(_Exportable):
    pair: tuple[str, str]
    first_alert: Alert | None
    max_score: int | float
    algorithm_id: Algorithm

# --------------------------------------------------------------------------
# Metadata chạy và kết quả chuẩn hóa
# --------------------------------------------------------------------------
# Thông tin truy xuất nguồn gốc để tái lập một lần chạy (hash, commit, cấu hình, môi trường).
@dataclass(frozen=True)
class RunMetadata(_Exportable):
    input_sha256: str
    commit: str | None
    configs: tuple[DetectorConfig, ...]
    runtime: str
    dependencies: tuple[tuple[str, str], ...]
    created_at: str

# Kết quả của một Attempt sau khi ghép phản hồi (thành công, thất bại, timeout hay censored).
@dataclass(frozen=True)
class Trial:
    attempt: Attempt
    outcome: TrialOutcome
    event_ns: int | None
    evidence_index: int | None

# Đầu ra của bước chuẩn hóa: danh sách SYN sạch, danh sách Trial và số gói lặp/lạc.
@dataclass(frozen=True)
class NormalizationResult:
    attempts: tuple[Attempt, ...]
    trials: tuple[Trial, ...]
    duplicate_attempts: int
    unmatched_responses: int
