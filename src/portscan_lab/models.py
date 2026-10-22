"""Các kiểu dữ liệu dùng chung cho toàn bộ chương trình.

Quy ước:
* Mọi mốc thời gian là số nguyên nanosecond (ns) theo đồng hồ của bản ghi PCAP.
* Các dataclass đều ``frozen`` (không sửa được sau khi tạo) và không tự kiểm tra
  dữ liệu; chỉ ``DetectorConfig`` kiểm tra nhanh xem cấu hình có đủ tham số không.
* Các model dùng để xuất kết quả (JSON/CSV) có hàm ``to_dict()`` dùng chung.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from enum import Enum
from typing import Any


class InputError(ValueError):
    """Dữ liệu đầu vào (tệp PCAP) không đọc được; thông báo hiển thị cho người dùng."""


class ConfigError(ValueError):
    """Cấu hình detector thiếu tham số hoặc có tham số của thuật toán khác."""


# --------------------------------------------------------------------------
# Các kiểu liệt kê (Enum). Kế thừa ``str`` để khi ghi JSON ra đúng chuỗi.
# --------------------------------------------------------------------------
class Algorithm(str, Enum):
    """Ba thuật toán phát hiện của dự án."""

    SW = "SW"        # Sliding Window: đếm cổng khác nhau trong cửa sổ trượt
    CUSUM = "CUSUM"  # Cộng dồn cổng mới theo từng khoảng thời gian (bin)
    TRW = "TRW"      # Threshold Random Walk: kiểm định tuần tự theo kết quả kết nối


class ResponseKind(str, Enum):
    """Hai loại gói phản hồi mà TRW quan tâm."""

    SYN_ACK = "SYN_ACK"  # cổng mở  -> kết nối "thành công"
    RST_ACK = "RST_ACK"  # cổng đóng -> kết nối "thất bại"


class Label(str, Enum):
    """Nhãn hành vi; do nguồn độc lập gán (kịch bản tạo traffic/log), KHÔNG lấy từ kết quả detector."""

    NORMAL = "normal"
    SCAN = "scan"
    UNKNOWN = "unknown"


class ParseStatus(str, Enum):
    """Trạng thái đọc PCAP."""

    OK = "ok"
    EMPTY = "empty"
    PARTIAL = "partial"


class TrialOutcome(str, Enum):
    """Kết quả của một lần thử (attempt) sau khi ghép với phản hồi."""

    SUCCESS = "success"    # nhận SYN-ACK đúng hạn
    FAILURE = "failure"    # nhận RST-ACK đúng hạn
    TIMEOUT = "timeout"    # hết hạn mà capture vẫn còn -> coi như không phản hồi
    CENSORED = "censored"  # hạn nằm sau cuối capture -> chưa biết kết quả, bỏ qua


# --------------------------------------------------------------------------
# to_dict() dùng chung cho các model được xuất ra JSON/CSV.
# --------------------------------------------------------------------------
def _plain(value: Any) -> Any:
    """Đổi đệ quy một giá trị sang kiểu thuần (dict/list/str/số) để ghi JSON.

    * dataclass -> dict, kèm ``schema_version: 2`` ở MỖI đối tượng lồng nhau;
    * tuple -> list; Enum -> giá trị chuỗi; còn lại giữ nguyên.
    """
    if isinstance(value, _Exportable):
        return {"schema_version": 2, **{f.name: _plain(getattr(value, f.name)) for f in fields(value)}}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    if isinstance(value, Enum):
        return value.value
    return value


class _Exportable:
    """Lớp cha cho các model cần xuất ra máy đọc được (JSON/CSV)."""

    def to_dict(self) -> dict[str, Any]:
        """Trả dict thuần gồm ``schema_version`` và mọi field của model."""
        return _plain(self)


# --------------------------------------------------------------------------
# Dữ liệu trích từ PCAP
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Attempt:
    """Một gói SYN (một lần thử kết nối); ``packet_index`` là số thứ tự gói trong PCAP."""

    timestamp_ns: int
    packet_index: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_seq: int

    @property
    def pair(self) -> tuple[str, str]:
        """Cặp (nguồn, đích) - đơn vị mà các detector theo dõi."""
        return self.src_ip, self.dst_ip


@dataclass(frozen=True)
class Response:
    """Một gói phản hồi (SYN-ACK hoặc RST-ACK), chưa ghép với SYN nào."""

    timestamp_ns: int
    packet_index: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    kind: ResponseKind
    ack_number: int


@dataclass(frozen=True)
class ParseSummary(_Exportable):
    """Thống kê khi đọc PCAP: số gói, số byte, đếm theo giao thức, gói bị bỏ qua."""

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


@dataclass(frozen=True)
class DetectorConfig(_Exportable):
    """Tham số của một detector; field không thuộc thuật toán đó phải để ``None``."""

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

    def __post_init__(self) -> None:
        """Kiểm tra: đủ tham số bắt buộc, và không có tham số của thuật toán khác."""
        needed = fields_by_algorithm[self.algorithm_id]
        for name in set().union(*fields_by_algorithm.values()):
            has_value = getattr(self, name) is not None
            if name in needed and not has_value:
                raise ConfigError(f"Thuật toán {self.algorithm_id.value} cần tham số {name}.")
            if name not in needed and has_value:
                raise ConfigError(f"Thuật toán {self.algorithm_id.value} không dùng tham số {name}.")


@dataclass(frozen=True)
class Alert(_Exportable):
    """Cảnh báo ĐẦU TIÊN của một cặp: thời điểm, điểm số, ngưỡng và gói bằng chứng."""

    alert_id: str
    pair: tuple[str, str]
    first_timestamp_ns: int
    score: int | float
    threshold: int | float
    evidence_index: int
    algorithm_id: Algorithm


@dataclass(frozen=True)
class PairResult(_Exportable):
    """Kết quả của một detector cho một cặp: cảnh báo đầu tiên (nếu có) và điểm cao nhất."""

    pair: tuple[str, str]
    first_alert: Alert | None
    max_score: int | float
    algorithm_id: Algorithm


# --------------------------------------------------------------------------
# Nhãn thật, metadata chạy, kết quả chuẩn hóa
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class GroundTruth(_Exportable):
    """Nhãn độc lập cho một cặp trong khoảng [start_ns, end_ns) (dùng cho đánh giá sau này)."""

    run_id: str
    pair: tuple[str, str]
    start_ns: int
    end_ns: int
    label: Label
    scan_start_ns: int | None = None
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunMetadata(_Exportable):
    """Thông tin để tái lập một lần chạy: hash đầu vào, commit, cấu hình, môi trường."""

    input_sha256: str
    commit: str | None
    configs: tuple[DetectorConfig, ...]
    runtime: str
    dependencies: tuple[tuple[str, str], ...]
    created_at: str


@dataclass(frozen=True)
class Trial:
    """Kết quả của một attempt sau khi ghép phản hồi.

    * ``event_ns``: thời điểm phản hồi (SUCCESS/FAILURE) hoặc thời điểm hết hạn
      (TIMEOUT); ``None`` nếu CENSORED.
    * ``evidence_index``: ``packet_index`` của gói phản hồi (SUCCESS/FAILURE) hoặc
      của gói SYN (TIMEOUT); ``None`` nếu CENSORED.
    """

    attempt: Attempt
    outcome: TrialOutcome
    event_ns: int | None
    evidence_index: int | None


@dataclass(frozen=True)
class NormalizationResult:
    """Đầu ra của bước chuẩn hóa: attempt đã sắp/loại lặp, các trial và số sự kiện loại bỏ."""

    attempts: tuple[Attempt, ...]
    trials: tuple[Trial, ...]
    duplicate_attempts: int
    unmatched_responses: int
