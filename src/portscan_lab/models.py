"""Mô hình dữ liệu bất biến và quy tắc JSON chặt chẽ cho lõi phân tích ngoại tuyến.

Mọi mốc thời gian là số nguyên nanosecond theo đồng hồ của bản ghi. Khoảng nhãn
chuẩn là nửa mở [start_ns, end_ns); cửa sổ trượt của detector được quy định riêng
là (t-W, t] trong kế hoạch dự án.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from enum import Enum
import ipaddress
import json
import math
from typing import Any, ClassVar, Mapping, TypeVar


class DomainError(ValueError):
    """Lỗi cơ sở cho giá trị miền dữ liệu hoặc dữ liệu đã tuần tự hóa không hợp lệ."""


class InputError(DomainError):
    """Dữ liệu đầu vào không thể biểu diễn theo quy ước của lõi."""


class ConfigError(DomainError):
    """Cấu hình detector không hợp lệ hoặc chưa đầy đủ."""


class SerializationError(DomainError):
    """Dữ liệu đã tuần tự hóa bị sai, không nhận biết được hoặc không tương thích."""


class Algorithm(str, Enum):
    """Ba biến thể detector được cố định trong phạm vi dự án."""

    SW = "SW"
    CUSUM = "CUSUM"
    TRW = "TRW"


class ResponseKind(str, Enum):
    """Các kết quả phản hồi TCP mà biến thể lấy cảm hứng từ TRW xem xét."""

    SYN_ACK = "SYN_ACK"
    RST_ACK = "RST_ACK"


class Label(str, Enum):
    """Nhãn hành vi độc lập; không bao giờ lấy kết quả detector để gán nhãn này."""

    NORMAL = "normal"
    SCAN = "scan"
    UNKNOWN = "unknown"


class ParseStatus(str, Enum):
    """Kết quả phân tích gói, không phụ thuộc việc có tìm thấy lưu lượng được hỗ trợ hay không."""

    OK = "ok"
    EMPTY = "empty"
    PARTIAL = "partial"


def _strict_int(name: str, value: object, minimum: int | None = None, maximum: int | None = None) -> None:
    if type(value) is not int:
        raise InputError(f"{name} must be an integer (bool is not accepted)")
    if minimum is not None and value < minimum:
        raise InputError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise InputError(f"{name} must be <= {maximum}")


def _ip(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise InputError(f"{name} must be a canonical IPv4 string")
    try:
        parsed = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise InputError(f"{name} must be a valid IPv4 address") from exc
    canonical = str(parsed)
    if value != canonical:
        raise InputError(f"{name} must use canonical IPv4 notation")
    return canonical


def _finite_positive(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a finite positive number")
    # Số nguyên Python luôn hữu hạn; math.isfinite(int) có thể gây tràn khi
    # chuyển một số nguyên rất lớn sang số thực float.
    if (isinstance(value, float) and not math.isfinite(value)) or value <= 0:
        raise ConfigError(f"{name} must be a finite positive number")


def _probability(name: str, value: object) -> None:
    _finite_number(name, value, ConfigError)
    if value < 0 or value > 1:
        raise ConfigError(f"{name} must be between 0 and 1")


def _finite_number(name: str, value: object, error_type: type[DomainError]) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_type(f"{name} must be finite numeric")
    if isinstance(value, float) and not math.isfinite(value):
        raise error_type(f"{name} must be finite numeric")


def _array(name: str, value: object) -> list[Any]:
    if not isinstance(value, list):
        raise SerializationError(f"{name} must be a JSON array")
    return value


def _pair_array(name: str, value: object) -> tuple[str, str]:
    items = _array(name, value)
    if len(items) != 2 or any(not isinstance(item, str) for item in items):
        raise SerializationError(f"{name} must be an array of two strings")
    return tuple(items)


def _named_counts(name: str, value: object) -> tuple[tuple[str, int], ...]:
    result = []
    for index, item in enumerate(_array(name, value)):
        if not isinstance(item, list) or len(item) != 2:
            raise SerializationError(f"{name}[{index}] must be a two-element JSON array")
        key, count = item
        if not isinstance(key, str) or type(count) is not int:
            raise SerializationError(f"{name}[{index}] must contain a string and integer")
        result.append((key, count))
    return tuple(result)


def _dependency_pairs(value: object) -> tuple[tuple[str, str], ...]:
    result = []
    for index, item in enumerate(_array("dependencies", value)):
        if not isinstance(item, list) or len(item) != 2 or any(not isinstance(part, str) for part in item):
            raise SerializationError(f"dependencies[{index}] must be a two-string JSON array")
        result.append(tuple(item))
    return tuple(result)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _config_int(name: str, value: object, minimum: int) -> None:
    try:
        _strict_int(name, value, minimum)
    except InputError as exc:
        raise ConfigError(str(exc)) from exc


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, tuple):
        return [_json_value(v) for v in value]
    if isinstance(value, Mapping):
        return {str(k): _json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_value(v) for v in value]
    if value is None or type(value) in (str, int, float, bool):
        if isinstance(value, float) and not math.isfinite(value):
            raise SerializationError("non-finite numbers are not JSON-compatible")
        return value
    raise SerializationError(f"unsupported JSON value: {type(value).__name__}")


T = TypeVar("T", bound="_Serializable")


class _Serializable:
    SCHEMA_VERSION: ClassVar[int] = 2

    def to_dict(self) -> dict[str, Any]:
        result = {field.name: _json_value(getattr(self, field.name)) for field in fields(self)}
        return {"schema_version": self.SCHEMA_VERSION, **result}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)

    @classmethod
    def from_json(cls: type[T], source: str) -> T:
        try:
            value = json.loads(
                source,
                parse_constant=lambda token: (_ for _ in ()).throw(ValueError(token)),
                object_pairs_hook=_unique_object,
            )
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise SerializationError("invalid JSON document") from exc
        return cls.from_dict(value)

    @classmethod
    def from_dict(cls: type[T], value: object) -> T:
        if not isinstance(value, dict):
            raise SerializationError("serialized model must be a JSON object")
        expected = {field.name for field in fields(cls)} | {"schema_version"}
        if set(value) != expected:
            raise SerializationError("serialized model has missing or unknown fields")
        if type(value["schema_version"]) is not int or value["schema_version"] != cls.SCHEMA_VERSION:
            raise SerializationError("unsupported schema_version")
        raw = {key: value[key] for key in expected if key != "schema_version"}
        try:
            if cls is ParseSummary:
                raw["protocol_counts"] = _named_counts("protocol_counts", raw["protocol_counts"])
                raw["skipped"] = _named_counts("skipped", raw["skipped"])
                raw["status"] = ParseStatus(raw["status"])
            elif cls is DetectorConfig:
                raw["algorithm_id"] = Algorithm(raw["algorithm_id"])
            elif cls is Response:
                raw["kind"] = ResponseKind(raw["kind"])
            elif cls is Alert:
                raw["pair"] = _pair_array("pair", raw["pair"])
                raw["algorithm_id"] = Algorithm(raw["algorithm_id"])
            elif cls is PairResult:
                raw["pair"] = _pair_array("pair", raw["pair"])
                raw["algorithm_id"] = Algorithm(raw["algorithm_id"])
                if raw["first_alert"] is not None:
                    raw["first_alert"] = Alert.from_dict(raw["first_alert"])
            elif cls is GroundTruth:
                raw["pair"] = _pair_array("pair", raw["pair"])
                raw["label"] = Label(raw["label"])
                evidence = _array("evidence", raw["evidence"])
                if any(not isinstance(item, str) for item in evidence):
                    raise SerializationError("evidence must contain only strings")
                raw["evidence"] = tuple(evidence)
            elif cls is RunMetadata:
                raw["configs"] = tuple(DetectorConfig.from_dict(x) for x in _array("configs", raw["configs"]))
                raw["dependencies"] = _dependency_pairs(raw["dependencies"])
            return cls(**raw)
        except (DomainError, TypeError, ValueError, KeyError) as exc:
            raise SerializationError(f"invalid {cls.__name__} fields: {exc}") from exc


@dataclass(frozen=True, slots=True)
class Attempt(_Serializable):
    """Một lần thử SYN hợp lệ đã chuẩn hóa; packet_index giữ chỉ mục gói để truy nguyên bản ghi."""

    timestamp_ns: int
    packet_index: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    tcp_seq: int

    def __post_init__(self) -> None:
        _strict_int("timestamp_ns", self.timestamp_ns, 0)
        _strict_int("packet_index", self.packet_index, 0)
        _ip("src_ip", self.src_ip)
        _ip("dst_ip", self.dst_ip)
        _strict_int("src_port", self.src_port, 0, 65535)
        _strict_int("dst_port", self.dst_port, 0, 65535)
        _strict_int("tcp_seq", self.tcp_seq, 0, 0xFFFFFFFF)

    @property
    def pair(self) -> tuple[str, str]:
        return self.src_ip, self.dst_ip


@dataclass(frozen=True, slots=True)
class Response(_Serializable):
    """Một gói phản hồi TCP tiềm năng, trước khi ghép với lần thử SYN."""

    timestamp_ns: int
    packet_index: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    kind: ResponseKind
    ack_number: int

    def __post_init__(self) -> None:
        _strict_int("timestamp_ns", self.timestamp_ns, 0)
        _strict_int("packet_index", self.packet_index, 0)
        _ip("src_ip", self.src_ip)
        _ip("dst_ip", self.dst_ip)
        _strict_int("src_port", self.src_port, 0, 65535)
        _strict_int("dst_port", self.dst_port, 0, 65535)
        if not isinstance(self.kind, ResponseKind):
            raise InputError("kind must be a ResponseKind")
        _strict_int("ack_number", self.ack_number, 0, 0xFFFFFFFF)


@dataclass(frozen=True, slots=True)
class ParseSummary(_Serializable):
    """Các bộ đếm và giới hạn thời gian khi phân tích; mỗi lý do bỏ qua đi kèm số gói."""

    packet_count: int
    byte_count: int
    protocol_counts: tuple[tuple[str, int], ...]
    start_ns: int | None
    end_ns: int | None
    skipped: tuple[tuple[str, int], ...]
    status: ParseStatus

    def __post_init__(self) -> None:
        _strict_int("packet_count", self.packet_count, 0)
        _strict_int("byte_count", self.byte_count, 0)
        for name in ("protocol_counts", "skipped"):
            entries = getattr(self, name)
            if not isinstance(entries, tuple) or any(not isinstance(x, tuple) or len(x) != 2 for x in entries):
                raise InputError(f"{name} must be a tuple of (name, count) pairs")
            keys = [x[0] for x in entries]
            if any(not isinstance(k, str) or not k for k in keys) or len(set(keys)) != len(keys):
                raise InputError(f"{name} names must be non-empty and unique")
            for _, count in entries:
                _strict_int(f"{name} count", count, 0)
        for name in ("start_ns", "end_ns"):
            value = getattr(self, name)
            if value is not None:
                _strict_int(name, value, 0)
        if (self.start_ns is None) != (self.end_ns is None):
            raise InputError("start_ns and end_ns must both be set or both be None")
        if self.start_ns is not None and self.end_ns < self.start_ns:
            raise InputError("end_ns must be >= start_ns")
        if not isinstance(self.status, ParseStatus):
            raise InputError("status must be a ParseStatus")
        if self.status is ParseStatus.EMPTY and (self.packet_count != 0 or self.start_ns is not None):
            raise InputError("empty status requires zero packets and no time bounds")
        if self.status is ParseStatus.OK and (self.packet_count == 0 or self.start_ns is None):
            raise InputError("ok status requires packets and time bounds")
        if self.status is ParseStatus.PARTIAL and self.packet_count == 0:
            raise InputError("partial status requires at least one parsed packet")


@dataclass(frozen=True, slots=True)
class DetectorConfig(_Serializable):
    """Các tham số detector bất biến, tùy theo từng thuật toán."""

    algorithm_id: Algorithm
    threshold: int | float | None = None
    window_ns: int | None = None
    bin_width_ns: int | None = None
    kappa: int | float | None = None
    theta_normal: int | float | None = None
    theta_scan: int | float | None = None
    p_detect: int | float | None = None
    p_false_alarm: int | float | None = None
    response_timeout_ns: int | None = None
    version: str = "1"

    def __post_init__(self) -> None:
        if not isinstance(self.algorithm_id, Algorithm):
            raise ConfigError("algorithm_id must be SW, CUSUM, or TRW")
        if not isinstance(self.version, str) or not self.version.strip():
            raise ConfigError("version must be a non-empty string")
        fields_by_algorithm = {
            Algorithm.SW: {"threshold", "window_ns"},
            Algorithm.CUSUM: {"threshold", "bin_width_ns", "kappa"},
            Algorithm.TRW: {"theta_normal", "theta_scan", "p_detect", "p_false_alarm", "response_timeout_ns"},
        }
        optional_names = set(fields_by_algorithm[self.algorithm_id])
        all_optional_names = {"threshold", "window_ns", "bin_width_ns", "kappa", "theta_normal", "theta_scan", "p_detect", "p_false_alarm", "response_timeout_ns"}
        values = {name: getattr(self, name) for name in all_optional_names}
        for name in all_optional_names - optional_names:
            if values[name] is not None:
                raise ConfigError(f"{self.algorithm_id.value} does not use {name}")
        for name in optional_names:
            if values[name] is None:
                raise ConfigError(f"{self.algorithm_id.value} requires {name}")
        if self.algorithm_id is Algorithm.SW:
            _config_int("threshold", self.threshold, 1)
            _config_int("window_ns", self.window_ns, 1)
        elif self.algorithm_id is Algorithm.CUSUM:
            _finite_positive("threshold", self.threshold)
            _config_int("bin_width_ns", self.bin_width_ns, 1)
            _finite_positive("kappa", self.kappa)
        else:
            for name in ("theta_normal", "theta_scan", "p_detect", "p_false_alarm"):
                _probability(name, values[name])
            if not 0 < self.theta_scan < self.theta_normal < 1:
                raise ConfigError("require 0 < theta_scan < theta_normal < 1")
            if not 0 < self.p_false_alarm < self.p_detect < 1:
                raise ConfigError("require 0 < p_false_alarm < p_detect < 1")
            _config_int("response_timeout_ns", self.response_timeout_ns, 1)


@dataclass(frozen=True, slots=True)
class Alert(_Serializable):
    """Cảnh báo đầu tiên cho một cặp nguồn/đích cùng bằng chứng kích hoạt cảnh báo."""

    alert_id: str
    pair: tuple[str, str]
    first_timestamp_ns: int
    score: int | float
    threshold: int | float
    evidence_index: int
    algorithm_id: Algorithm

    def __post_init__(self) -> None:
        if not isinstance(self.alert_id, str) or not self.alert_id:
            raise InputError("alert_id must be a non-empty string")
        if not isinstance(self.algorithm_id, Algorithm):
            raise InputError("algorithm_id must be an Algorithm")
        if not isinstance(self.pair, tuple) or len(self.pair) != 2:
            raise InputError("pair must contain source and destination IPv4 addresses")
        _ip("pair source", self.pair[0]); _ip("pair destination", self.pair[1])
        _strict_int("first_timestamp_ns", self.first_timestamp_ns, 0)
        _finite_number("score", self.score, InputError)
        _finite_number("threshold", self.threshold, InputError)
        if self.score < 0 or self.threshold <= 0:
            raise InputError("score must be non-negative and threshold positive")
        if self.score < self.threshold:
            raise InputError("alert score must meet or exceed threshold")
        _strict_int("evidence_index", self.evidence_index, 0)


@dataclass(frozen=True, slots=True)
class PairResult(_Serializable):
    """Kết quả detector cho từng cặp, gồm cảnh báo đầu tiên và điểm cao nhất đã ghi nhận."""

    pair: tuple[str, str]
    first_alert: Alert | None
    max_score: int | float
    algorithm_id: Algorithm

    def __post_init__(self) -> None:
        if not isinstance(self.pair, tuple) or len(self.pair) != 2:
            raise InputError("pair must contain source and destination IPv4 addresses")
        _ip("pair source", self.pair[0]); _ip("pair destination", self.pair[1])
        if not isinstance(self.algorithm_id, Algorithm):
            raise InputError("algorithm_id must be an Algorithm")
        if self.first_alert is not None:
            if (not isinstance(self.first_alert, Alert) or self.first_alert.pair != self.pair
                    or self.first_alert.algorithm_id is not self.algorithm_id):
                raise InputError("first_alert must belong to this pair and algorithm")
        _finite_number("max_score", self.max_score, InputError)
        if self.max_score < 0 or (self.first_alert and self.max_score < self.first_alert.score):
            raise InputError("max_score must be non-negative and include alert score")


@dataclass(frozen=True, slots=True)
class GroundTruth(_Serializable):
    """Nhãn độc lập cho một lần chạy/cặp trong [start_ns, end_ns); evidence mô tả nguồn của nhãn."""

    run_id: str
    pair: tuple[str, str]
    start_ns: int
    end_ns: int
    label: Label
    scan_start_ns: int | None = None
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.run_id, str) or not self.run_id:
            raise InputError("run_id must be a non-empty string")
        if not isinstance(self.pair, tuple) or len(self.pair) != 2:
            raise InputError("pair must contain source and destination IPv4 addresses")
        _ip("pair source", self.pair[0]); _ip("pair destination", self.pair[1])
        _strict_int("start_ns", self.start_ns, 0); _strict_int("end_ns", self.end_ns, 0)
        if self.end_ns <= self.start_ns:
            raise InputError("ground-truth interval must have end_ns > start_ns")
        if not isinstance(self.label, Label):
            raise InputError("label must be a Label")
        if self.scan_start_ns is not None:
            _strict_int("scan_start_ns", self.scan_start_ns, self.start_ns)
            if self.scan_start_ns >= self.end_ns:
                raise InputError("scan_start_ns must be within the labeled interval")
        if self.label is Label.SCAN and self.scan_start_ns is None:
            raise InputError("scan label requires scan_start_ns")
        if self.label is not Label.SCAN and self.scan_start_ns is not None:
            raise InputError("only scan labels may have scan_start_ns")
        if not isinstance(self.evidence, tuple) or any(not isinstance(x, str) or not x for x in self.evidence):
            raise InputError("evidence must be a tuple of non-empty strings")


@dataclass(frozen=True, slots=True)
class RunMetadata(_Serializable):
    """Thông tin nguồn để tái lập; commit có thể vắng mặt nếu không có phiên bản Git."""

    input_sha256: str
    commit: str | None
    configs: tuple[DetectorConfig, ...]
    runtime: str
    dependencies: tuple[tuple[str, str], ...]
    created_at: str

    def __post_init__(self) -> None:
        if not isinstance(self.input_sha256, str) or len(self.input_sha256) != 64 or any(c not in "0123456789abcdef" for c in self.input_sha256):
            raise InputError("input_sha256 must be 64 lowercase hexadecimal characters")
        if self.commit is not None and (not isinstance(self.commit, str) or not self.commit):
            raise InputError("commit must be None or a non-empty string")
        if not isinstance(self.configs, tuple) or any(not isinstance(c, DetectorConfig) for c in self.configs):
            raise InputError("configs must be a tuple of DetectorConfig")
        if len({c.algorithm_id for c in self.configs}) != len(self.configs):
            raise InputError("configs may contain each algorithm only once")
        for name, value in (("runtime", self.runtime), ("created_at", self.created_at)):
            if not isinstance(value, str) or not value:
                raise InputError(f"{name} must be a non-empty string")
        if not isinstance(self.dependencies, tuple) or any(not isinstance(x, tuple) or len(x) != 2 or any(not isinstance(v, str) or not v for v in x) for x in self.dependencies):
            raise InputError("dependencies must be (name, version) string pairs")
        if len({name for name, _ in self.dependencies}) != len(self.dependencies):
            raise InputError("dependency names must be unique")

