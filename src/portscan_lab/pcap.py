"""Đọc PCAP Ethernet và trích các gói cần cho phân tích port scan."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import ipaddress
import struct
from typing import BinaryIO

from scapy.utils import RawPcapReader

from .models import Attempt, InputError, ParseStatus, ParseSummary, Response, ResponseKind


DEFAULT_MAX_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_PACKETS = 1_000_000
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAP_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_MAX_ETHERNET_FRAME = 65_535


class _NonClosingStream:
    """Cho Scapy đọc luồng mà không trao quyền đóng luồng gốc cho Scapy."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._stream.seek(offset, whence)

    def tell(self) -> int:
        return self._stream.tell()

    def close(self) -> None:
        """Đóng proxy nhưng giữ nguyên luồng do bên gọi sở hữu."""


def _inspect_header_and_records(
    stream: BinaryIO, max_bytes: int, max_packets: int
) -> tuple[int, int]:
    """Kiểm tra header và record trước khi giải mã gói bằng Scapy."""
    try:
        stream.seek(0)
        header = stream.read(24)
    except (OSError, AttributeError) as exc:
        raise InputError("Nguồn phải là luồng nhị phân có thể tua lại.") from exc

    if not header:
        raise InputError("Tệp rỗng, không có header PCAP cổ điển.")
    if header[:4] == _PCAPNG_MAGIC:
        raise InputError("Chưa hỗ trợ PCAPNG; hãy dùng tệp PCAP cổ điển.")
    format_info = _PCAP_FORMATS.get(header[:4])
    if format_info is None:
        raise InputError("Magic PCAP sai hoặc định dạng chưa được hỗ trợ.")
    if len(header) != 24:
        raise InputError("Header PCAP cổ điển bị thiếu hoặc bị cắt.")

    endian, fraction_base = format_info
    major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(
        f"{endian}HHIIII", header[4:]
    )
    if (major, minor) != (2, 4):
        raise InputError(f"Chưa hỗ trợ phiên bản PCAP cổ điển {major}.{minor}.")
    if linktype != 1:
        raise InputError(f"Chưa hỗ trợ Link type {linktype}; chỉ nhận Ethernet (1).")
    if snaplen == 0:
        raise InputError("Snap length phải lớn hơn 0.")

    try:
        stream.seek(0, 2)
        file_size = stream.tell()
    except (OSError, AttributeError) as exc:
        raise InputError("Không thể xác định kích thước PCAP.") from exc
    if file_size > max_bytes:
        raise InputError(f"PCAP vượt giới hạn {max_bytes} byte.")

    packet_count = 0
    stream.seek(24)
    while True:
        record_header = stream.read(16)
        if not record_header:
            break
        if len(record_header) != 16:
            raise InputError("Record cuối bị cắt: thiếu header gói.")
        _seconds, fraction, captured_len, original_len = struct.unpack(
            f"{endian}IIII", record_header
        )
        if fraction >= fraction_base:
            raise InputError("Phần lẻ của timestamp không hợp lệ.")
        if captured_len > snaplen or captured_len > original_len:
            raise InputError("Độ dài gói trong record không hợp lệ.")
        if captured_len > _MAX_ETHERNET_FRAME:
            raise InputError("Chưa hỗ trợ Ethernet frame lớn hơn 65.535 byte.")
        if len(stream.read(captured_len)) != captured_len:
            raise InputError("Record cuối bị cắt: thiếu dữ liệu gói.")
        packet_count += 1
        if packet_count > max_packets:
            raise InputError(f"PCAP vượt giới hạn {max_packets} gói.")

    stream.seek(0)
    return packet_count, fraction_base


def _decode_frame(
    frame: bytes, wirelen: int
) -> tuple[str, dict[str, int | str] | None]:
    """Đọc header Ethernet/VLAN, IPv4 và TCP/UDP mà không giữ payload."""
    if len(frame) < 14:
        return "malformed_frame", None

    # Hai byte thứ 12–13 của Ethernet chứa EtherType; tiếp tục qua các VLAN tag.
    ether_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    while ether_type in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return "malformed_frame", None
        ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4

    if ether_type == 0x86DD:
        return "non_ipv4", {"network": "ipv6"}
    if ether_type == 0x0806:
        return "non_ipv4", {"network": "arp"}
    if ether_type != 0x0800:
        return "non_ipv4", {"network": "other_network"}
    if len(frame) < offset + 20:
        return "malformed_frame", {"network": "ipv4"}

    version_ihl = frame[offset]
    version = version_ihl >> 4
    ip_header_len = (version_ihl & 0x0F) * 4
    if version != 4 or ip_header_len < 20 or len(frame) < offset + ip_header_len:
        return "malformed_frame", {"network": "ipv4"}

    total_length = struct.unpack_from("!H", frame, offset + 2)[0]
    if total_length < ip_header_len:
        return "malformed_frame", {"network": "ipv4"}
    # Wire length gồm cả Ethernet header. IP length lớn hơn phần thực sự có trên
    # dây là sai; lớn hơn caplen vẫn hợp lệ nếu snaplen đã cắt payload.
    if offset + total_length > wirelen:
        return "malformed_frame", {"network": "ipv4"}

    flags_offset = struct.unpack_from("!H", frame, offset + 6)[0]
    if flags_offset & 0x3FFF:
        return "fragmented_ipv4", {"network": "ipv4"}

    protocol = frame[offset + 9]
    source_ip = str(ipaddress.IPv4Address(frame[offset + 12:offset + 16]))
    destination_ip = str(ipaddress.IPv4Address(frame[offset + 16:offset + 20]))
    transport_offset = offset + ip_header_len
    # Khi snaplen cắt gói, chỉ header có trong captured frame mới đọc được.
    packet_end = min(offset + total_length, len(frame))

    if protocol == 17:
        if packet_end < transport_offset + 8:
            return "malformed_frame", {"network": "ipv4", "transport": "udp"}
        return "non_tcp", {"network": "ipv4", "transport": "udp"}
    if protocol != 6:
        return "non_tcp", {"network": "ipv4", "transport": "other_transport"}
    if packet_end < transport_offset + 20:
        return "malformed_frame", {"network": "ipv4", "transport": "tcp"}

    source_port, destination_port, sequence, acknowledgment = struct.unpack_from(
        "!HHII", frame, transport_offset
    )
    offset_and_flags = struct.unpack_from("!H", frame, transport_offset + 12)[0]
    tcp_header_len = ((offset_and_flags >> 12) & 0xF) * 4
    if tcp_header_len < 20 or packet_end < transport_offset + tcp_header_len:
        return "malformed_frame", {"network": "ipv4", "transport": "tcp"}
    flags = frame[transport_offset + 13]
    return "tcp", {
        "network": "ipv4",
        "transport": "tcp",
        "src_ip": source_ip,
        "dst_ip": destination_ip,
        "src_port": source_port,
        "dst_port": destination_port,
        "seq": sequence,
        "ack": acknowledgment,
        "flags": flags,
    }


def read_pcap(
    source: str | Path | BinaryIO,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_packets: int = DEFAULT_MAX_PACKETS,
) -> tuple[ParseSummary, tuple[Attempt, ...], tuple[Response, ...]]:
    """Đọc PCAP Ethernet và trả thống kê, SYN attempt cùng phản hồi TCP hợp lệ.

    Hàm chỉ giữ metadata cần thiết, không giữ payload hay đối tượng packet của
    Scapy. ``byte_count`` là tổng byte frame được capture (caplen), không phải
    tổng độ dài gốc trên dây (wirelen).
    """
    if type(max_bytes) is not int or max_bytes < 24:
        raise InputError("max_bytes phải là số nguyên từ 24 trở lên.")
    if type(max_packets) is not int or max_packets < 0:
        raise InputError("max_packets phải là số nguyên không âm.")

    owns_stream = isinstance(source, (str, Path))
    try:
        stream = open(source, "rb") if owns_stream else source
    except OSError as exc:
        raise InputError(f"Không thể mở PCAP: {exc}") from exc

    if not hasattr(stream, "read") or not hasattr(stream, "seek"):
        if owns_stream:
            stream.close()
        raise InputError("Nguồn phải là đường dẫn hoặc luồng nhị phân có thể tua lại.")
    try:
        original_position = stream.tell()
    except (OSError, AttributeError) as exc:
        if owns_stream:
            stream.close()
        raise InputError("Nguồn PCAP phải cho phép đọc vị trí hiện tại.") from exc

    try:
        expected_count, fraction_base = _inspect_header_and_records(
            stream, max_bytes, max_packets
        )
        attempts: list[Attempt] = []
        responses: list[Response] = []
        protocols: Counter[str] = Counter()
        skipped: Counter[str] = Counter()
        start_ns: int | None = None
        end_ns: int | None = None
        byte_count = 0
        packets_read = 0

        try:
            reader = RawPcapReader(_NonClosingStream(stream))
            try:
                for packet_index, (frame, metadata) in enumerate(reader):
                    if packet_index >= expected_count:
                        raise InputError("Scapy đọc nhiều record hơn số đã kiểm tra.")
                    packets_read += 1
                    if len(frame) != metadata.caplen:
                        raise InputError("Scapy trả về gói PCAP bị cắt.")
                    if metadata.usec >= fraction_base:
                        raise InputError("Phần lẻ của timestamp PCAP không hợp lệ.")

                    # Giữ timestamp bằng số nguyên để không mất độ chính xác.
                    fraction_ns = metadata.usec * (1_000_000_000 // fraction_base)
                    timestamp_ns = metadata.sec * 1_000_000_000 + fraction_ns
                    # Cập nhật hai đầu mốc để không giữ thêm một danh sách O(P).
                    if start_ns is None or timestamp_ns < start_ns:
                        start_ns = timestamp_ns
                    if end_ns is None or timestamp_ns > end_ns:
                        end_ns = timestamp_ns
                    # byte_count tính byte đã capture, không tính phần bị snaplen cắt.
                    byte_count += metadata.caplen
                    protocols["ethernet"] += 1

                    reason, fields = _decode_frame(frame, metadata.wirelen)
                    if fields is not None:
                        for name in ("network", "transport"):
                            value = fields.get(name)
                            if value is not None:
                                protocols[str(value)] += 1

                    if reason != "tcp":
                        skipped[reason] += 1
                        continue

                    assert fields is not None
                    flags = int(fields["flags"])
                    syn = bool(flags & 0x02)
                    ack = bool(flags & 0x10)
                    rst = bool(flags & 0x04)
                    fin = bool(flags & 0x01)
                    common = {
                        "timestamp_ns": timestamp_ns,
                        "packet_index": packet_index,
                        "src_ip": str(fields["src_ip"]),
                        "dst_ip": str(fields["dst_ip"]),
                        "src_port": int(fields["src_port"]),
                        "dst_port": int(fields["dst_port"]),
                    }
                    # Chỉ giữ hai kiểu phản hồi không mâu thuẫn với SYN/FIN/RST.
                    if syn and ack and not rst and not fin:
                        responses.append(Response(
                            **common,
                            kind=ResponseKind.SYN_ACK,
                            ack_number=int(fields["ack"]),
                        ))
                    elif rst and ack and not syn and not fin:
                        responses.append(Response(
                            **common,
                            kind=ResponseKind.RST_ACK,
                            ack_number=int(fields["ack"]),
                        ))
                    elif syn and not ack and not rst and not fin:
                        attempts.append(Attempt(
                            **common,
                            tcp_seq=int(fields["seq"]),
                        ))
                    else:
                        skipped["not_syn_or_response"] += 1
            finally:
                reader.close()
        except InputError:
            raise
        except Exception as exc:
            raise InputError(f"Không đọc được đầy đủ PCAP: {exc}") from exc

        if packets_read != expected_count:
            raise InputError("Số gói đã đọc không khớp số record trong PCAP.")
        if byte_count > max_bytes:
            raise InputError(f"PCAP vượt giới hạn {max_bytes} byte.")

        status = ParseStatus.EMPTY if expected_count == 0 else ParseStatus.OK
        summary = ParseSummary(
            packet_count=expected_count,
            byte_count=byte_count,
            protocol_counts=tuple(sorted(protocols.items())),
            start_ns=start_ns,
            end_ns=end_ns,
            skipped=tuple(sorted(skipped.items())),
            status=status,
        )
        return summary, tuple(attempts), tuple(responses)
    finally:
        if owns_stream:
            stream.close()
        else:
            stream.seek(original_position)
