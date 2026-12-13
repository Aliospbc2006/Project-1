from __future__ import annotations

from collections import Counter
import ipaddress
import struct

from .models import Attempt, InputError, ParseStatus, ParseSummary, Response, ResponseKind

DEFAULT_MAX_BYTES = 100 * 1024 * 1024  # giới hạn kích thước tệp: 100 MiB

_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
# Magic 4 byte đầu tệp cho biết thứ tự byte (endian) và đơn vị phần lẻ của timestamp:
# "micro" -> phần lẻ là micro-giây (nhân 1000 ra ns); "nano" -> đã là nano-giây (nhân 1).
_PCAP_FORMATS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),  # little-endian, micro-giây
    b"\xa1\xb2\xc3\xd4": (">", 1_000),  # big-endian, micro-giây
    b"\x4d\x3c\xb2\xa1": ("<", 1),      # little-endian, nano-giây
    b"\xa1\xb2\x3c\x4d": (">", 1),      # big-endian, nano-giây
}

_PCAP_HEADER_LEN = 24
_RECORD_HEADER_LEN = 16
_LINKTYPE_ETHERNET = 1

_ETH_HEADER_LEN = 14
_VLAN_TAG_LEN = 4
_VLAN_ETHERTYPES = (0x8100, 0x88A8, 0x9100)
_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_ARP = 0x0806
_ETHERTYPE_IPV6 = 0x86DD

_MIN_IPV4_HEADER_LEN = 20
_IPV4_FRAG_MASK = 0x3FFF
_PROTO_TCP = 6
_PROTO_UDP = 17
_UDP_HEADER_LEN = 8
_MIN_TCP_HEADER_LEN = 20

# Chỉ xét 4 bit cờ FIN(0x01) SYN(0x02) RST(0x04) ACK(0x10); bỏ qua PSH/URG/ECE/CWR.
_TCP_FLAG_MASK = 0x17
_FLAG_SYN = 0x02
_FLAG_SYN_ACK = 0x12
_FLAG_RST_ACK = 0x14

# Bóc header Ethernet và nhảy qua các thẻ VLAN (nếu có), trả (ether_type, offset).
def _skip_vlan(frame: bytes) -> tuple[int, int] | None:
    if len(frame) < _ETH_HEADER_LEN:  # chưa đủ header Ethernet (6+6+2 byte)
        return None
    # Byte 12-13 là EtherType. Nếu là thẻ VLAN thì nhảy qua từng thẻ (4 byte/thẻ)
    # cho tới khi gặp EtherType thật.
    ether_type = struct.unpack_from("!H", frame, 12)[0]
    offset = _ETH_HEADER_LEN
    while ether_type in _VLAN_ETHERTYPES:
        if len(frame) < offset + _VLAN_TAG_LEN:
            return None
        ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += _VLAN_TAG_LEN
    return ether_type, offset

# Đọc header IPv4 và tách 7 trường của header TCP.
def _decode_ipv4_tcp(frame: bytes, offset: int, wirelen: int):
    # --- Header IPv4 (tối thiểu 20 byte) ---
    if len(frame) < offset + _MIN_IPV4_HEADER_LEN:
        return "malformed_frame", ("ipv4",), None
    ip_header_len = (frame[offset] & 0x0F) * 4  # nửa byte thấp của byte đầu: IHL (đơn vị 4 byte)
    total_length = struct.unpack_from("!H", frame, offset + 2)[0]
    # wirelen gồm cả header Ethernet (và thẻ VLAN), nên so với offset + total_length.
    # total_length lớn hơn caplen (len(frame)) vẫn hợp lệ nếu snaplen cắt payload, nhưng vượt wirelen thì sai.
    if (
        frame[offset] >> 4 != 4
        or ip_header_len < _MIN_IPV4_HEADER_LEN
        or len(frame) < offset + ip_header_len
        or total_length < ip_header_len
        or offset + total_length > wirelen
    ):
        return "malformed_frame", ("ipv4",), None
    # 14 bit thấp của trường flags/fragment-offset khác 0: gói bị phân mảnh -> bỏ qua.
    if struct.unpack_from("!H", frame, offset + 6)[0] & _IPV4_FRAG_MASK:
        return "fragmented_ipv4", ("ipv4",), None

    protocol = frame[offset + 9]
    src_ip = str(ipaddress.IPv4Address(frame[offset + 12:offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(frame[offset + 16:offset + 20]))
    transport = offset + ip_header_len
    # Khi gói bị cắt ngắn lúc capture, chỉ phần có thật trong frame đọc được.
    packet_end = min(offset + total_length, len(frame))

    if protocol == _PROTO_UDP:  # UDP: chỉ kiểm tra đủ 8 byte header rồi bỏ qua
        if packet_end < transport + _UDP_HEADER_LEN:
            return "malformed_frame", ("ipv4", "udp"), None
        return "non_tcp", ("ipv4", "udp"), None
    if protocol != _PROTO_TCP:  # không phải TCP
        return "non_tcp", ("ipv4", "other_transport"), None

    # --- Header TCP (tối thiểu 20 byte) ---
    if packet_end < transport + _MIN_TCP_HEADER_LEN:
        return "malformed_frame", ("ipv4", "tcp"), None
    src_port, dst_port, seq, ack = struct.unpack_from("!HHII", frame, transport)
    tcp_header_len = (frame[transport + 12] >> 4) * 4  # data offset, đơn vị 4 byte
    if tcp_header_len < _MIN_TCP_HEADER_LEN or packet_end < transport + tcp_header_len:
        return "malformed_frame", ("ipv4", "tcp"), None
    flags = frame[transport + 13]
    return "tcp", ("ipv4", "tcp"), (src_ip, dst_ip, src_port, dst_port, seq, ack, flags)

# Phân luồng một khung Ethernet: chỉ cho gói IPv4 đi vào giải mã TCP.
def _decode_frame(frame: bytes, wirelen: int):
    eth = _skip_vlan(frame)
    if eth is None:
        return "malformed_frame", (), None
    ether_type, offset = eth
    # Chỉ IPv4 (0x0800) được phân tích tiếp; các loại khác chỉ được đếm rồi bỏ qua.
    if ether_type == _ETHERTYPE_IPV6:
        return "non_ipv4", ("ipv6",), None
    if ether_type == _ETHERTYPE_ARP:
        return "non_ipv4", ("arp",), None
    if ether_type != _ETHERTYPE_IPV4:
        return "non_ipv4", ("other_network",), None
    return _decode_ipv4_tcp(frame, offset, wirelen)

# Đọc toàn bộ tệp PCAP và trả về (ParseSummary, các SYN, các phản hồi).
def read_pcap(
    data: bytes, max_bytes: int = DEFAULT_MAX_BYTES
) -> tuple[ParseSummary, tuple[Attempt, ...], tuple[Response, ...]]:
    if len(data) > max_bytes:
        raise InputError(f"PCAP vượt giới hạn {max_bytes} byte.")
    if data[:4] == _PCAPNG_MAGIC:
        raise InputError("Chưa hỗ trợ PCAPNG; hãy dùng tệp PCAP cổ điển.")
    if data[:4] not in _PCAP_FORMATS:  # tệp rỗng/ngắn hơn 4 byte cũng rơi vào đây
        raise InputError("Tệp rỗng hoặc sai magic: không phải PCAP cổ điển.")
    if len(data) < _PCAP_HEADER_LEN:  # magic đúng nhưng header toàn tệp (24 byte) chưa đủ
        raise InputError("Header PCAP bị thiếu hoặc bị cắt: cần ít nhất 24 byte.")

    endian, ns_per_unit = _PCAP_FORMATS[data[:4]]
    link_type = struct.unpack_from(endian + "I", data, 20)[0]  # 4 byte cuối của header 24 byte
    if link_type != _LINKTYPE_ETHERNET:
        raise InputError(f"Chưa hỗ trợ Link type {link_type}; chỉ nhận Ethernet (1).")

    attempts: list[Attempt] = []
    responses: list[Response] = []
    protocols: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    start_ns = end_ns = None
    byte_count = packet_count = 0

    position = _PCAP_HEADER_LEN  # bỏ qua header toàn tệp
    while position < len(data):
        if position + _RECORD_HEADER_LEN > len(data):
            raise InputError("Record cuối bị cắt: thiếu header gói.")
        seconds, fraction, caplen, wirelen = struct.unpack_from(endian + "IIII", data, position)
        position += _RECORD_HEADER_LEN
        frame = data[position:position + caplen]
        if len(frame) < caplen:
            raise InputError("Record cuối bị cắt: thiếu dữ liệu gói.")
        position += caplen

        packet_index = packet_count  # số thứ tự gói, tính từ 0
        packet_count += 1
        byte_count += caplen
        timestamp_ns = seconds * 1_000_000_000 + fraction * ns_per_unit
        # Gói không nhất thiết theo đúng thứ tự thời gian, nên lấy min/max thật sự.
        start_ns = timestamp_ns if start_ns is None else min(start_ns, timestamp_ns)
        end_ns = timestamp_ns if end_ns is None else max(end_ns, timestamp_ns)

        protocols["ethernet"] += 1
        reason, layers, tcp = _decode_frame(frame, wirelen)
        protocols.update(layers)
        if tcp is None:
            skipped[reason] += 1
            continue

        src_ip, dst_ip, src_port, dst_port, seq, ack, flags = tcp
        common = (timestamp_ns, packet_index, src_ip, dst_ip, src_port, dst_port)
        # Ba tổ hợp cờ được giữ: SYN+ACK, RST+ACK (phản hồi) và SYN thuần (lần thử).
        key_flags = flags & _TCP_FLAG_MASK
        if key_flags == _FLAG_SYN_ACK:
            responses.append(Response(*common, ResponseKind.SYN_ACK, ack))
        elif key_flags == _FLAG_RST_ACK:
            responses.append(Response(*common, ResponseKind.RST_ACK, ack))
        elif key_flags == _FLAG_SYN:
            attempts.append(Attempt(*common, seq))
        else:
            skipped["not_syn_or_response"] += 1

    summary = ParseSummary(
        packet_count=packet_count,
        byte_count=byte_count,
        protocol_counts=tuple(sorted(protocols.items())),
        start_ns=start_ns,
        end_ns=end_ns,
        skipped=tuple(sorted(skipped.items())),
        status=ParseStatus.OK if packet_count else ParseStatus.EMPTY,
    )
    return summary, tuple(attempts), tuple(responses)
