"""Đọc tệp PCAP cổ điển (Ethernet) và trích các gói SYN / SYN-ACK / RST-ACK.

Cấu trúc tệp PCAP cổ điển:
    [header toàn tệp 24 byte] [header gói 16 byte][dữ liệu gói] [header gói][dữ liệu gói] ...
Hàm ``read_pcap`` đọc đúng MỘT lượt từ đầu đến cuối bằng ``struct``.
"""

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


def _decode_frame(frame: bytes, wirelen: int):
    """Phân tích một khung Ethernet.

    Đầu vào: ``frame`` là các byte của khung (đã bỏ header record của PCAP);
    ``wirelen`` là độ dài GỐC của khung trên dây (trường orig_len của record), có thể lớn
    hơn ``len(frame)`` nếu snaplen đã cắt bớt khi capture.
    Đầu ra: ``(lý_do, lớp, tcp)`` trong đó
      * ``lý_do``: ``"tcp"`` nếu là TCP/IPv4 dùng được; ngược lại là lý do gói bị bỏ qua
        (``malformed_frame``, ``non_ipv4``, ``fragmented_ipv4``, ``non_tcp``);
      * ``lớp``: các nhãn giao thức đã nhận ra (để đếm ``protocol_counts``);
      * ``tcp``: ``(src_ip, dst_ip, src_port, dst_port, seq, ack, flags)`` hoặc ``None``.
    """
    if len(frame) < 14:  # chưa đủ header Ethernet (6+6+2 byte)
        return "malformed_frame", (), None

    # Byte 12-13 là EtherType. Nếu là thẻ VLAN thì nhảy qua từng thẻ (4 byte/thẻ)
    # cho tới khi gặp EtherType thật.
    ether_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    while ether_type in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return "malformed_frame", (), None
        ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4

    # Chỉ IPv4 (0x0800) được phân tích tiếp; các loại khác chỉ được đếm rồi bỏ qua.
    if ether_type == 0x86DD:
        return "non_ipv4", ("ipv6",), None
    if ether_type == 0x0806:
        return "non_ipv4", ("arp",), None
    if ether_type != 0x0800:
        return "non_ipv4", ("other_network",), None

    # --- Header IPv4 (tối thiểu 20 byte) ---
    if len(frame) < offset + 20:
        return "malformed_frame", ("ipv4",), None
    ip_header_len = (frame[offset] & 0x0F) * 4  # nửa byte thấp của byte đầu: IHL (đơn vị 4 byte)
    if frame[offset] >> 4 != 4 or ip_header_len < 20 or len(frame) < offset + ip_header_len:
        return "malformed_frame", ("ipv4",), None
    total_length = struct.unpack_from("!H", frame, offset + 2)[0]
    if total_length < ip_header_len:
        return "malformed_frame", ("ipv4",), None
    # wirelen gồm cả header Ethernet (và thẻ VLAN), nên so với ``offset + total_length``.
    # ``total_length`` lớn hơn phần có trong ``frame`` (caplen) vẫn hợp lệ nếu snaplen đã
    # cắt payload; nhưng lớn hơn cả độ dài thật trên dây (wirelen) thì không thể đúng.
    if offset + total_length > wirelen:
        return "malformed_frame", ("ipv4",), None
    # 14 bit thấp của trường flags/fragment-offset khác 0: gói bị phân mảnh. Dự án không
    # ráp lại các mảnh IP nên bỏ mọi gói phân mảnh (mảnh đầu có thể có đủ header TCP nhưng
    # các mảnh sau thì không).
    if struct.unpack_from("!H", frame, offset + 6)[0] & 0x3FFF:
        return "fragmented_ipv4", ("ipv4",), None

    protocol = frame[offset + 9]
    src_ip = str(ipaddress.IPv4Address(frame[offset + 12:offset + 16]))
    dst_ip = str(ipaddress.IPv4Address(frame[offset + 16:offset + 20]))
    transport = offset + ip_header_len
    # Khi gói bị cắt ngắn lúc capture, chỉ phần có thật trong ``frame`` đọc được.
    packet_end = min(offset + total_length, len(frame))

    if protocol == 17:  # UDP: chỉ cần kiểm tra đủ 8 byte header rồi bỏ qua
        if packet_end < transport + 8:
            return "malformed_frame", ("ipv4", "udp"), None
        return "non_tcp", ("ipv4", "udp"), None
    if protocol != 6:  # không phải TCP
        return "non_tcp", ("ipv4", "other_transport"), None

    # --- Header TCP (tối thiểu 20 byte) ---
    if packet_end < transport + 20:
        return "malformed_frame", ("ipv4", "tcp"), None
    src_port, dst_port, seq, ack = struct.unpack_from("!HHII", frame, transport)
    tcp_header_len = (frame[transport + 12] >> 4) * 4  # data offset, đơn vị 4 byte
    if tcp_header_len < 20 or packet_end < transport + tcp_header_len:
        return "malformed_frame", ("ipv4", "tcp"), None
    flags = frame[transport + 13]
    return "tcp", ("ipv4", "tcp"), (src_ip, dst_ip, src_port, dst_port, seq, ack, flags)


def read_pcap(
    data: bytes, max_bytes: int = DEFAULT_MAX_BYTES
) -> tuple[ParseSummary, tuple[Attempt, ...], tuple[Response, ...]]:
    """Đọc nội dung một tệp PCAP và trả ``(thống kê, các SYN, các phản hồi)``.

    Đầu vào: ``data`` là toàn bộ byte của tệp; ``max_bytes`` là kích thước tối đa cho phép.
    Lỗi ``InputError``: tệp rỗng/sai magic/header bị cắt, PCAPNG, link type khác Ethernet,
    vượt ``max_bytes`` hoặc record cuối bị cắt.
    Timestamp được đổi sang số nguyên nanosecond để không mất độ chính xác.
    """
    if len(data) > max_bytes:
        raise InputError(f"PCAP vượt giới hạn {max_bytes} byte.")
    if data[:4] == _PCAPNG_MAGIC:
        raise InputError("Chưa hỗ trợ PCAPNG; hãy dùng tệp PCAP cổ điển.")
    if data[:4] not in _PCAP_FORMATS:  # tệp rỗng/ngắn hơn 4 byte cũng rơi vào đây
        raise InputError("Tệp rỗng hoặc sai magic: không phải PCAP cổ điển.")
    if len(data) < 24:  # magic đúng nhưng header toàn tệp (24 byte) chưa đủ
        raise InputError("Header PCAP bị thiếu hoặc bị cắt: cần ít nhất 24 byte.")

    endian, ns_per_unit = _PCAP_FORMATS[data[:4]]
    link_type = struct.unpack_from(endian + "I", data, 20)[0]  # 4 byte cuối của header 24 byte
    if link_type != 1:
        raise InputError(f"Chưa hỗ trợ Link type {link_type}; chỉ nhận Ethernet (1).")

    attempts: list[Attempt] = []
    responses: list[Response] = []
    protocols: Counter[str] = Counter()
    skipped: Counter[str] = Counter()
    start_ns = end_ns = None
    byte_count = packet_count = 0

    position = 24  # bỏ qua header toàn tệp
    while position < len(data):
        if position + 16 > len(data):
            raise InputError("Record cuối bị cắt: thiếu header gói.")
        seconds, fraction, caplen, wirelen = struct.unpack_from(endian + "IIII", data, position)
        position += 16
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
        # Chỉ xét 4 bit cờ FIN(0x01) SYN(0x02) RST(0x04) ACK(0x10); bỏ qua PSH/URG...
        # Ba tổ hợp được giữ: SYN+ACK, RST+ACK (phản hồi) và SYN thuần (lần thử).
        key_flags = flags & 0x17
        if key_flags == 0x12:
            responses.append(Response(*common, ResponseKind.SYN_ACK, ack))
        elif key_flags == 0x14:
            responses.append(Response(*common, ResponseKind.RST_ACK, ack))
        elif key_flags == 0x02:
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
