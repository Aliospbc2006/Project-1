"""Hàm dựng khung mạng và tệp PCAP TỔNG HỢP cho test (không phải dữ liệu lab thật)."""

import ipaddress
import struct

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
SRC, DST = "192.0.2.10", "198.51.100.20"
_MAC = bytes.fromhex("00112233445566778899aabb")


def ether(ethertype: int, payload: bytes, vlan: bool = False, tags: tuple[int, ...] = ()) -> bytes:
    """Khung Ethernet; ``vlan=True`` chèn một thẻ VLAN 802.1Q (0x8100).

    ``tags`` là dãy TPID của các thẻ VLAN, từ ngoài vào trong (ví dụ QinQ: ``(0x88A8, 0x8100)``);
    mỗi thẻ gồm TPID (2 byte) + TCI (2 byte), thẻ cuối trỏ tới ``ethertype`` thật.
    """
    tags = tags or ((0x8100,) if vlan else ())
    types = (*tags, ethertype)
    header = _MAC + struct.pack("!H", types[0])
    for next_type in types[1:]:
        header += struct.pack("!HH", 7, next_type)  # TCI = 7, rồi tới EtherType kế tiếp
    return header + payload


def ipv4(src: str, dst: str, proto: int, l4: bytes, frag: int = 0) -> bytes:
    """Gói IPv4 không có option (header 20 byte)."""
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, frag, 64, proto, 0,
                         ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return header + l4


def tcp_frame(flags: int, src: str = SRC, dst: str = DST, sport: int = 40000, dport: int = 80,
              seq: int = 100, ack: int = 0, vlan: bool = False, frag: int = 0,
              tags: tuple[int, ...] = ()) -> bytes:
    """Khung Ethernet/IPv4/TCP với cờ ``flags`` (header TCP 20 byte, không payload)."""
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    return ether(0x0800, ipv4(src, dst, 6, tcp, frag), vlan, tags)


def syn(src: str = SRC, dst: str = DST, sport: int = 40000, dport: int = 80, seq: int = 100) -> bytes:
    """Gói SYN của client."""
    return tcp_frame(SYN, src, dst, sport, dport, seq)


def reply(kind_flags: int, src: str = SRC, dst: str = DST, sport: int = 40000, dport: int = 80,
          seq: int = 100) -> bytes:
    """Phản hồi của server cho SYN (src/dst/sport/dport là của SYN gốc), ack = seq + 1."""
    return tcp_frame(kind_flags, dst, src, dport, sport, 5000, (seq + 1) & 0xFFFFFFFF)


def udp_frame() -> bytes:
    """Khung UDP/IPv4 hợp lệ (để thử gói bị bỏ qua)."""
    return ether(0x0800, ipv4(SRC, DST, 17, struct.pack("!HHHH", 50000, 53, 8, 0)))


def arp_frame() -> bytes:
    """Khung ARP (không phải IPv4)."""
    return ether(0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes(20))


def make_pcap(records, magic: bytes = b"\xd4\xc3\xb2\xa1", link_type: int = 1, endian: str = "<") -> bytes:
    """Ghép PCAP cổ điển; mỗi record là ``(giây, phần_lẻ, khung)`` hoặc thêm ``wirelen``.

    ``magic`` mặc định là micro-giây little-endian (``d4c3b2a1``); ``4d3cb2a1`` là nano-giây LE;
    ``a1b2c3d4`` / ``a1b23c4d`` là micro/nano-giây big-endian và phải đi kèm ``endian=">"``.
    Record 4 phần tử ``(giây, phần_lẻ, khung, wirelen)`` cho phép ``wirelen`` khác ``caplen``
    (gói bị cắt lúc capture); mặc định ``wirelen = caplen = len(khung)``.
    """
    out = bytearray(magic) + struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, link_type)
    for seconds, fraction, frame, *rest in records:
        wirelen = rest[0] if rest else len(frame)
        out += struct.pack(endian + "IIII", seconds, fraction, len(frame), wirelen) + frame
    return bytes(out)
