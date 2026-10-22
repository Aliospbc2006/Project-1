"""Hàm dựng khung mạng và tệp PCAP TỔNG HỢP cho test (không phải dữ liệu lab thật)."""

import ipaddress
import struct

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
SRC, DST = "192.0.2.10", "198.51.100.20"
_MAC = bytes.fromhex("00112233445566778899aabb")


def ether(ethertype: int, payload: bytes, vlan: bool = False) -> bytes:
    """Khung Ethernet; ``vlan=True`` chèn một thẻ VLAN 802.1Q."""
    if vlan:
        return _MAC + struct.pack("!HHH", 0x8100, 7, ethertype) + payload
    return _MAC + struct.pack("!H", ethertype) + payload


def ipv4(src: str, dst: str, proto: int, l4: bytes, frag: int = 0) -> bytes:
    """Gói IPv4 không có option (header 20 byte)."""
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, frag, 64, proto, 0,
                         ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return header + l4


def tcp_frame(flags: int, src: str = SRC, dst: str = DST, sport: int = 40000, dport: int = 80,
              seq: int = 100, ack: int = 0, vlan: bool = False, frag: int = 0) -> bytes:
    """Khung Ethernet/IPv4/TCP với cờ ``flags`` (header TCP 20 byte, không payload)."""
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    return ether(0x0800, ipv4(src, dst, 6, tcp, frag), vlan)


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


def make_pcap(records, magic: bytes = b"\xd4\xc3\xb2\xa1", link_type: int = 1) -> bytes:
    """Ghép PCAP cổ điển little-endian; mỗi record là ``(giây, phần_lẻ, khung)``.

    ``magic`` mặc định là micro-giây (``d4c3b2a1``); ``4d3cb2a1`` là nano-giây.
    """
    out = bytearray(magic) + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, link_type)
    for seconds, fraction, frame in records:
        out += struct.pack("<IIII", seconds, fraction, len(frame), len(frame)) + frame
    return bytes(out)
