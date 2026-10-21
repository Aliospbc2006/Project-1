"""Fixture PCAP tổng hợp để kiểm thử parser, không phải capture lab."""

from decimal import Decimal
from io import BytesIO
import ipaddress
from pathlib import Path
import struct

import pytest

from portscan_lab.models import InputError, ParseStatus, ResponseKind
from portscan_lab.pcap import read_pcap


def _ether(ethertype: int, payload: bytes, *, vlan: bool = False) -> bytes:
    header = bytes.fromhex("00112233445566778899aabb")
    if vlan:
        return header + struct.pack("!H", 0x8100) + struct.pack("!HH", 7, ethertype) + payload
    return header + struct.pack("!H", ethertype) + payload


def _tcp_frame(
    flags: int,
    *,
    src: str = "192.0.2.10",
    dst: str = "198.51.100.20",
    sport: int = 40000,
    dport: int = 80,
    seq: int = 100,
    ack: int = 101,
    fragment: int = 0,
    vlan: bool = False,
) -> bytes:
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, fragment, 64, 6, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )
    return _ether(0x0800, ip_header + tcp, vlan=vlan)


def _udp_frame() -> bytes:
    udp = struct.pack("!HHHH", 50000, 53, 8, 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 28, 2, 0, 64, 17, 0,
        ipaddress.IPv4Address("192.0.2.10").packed,
        ipaddress.IPv4Address("198.51.100.20").packed,
    )
    return _ether(0x0800, ip_header + udp)


def _ipv6_tcp_frame() -> bytes:
    source = ipaddress.IPv6Address("2001:db8::1").packed
    destination = ipaddress.IPv6Address("2001:db8::2").packed
    tcp = struct.pack("!HHIIHHHH", 40000, 80, 100, 101, (5 << 12) | 0x02, 65535, 0, 0)
    ipv6 = struct.pack("!IHBB16s16s", 6 << 28, len(tcp), 6, 64, source, destination)
    return _ether(0x86DD, ipv6 + tcp)


def _arp_frame() -> bytes:
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + bytes(20)
    return _ether(0x0806, arp)


def _write_pcap(
    path: Path,
    frames: list[bytes],
    timestamps: list[tuple[int, int]] | None = None,
    wire_lengths: list[int] | None = None,
) -> None:
    """Ghi PCAP cổ điển độ chính xác nano giây để kiểm thử tính đúng."""
    data = bytearray(b"\x4d\x3c\xb2\xa1")
    data.extend(struct.pack("<HHIIII", 2, 4, 0, 0, 65_535, 1))
    timestamps = timestamps or [(index + 1, 0) for index in range(len(frames))]
    wire_lengths = wire_lengths or [len(frame) for frame in frames]
    for frame, (seconds, nanoseconds), wirelen in zip(
        frames, timestamps, wire_lengths, strict=True
    ):
        data.extend(struct.pack("<IIII", seconds, nanoseconds, len(frame), wirelen))
        data.extend(frame)
    path.write_bytes(data)


def _counts(summary, name: str) -> int:
    return dict(summary.protocol_counts).get(name, 0)


def _skipped(summary, reason: str) -> int:
    return dict(summary.skipped).get(reason, 0)


def test_reads_syn_responses_and_protocol_statistics(tmp_path: Path) -> None:
    frames = [
        _tcp_frame(0x02, vlan=True),
        _tcp_frame(0x12, src="198.51.100.20", dst="192.0.2.10", sport=80,
                   dport=40000, seq=200, ack=101),
        _tcp_frame(0x14, src="198.51.100.20", dst="192.0.2.10", sport=81,
                   dport=40001, seq=0, ack=102),
        _tcp_frame(0x10),
        _tcp_frame(0x18),
        _tcp_frame(0x01),
        _tcp_frame(0x04),
        _udp_frame(),
        _ipv6_tcp_frame(),
        _arp_frame(),
    ]
    path = tmp_path / "synthetic-mixed.pcap"
    _write_pcap(path, frames)

    summary, attempts, responses = read_pcap(path)

    assert summary.status is ParseStatus.OK
    assert summary.packet_count == len(frames)
    assert summary.byte_count == sum(map(len, frames))
    assert (_counts(summary, "ethernet"), _counts(summary, "ipv4"),
            _counts(summary, "ipv6"), _counts(summary, "tcp"),
            _counts(summary, "udp"), _counts(summary, "arp")) == (10, 8, 1, 7, 1, 1)
    assert len(attempts) == 1
    assert (attempts[0].packet_index, attempts[0].src_ip, attempts[0].dst_ip,
            attempts[0].src_port, attempts[0].dst_port, attempts[0].tcp_seq) == (
                0, "192.0.2.10", "198.51.100.20", 40000, 80, 100
            )
    assert [(item.packet_index, item.kind, item.src_ip, item.dst_ip,
             item.src_port, item.dst_port, item.ack_number) for item in responses] == [
        (1, ResponseKind.SYN_ACK, "198.51.100.20", "192.0.2.10", 80, 40000, 101),
        (2, ResponseKind.RST_ACK, "198.51.100.20", "192.0.2.10", 81, 40001, 102),
    ]
    assert _skipped(summary, "not_syn_or_response") == 4
    assert _skipped(summary, "non_ipv4") == 2
    assert _skipped(summary, "non_tcp") == 1


@pytest.mark.parametrize("flags, expected", [(0x42, True), (0x82, True),
                                                (0x12, False), (0x06, False), (0x03, False)])
def test_syn_flag_rules(tmp_path: Path, flags: int, expected: bool) -> None:
    path = tmp_path / "flags.pcap"
    _write_pcap(path, [_tcp_frame(flags)])

    _summary, attempts, _responses = read_pcap(path)

    assert len(attempts) == int(expected)


@pytest.mark.parametrize("flags, expected_kind", [
    (0x12, ResponseKind.SYN_ACK),
    (0x14, ResponseKind.RST_ACK),
    (0x52, ResponseKind.SYN_ACK),
    (0x92, ResponseKind.SYN_ACK),
    (0x54, ResponseKind.RST_ACK),
    (0x94, ResponseKind.RST_ACK),
    (0x13, None),
    (0x16, None),
    (0x15, None),
    (0x17, None),
])
def test_response_candidates_reject_conflicting_flags(
    tmp_path: Path, flags: int, expected_kind: ResponseKind | None
) -> None:
    path = tmp_path / "response-flags.pcap"
    _write_pcap(path, [_tcp_frame(flags)])

    summary, attempts, responses = read_pcap(path)

    assert attempts == ()
    assert [response.kind for response in responses] == ([] if expected_kind is None else [expected_kind])
    assert _skipped(summary, "not_syn_or_response") == int(expected_kind is None)


def test_fragmented_ipv4_is_counted_as_skipped(tmp_path: Path) -> None:
    first = _tcp_frame(0x02, fragment=0x2000)
    later = _ether(0x0800, struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 28, 2, 1, 64, 6, 0,
        ipaddress.IPv4Address("192.0.2.10").packed,
        ipaddress.IPv4Address("198.51.100.20").packed,
    ) + bytes(8))
    path = tmp_path / "fragments.pcap"
    _write_pcap(path, [first, later])

    summary, attempts, responses = read_pcap(path)

    assert summary.packet_count == 2
    assert _skipped(summary, "fragmented_ipv4") == 2
    assert attempts == responses == ()


@pytest.mark.parametrize("frame, reason", [(_ipv6_tcp_frame(), "non_ipv4"),
                                             (_udp_frame(), "non_tcp")])
def test_unsupported_network_or_transport_is_skipped(tmp_path: Path, frame: bytes, reason: str) -> None:
    path = tmp_path / "unsupported-protocol.pcap"
    _write_pcap(path, [frame])

    summary, attempts, responses = read_pcap(path)

    assert _skipped(summary, reason) == 1
    assert attempts == responses == ()


def test_header_only_classic_pcap_is_empty(tmp_path: Path) -> None:
    path = tmp_path / "empty.pcap"
    _write_pcap(path, [])

    summary, attempts, responses = read_pcap(path)

    assert summary.status is ParseStatus.EMPTY
    assert summary.packet_count == summary.byte_count == 0
    assert summary.start_ns is summary.end_ns is None
    assert attempts == responses == ()


@pytest.mark.parametrize("payload, message", [
    (b"", "Tệp rỗng"),
    (b"bad!" + bytes(40), "Magic"),
    (b"\x0a\x0d\x0d\x0a" + bytes(40), "PCAPNG"),
    (b"\x4d\x3c\xb2\xa1" + bytes(10), "bị thiếu"),
])
def test_invalid_or_truncated_header_fails(payload: bytes, message: str) -> None:
    with pytest.raises(InputError, match=message):
        read_pcap(BytesIO(payload))


def test_unsupported_linktype_fails(tmp_path: Path) -> None:
    path = tmp_path / "wrong-linktype.pcap"
    _write_pcap(path, [_tcp_frame(0x02)])
    content = bytearray(path.read_bytes())
    content[20:24] = struct.pack("<I", 101)
    path.write_bytes(content)

    with pytest.raises(InputError, match="Link type 101"):
        read_pcap(path)


def test_truncated_packet_record_fails_instead_of_returning_partial(tmp_path: Path) -> None:
    path = tmp_path / "truncated-record.pcap"
    _write_pcap(path, [_tcp_frame(0x02)])
    path.write_bytes(path.read_bytes()[:-1])

    with pytest.raises(InputError, match="bị cắt"):
        read_pcap(path)


def test_ipv4_total_length_larger_than_wire_record_is_skipped(tmp_path: Path) -> None:
    frame = bytearray(_tcp_frame(0x02))
    struct.pack_into("!H", frame, 16, 100)
    path = tmp_path / "impossible-ip-length.pcap"
    _write_pcap(path, [bytes(frame)])

    summary, attempts, responses = read_pcap(path)

    assert summary.status is ParseStatus.OK
    assert _skipped(summary, "malformed_frame") == 1
    assert attempts == responses == ()


def test_snaplen_truncated_ipv4_is_allowed_when_headers_are_present(tmp_path: Path) -> None:
    frame = bytearray(_tcp_frame(0x02))
    struct.pack_into("!H", frame, 16, 100)
    path = tmp_path / "snaplen-truncated.pcap"
    _write_pcap(path, [bytes(frame)], wire_lengths=[114])

    summary, attempts, responses = read_pcap(path)

    assert summary.byte_count == 54
    assert _skipped(summary, "malformed_frame") == 0
    assert len(attempts) == 1
    assert responses == ()


def test_snaplen_truncated_payload_is_not_counted_as_captured_bytes(tmp_path: Path) -> None:
    frame = bytearray(_tcp_frame(0x02))
    frame.extend(bytes(20))
    struct.pack_into("!H", frame, 16, 60)
    path = tmp_path / "captured-length-vs-wire-length.pcap"
    _write_pcap(path, [bytes(frame[:54])], wire_lengths=[74])

    summary, attempts, responses = read_pcap(path)

    assert summary.byte_count == 54
    assert len(attempts) == 1
    assert responses == ()


def test_file_path_source_is_closed_after_parse(tmp_path: Path) -> None:
    path = tmp_path / "closed-after-parse.pcap"
    _write_pcap(path, [_tcp_frame(0x02)])

    read_pcap(path)

    # Trên Windows, xóa được tệp cũng xác nhận reader đã đóng handle.
    path.unlink()
    assert not path.exists()


def test_caller_owned_stream_position_and_lifetime_are_preserved(tmp_path: Path) -> None:
    path = tmp_path / "stream-source.pcap"
    _write_pcap(path, [_tcp_frame(0x02)])
    stream = BytesIO(path.read_bytes())
    stream.seek(7)

    read_pcap(stream)

    assert stream.closed is False
    assert stream.tell() == 7


def test_caller_owned_stream_position_is_preserved_on_error() -> None:
    stream = BytesIO(b"invalid PCAP data")
    stream.seek(4)

    with pytest.raises(InputError):
        read_pcap(stream)

    assert stream.closed is False
    assert stream.tell() == 4


def test_timestamp_nanoseconds_and_file_order_are_preserved(tmp_path: Path) -> None:
    path = tmp_path / "timestamps.pcap"
    _write_pcap(path, [_tcp_frame(0x02), _tcp_frame(0x02, dport=81, seq=101)],
                [(2, 7), (1, 3)])

    summary, attempts, _responses = read_pcap(path)

    assert [(item.timestamp_ns, item.packet_index, item.dst_port) for item in attempts] == [
        (2_000_000_007, 0, 80), (1_000_000_003, 1, 81)
    ]
    assert summary.start_ns == 1_000_000_003
    assert summary.end_ns == 2_000_000_007


def test_packet_count_and_size_limits_fail_without_partial_results(tmp_path: Path) -> None:
    path = tmp_path / "limits.pcap"
    _write_pcap(path, [_tcp_frame(0x02), _tcp_frame(0x02, dport=81)])

    with pytest.raises(InputError, match="vượt giới hạn 1 gói"):
        read_pcap(path, max_packets=1)
    with pytest.raises(InputError, match="vượt giới hạn .* byte"):
        read_pcap(path, max_bytes=24)
