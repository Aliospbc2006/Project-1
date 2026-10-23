"""Kiểm tra ``read_pcap`` bằng PCAP tổng hợp (không phải capture lab thật)."""

import struct

import pytest

from pcap_builder import ACK, FIN, RST, SYN, arp_frame, make_pcap, syn, tcp_frame, udp_frame
from portscan_lab.models import InputError, ParseStatus, ResponseKind
from portscan_lab.pcap import read_pcap


def count(pairs, name):
    """Tra số đếm theo tên trong tuple (tên, số)."""
    return dict(pairs).get(name, 0)


def test_syn_syn_ack_rst_ack_and_skipped_packets() -> None:
    frames = [
        syn(),                                                                   # 0: SYN
        tcp_frame(SYN | ACK, "198.51.100.20", "192.0.2.10", 80, 40000, 200, 101),  # 1: SYN-ACK
        tcp_frame(RST | ACK, "198.51.100.20", "192.0.2.10", 81, 40001, 0, 102),    # 2: RST-ACK
        tcp_frame(ACK),                # 3: ACK thuần  -> bỏ qua
        tcp_frame(ACK | 0x08),         # 4: PSH+ACK    -> bỏ qua
        tcp_frame(FIN | ACK),          # 5: FIN+ACK    -> bỏ qua
        tcp_frame(RST),                # 6: RST không ACK -> bỏ qua
        udp_frame(),                   # 7: UDP
        arp_frame(),                   # 8: ARP
    ]
    summary, attempts, responses = read_pcap(make_pcap([(1 + i, 0, f) for i, f in enumerate(frames)]))

    assert summary.status is ParseStatus.OK
    assert summary.packet_count == 9
    assert summary.byte_count == sum(map(len, frames))
    assert (summary.start_ns, summary.end_ns) == (1_000_000_000, 9_000_000_000)
    assert [(a.packet_index, a.src_ip, a.dst_ip, a.src_port, a.dst_port, a.tcp_seq, a.timestamp_ns)
            for a in attempts] == [(0, "192.0.2.10", "198.51.100.20", 40000, 80, 100, 1_000_000_000)]
    assert [(r.packet_index, r.kind, r.src_port, r.dst_port, r.ack_number) for r in responses] == [
        (1, ResponseKind.SYN_ACK, 80, 40000, 101),
        (2, ResponseKind.RST_ACK, 81, 40001, 102),
    ]
    assert count(summary.skipped, "not_syn_or_response") == 4
    assert count(summary.skipped, "non_ipv4") == 1      # ARP
    assert count(summary.skipped, "non_tcp") == 1       # UDP
    assert count(summary.protocol_counts, "ethernet") == 9
    assert count(summary.protocol_counts, "tcp") == 7
    assert count(summary.protocol_counts, "udp") == 1
    assert count(summary.protocol_counts, "arp") == 1


def test_vlan_tag_is_skipped_and_fragment_is_ignored() -> None:
    data = make_pcap([
        (1, 0, syn()),
        (2, 0, tcp_frame(SYN, vlan=True, dport=81)),          # có thẻ VLAN: vẫn đọc được
        (3, 0, tcp_frame(SYN, dport=82, frag=0x2000)),        # cờ MF: phân mảnh -> bỏ qua
        (4, 0, tcp_frame(SYN, dport=83, frag=0x0010)),        # fragment offset != 0 -> bỏ qua
    ])
    summary, attempts, _ = read_pcap(data)

    assert [a.dst_port for a in attempts] == [80, 81]
    assert count(summary.skipped, "fragmented_ipv4") == 2


def test_malformed_frames_are_counted_not_fatal() -> None:
    # Khung quá ngắn và TCP bị cắt cụt vẫn được đếm là malformed_frame.
    data = make_pcap([(1, 0, b"\x00" * 10), (2, 0, syn()[:-10]), (3, 0, syn())])
    summary, attempts, _ = read_pcap(data)

    assert len(attempts) == 1
    assert count(summary.skipped, "malformed_frame") == 2
    assert summary.packet_count == 3


def test_timestamp_units_micro_and_nano() -> None:
    micro = read_pcap(make_pcap([(5, 250_000, syn())]))[1][0]
    nano = read_pcap(make_pcap([(5, 250_000, syn())], magic=b"\x4d\x3c\xb2\xa1"))[1][0]

    assert micro.timestamp_ns == 5_250_000_000          # 250 000 micro-giây
    assert nano.timestamp_ns == 5_000_250_000           # 250 000 nano-giây


@pytest.mark.parametrize("magic, expected_ns", [
    (b"\xa1\xb2\xc3\xd4", 5_250_000_000),   # big-endian, micro-giây: 250 000 us = 0,25 s
    (b"\xa1\xb2\x3c\x4d", 5_000_250_000),   # big-endian, nano-giây: 250 000 ns
])
def test_big_endian_magic_micro_and_nano(magic: bytes, expected_ns: int) -> None:
    summary, attempts, _ = read_pcap(make_pcap([(5, 250_000, syn())], magic=magic, endian=">"))

    assert attempts[0].timestamp_ns == expected_ns
    assert (summary.start_ns, summary.end_ns) == (expected_ns, expected_ns)
    assert (attempts[0].src_port, attempts[0].dst_port, attempts[0].tcp_seq) == (40000, 80, 100)


@pytest.mark.parametrize("tags", [
    (0x88A8, 0x8100),   # QinQ: thẻ ngoài 802.1ad rồi thẻ trong 802.1Q
    (0x9100,),          # chỉ một thẻ QinQ kiểu cũ
])
def test_stacked_vlan_tags_are_skipped(tags: tuple[int, ...]) -> None:
    summary, attempts, _ = read_pcap(make_pcap([(1, 0, tcp_frame(SYN, dport=81, tags=tags))]))

    assert [a.dst_port for a in attempts] == [81]
    assert count(summary.skipped, "malformed_frame") == 0


def test_byte_count_sums_caplen_not_wirelen() -> None:
    frame = syn()
    # Gói thứ hai bị cắt lúc capture: wirelen lớn hơn nhiều so với caplen.
    summary, _, _ = read_pcap(make_pcap([(1, 0, frame), (2, 0, frame, len(frame) + 1000)]))

    assert summary.byte_count == 2 * len(frame)


def test_unsorted_timestamps_give_min_and_max() -> None:
    summary, attempts, _ = read_pcap(make_pcap([(9, 0, syn()), (3, 0, syn(dport=81))]))

    assert (summary.start_ns, summary.end_ns) == (3_000_000_000, 9_000_000_000)
    assert [a.packet_index for a in attempts] == [0, 1]  # packet_index theo vị trí trong tệp


def test_header_only_file_is_empty_not_error() -> None:
    summary, attempts, responses = read_pcap(make_pcap([]))

    assert summary.status is ParseStatus.EMPTY
    assert (summary.packet_count, summary.start_ns, summary.end_ns) == (0, None, None)
    assert attempts == () and responses == ()


@pytest.mark.parametrize("data, message", [
    (b"", "rỗng"),                                           # tệp rỗng
    (b"\x00" * 40, "magic"),                                 # sai magic
    (make_pcap([])[:20], "thiếu hoặc bị cắt"),               # magic đúng nhưng header chỉ 20 byte
    (b"\x0a\x0d\x0d\x0a" + b"\x00" * 40, "PCAPNG"),          # PCAPNG
    (make_pcap([], link_type=113), "Link type"),             # Linux cooked, không phải Ethernet
    (make_pcap([(1, 0, syn())])[:-5], "thiếu dữ liệu gói"),  # dữ liệu gói bị cắt
    (make_pcap([(1, 0, syn())])[:24 + 8], "thiếu header gói"),  # header record bị cắt
])
def test_invalid_files_raise_input_error(data: bytes, message: str) -> None:
    with pytest.raises(InputError, match=message):
        read_pcap(data)


def test_file_larger_than_max_bytes_is_rejected() -> None:
    data = make_pcap([(1, 0, syn())])
    with pytest.raises(InputError, match="giới hạn"):
        read_pcap(data, max_bytes=len(data) - 1)
    assert read_pcap(data, max_bytes=len(data))[0].packet_count == 1


def _syn_with_ip_total_length(total_length: int) -> bytes:
    """SYN hợp lệ (khung 54 byte) nhưng sửa trường IP total_length (byte 16-17 của khung)."""
    frame = bytearray(syn())
    struct.pack_into("!H", frame, 16, total_length)
    return bytes(frame)


def test_ipv4_total_length_larger_than_wire_record_is_skipped() -> None:
    # total_length = 200 nhưng khung chỉ dài 54 byte trên dây (wirelen = caplen = 54):
    # gói IPv4 khai báo dài hơn thực tế nên là malformed_frame.
    data = make_pcap([(1, 0, _syn_with_ip_total_length(200))])
    summary, attempts, responses = read_pcap(data)

    assert summary.status is ParseStatus.OK
    assert count(summary.skipped, "malformed_frame") == 1
    assert attempts == responses == ()


def test_ipv4_wirelen_check_includes_ethernet_offset() -> None:
    # Điều kiện đúng là offset + total_length > wirelen (offset = 14, không VLAN), không phải
    # total_length > wirelen. SYN 54 byte có total_length = 45 và wirelen = 54: nếu bỏ offset thì
    # 45 <= 54 (lọt), nhưng 14 + 45 = 59 > 54 nên phải là malformed_frame.
    summary, attempts, _ = read_pcap(make_pcap([(1, 0, _syn_with_ip_total_length(45))]))

    assert count(summary.skipped, "malformed_frame") == 1
    assert attempts == ()


def test_ipv4_wirelen_check_offset_grows_with_vlan_tag() -> None:
    # Một thẻ VLAN 0x8100 làm offset = 18 (14 + 4). Khung 58 byte có total_length = wirelen - 18 + 1
    # = 41, vượt wirelen đúng 1 byte -> malformed. Nếu dùng hằng 14 thì 14 + 41 = 55 <= 58 (lọt sai).
    frame = bytearray(tcp_frame(SYN, vlan=True))
    wirelen = len(frame)
    struct.pack_into("!H", frame, 18 + 2, wirelen - 18 + 1)
    summary, attempts, _ = read_pcap(make_pcap([(1, 0, bytes(frame))]))

    assert count(summary.skipped, "malformed_frame") == 1
    assert attempts == ()

    # Đối chứng: total_length = wirelen - 18 (vừa khít) thì hợp lệ.
    struct.pack_into("!H", frame, 18 + 2, wirelen - 18)
    summary, attempts, _ = read_pcap(make_pcap([(1, 0, bytes(frame))]))
    assert count(summary.skipped, "malformed_frame") == 0
    assert len(attempts) == 1


def test_snaplen_truncated_ipv4_is_allowed_when_headers_are_present() -> None:
    # total_length = 100 -> 14 + 100 = 114 byte trên dây; capture chỉ giữ 54 byte (snaplen cắt payload).
    # total_length lớn hơn caplen nhưng không vượt wirelen (114) nên vẫn hợp lệ.
    data = make_pcap([(1, 0, _syn_with_ip_total_length(100), 114)])
    summary, attempts, _ = read_pcap(data)

    assert summary.byte_count == 54
    assert count(summary.skipped, "malformed_frame") == 0
    assert len(attempts) == 1
