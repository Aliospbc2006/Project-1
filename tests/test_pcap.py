"""Kiểm tra ``read_pcap`` bằng PCAP tổng hợp (không phải capture lab thật)."""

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
