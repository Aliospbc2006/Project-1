"""Kiểm tra ``experiments/lab_collect.py`` (gom log phiên + PCAP lab thành manifest nháp có nhãn).

QUAN TRỌNG: mọi phiên và PCAP ở đây là dữ liệu TỔNG HỢP dựng bằng byte trong test (``tests/pcap_builder.py``),
KHÔNG phải PCAP lab thật. Manifest do công cụ sinh có ``data_origin = "lab"`` (đúng thiết kế của công cụ thu thật)
nhưng ở đây nó chỉ phục vụ kiểm tra mã. Mọi tệp ghi vào ``tmp_path``; không test nào chạm ``data/`` của repo.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

import pytest

import _exp_helpers as h
from pcap_builder import ACK, RST, SYN, arp_frame, ether, ipv4, make_pcap, reply, syn, udp_frame
from portscan_lab.pcap import read_pcap

lc = h.load_experiment("lab_collect")
lm = h.load_experiment("lab_manifest")

SRC, DST = "192.168.56.10", "192.168.56.20"
SECOND = 1_000_000_000
T0 = 1_800_000_000 * SECOND                      # capture_start của phiên tổng hợp (ns)
NOW = datetime(2026, 11, 2, 9, 30, 15, tzinfo=timezone.utc)
DELETE = object()                                # đánh dấu "xóa khóa này khỏi JSON"
GOOD_ID = "dev_scan-closed-8p-5pps_a"
TAIL_NEEDED_NS = 3 * SECOND + 50_000_000          # gói cuối PCAP phải muộn hơn SYN cuối ít nhất 3 giây + 0,05 giây


# --------------------------------------------------------------------------
# Dựng phiên tổng hợp
# --------------------------------------------------------------------------
def _rec(t_ns: int, frame: bytes) -> tuple[int, int, bytes]:
    seconds, rest = divmod(t_ns, SECOND)
    return seconds, rest // 1000, frame            # PCAP micro-giây: cắt phần dưới micro-giây


def timeline(n_syn: int) -> dict[str, int]:
    """Mốc thời gian của phiên: nền UDP, scan_start, các SYN cách nhau 0,2 giây, scan_end, nền UDP ở đuôi."""
    last_syn = T0 + 5_200_000_000 + 200_000_000 * max(n_syn - 1, 0)
    scan_end = last_syn + 1_500_000_000
    tail_udp = scan_end + 15_000_000_000
    return {"capture_start": T0, "first_packet": T0 + 1_000_000_000, "scan_start": T0 + 5_000_000_000,
            "first_syn": T0 + 5_200_000_000, "last_syn": last_syn, "scan_end": scan_end, "last_packet": tail_udp,
            "capture_stop": tail_udp + 1_000_000_000}


def icmp_echo_frame() -> bytes:
    """Gói ICMP echo request .10 -> .20 (giống `ping` đánh dấu cuối quiet tail): parser bỏ qua vì không phải TCP."""
    return ether(0x0800, ipv4(SRC, DST, 1, bytes([8, 0, 0xF7, 0xFF, 0, 1, 0, 1]) + bytes(8)))


def build_pcap(ports: list[int], times: dict[str, int], *, noise: bool = True, replies: bool = True,
               marker_kind: str = "icmp", reply_flags: int = RST | ACK) -> bytes:
    """``replies=False``: mọi SYN không có phản hồi (như cổng lọc). ``times["marker"]``: thêm một gói đánh dấu không phải TCP
    (ICMP hoặc ARP) tại thời điểm đó, kéo ``summary.end_ns`` ra xa."""
    records = []
    if noise:
        records.append(_rec(times["first_packet"], udp_frame()))           # nhiễu nền giống SSDP (UDP)
        records.append(_rec(times["first_packet"] + 1_000_000, arp_frame()))
    for index, port in enumerate(ports):
        at = times["first_syn"] + 200_000_000 * index
        records.append(_rec(at, syn(SRC, DST, 40000 + index, port, 1000 + index)))
        if replies:
            records.append(_rec(at + 1_000_000, reply(reply_flags, SRC, DST, 40000 + index, port, 1000 + index)))
    if "marker" in times:
        records.append(_rec(times["marker"], icmp_echo_frame() if marker_kind == "icmp" else arp_frame()))
    if noise:
        records.append(_rec(times["last_packet"], udp_frame()))
    records.sort(key=lambda item: (item[0], item[1]))
    return make_pcap(records)


def _update(document: dict, overrides: dict | None) -> dict:
    for key, value in (overrides or {}).items():
        if value is DELETE:
            document.pop(key, None)
        else:
            document[key] = value
    return document


def make_session(tmp_path: Path, run_id: str = GOOD_ID, *, set_name: str = "dev", n_syn: int = 8,
                 ports: list[int] | None = None, scenario_name: str | None = None, pcap_bytes: bytes | None = None,
                 scanner: dict | None = None, target: dict | None = None, drop: tuple[str, ...] = (),
                 noise: bool = True, log_text: str | None = None, times_override: dict | None = None,
                 replies: bool = True, marker_kind: str = "icmp", reply_flags: int = RST | ACK) -> dict:
    """Ghi một phiên tổng hợp vào ``tmp_path/sessions/<run_id>/`` và PCAP vào ``tmp_path/pcaps/<set>/<run_id>.pcap``.

    Trả ``{"dir", "pcap", "times"}``. ``scanner``/``target``: ghi đè trường JSON (``DELETE`` để xóa khóa).
    ``pcap_bytes`` ghi đè PCAP; sha256 trong target.json LUÔN tính từ byte PCAP được dùng, trừ khi ghi đè ``pcap_sha256``.
    """
    catalog = lc.scenario_catalog()
    scenario_name = scenario_name or re.match(r"^(?:dev|test)_(.+)_[a-z]$", run_id).group(1)
    spec = catalog.get(scenario_name) or catalog["scan-closed-8p-5pps"]
    times = {**timeline(n_syn), **(times_override or {})}
    # Mặc định: n_syn SYN lần lượt tới các cổng của kịch bản (nếu n_syn > số cổng thì lặp lại = SYN gửi lại, vẫn đúng tập cổng).
    scenario_ports = sorted(spec.port_set)
    ports = ports if ports is not None else [scenario_ports[i % len(scenario_ports)] for i in range(n_syn)]
    pcap = pcap_bytes if pcap_bytes is not None else build_pcap(ports, times, noise=noise, replies=replies,
                                                                marker_kind=marker_kind, reply_flags=reply_flags)
    session_dir = tmp_path / "sessions" / run_id
    session_dir.mkdir(parents=True)
    pcap_path = tmp_path / "pcaps" / set_name / f"{run_id}.pcap"
    pcap_path.parent.mkdir(parents=True, exist_ok=True)
    pcap_path.write_bytes(pcap)
    log_bytes = (log_text or "# dữ liệu TỔNG HỢP của test\nStarting Nmap (giả lập)\n").encode("utf-8")
    command = "sudo nmap -sS -Pn -n -e eth1 --max-rate 5 -p 20000-20007 192.168.56.20"
    scanner_doc = {
        "schema": "portscan-session-1", "side": "scanner", "run_id": run_id, "set_name": set_name,
        "scenario_name": scenario_name, "scenario": spec.scenario_dict(), "command": command, "exit_code": 0,
        "scan_start_ns": times["scan_start"], "scan_end_ns": times["scan_end"], "pre_roll_s": 5, "quiet_tail_s": 20,
        "src": SRC, "dst": DST, "interface": "eth1", "hostname": "ps-scanner", "chrony_offset_s": 0.000012345,
        "chrony_system_time": "0.000012345 seconds fast of NTP time", "chrony_leap_status": "Normal",
        "allow_clock_skew": False, "command_log_sha256": hashlib.sha256(log_bytes).hexdigest(),
        "tool_versions": {"nmap": "Nmap version 7.95", "curl": "curl 8.9.1"},
    }
    target_doc = {
        "schema": "portscan-session-1", "side": "target", "run_id": run_id, "interface": "eth1",
        "capture_start_ns": times["capture_start"], "capture_stop_ns": times["capture_stop"],
        "tcpdump_version": "tcpdump version 4.99.4", "hostname": "ps-target", "chrony_offset_s": 0.000021,
        "chrony_system_time": "0.000021000 seconds slow of NTP time", "chrony_leap_status": "Normal",
        "pcap_file": f"{run_id}.pcap", "pcap_sha256": hashlib.sha256(pcap).hexdigest(), "pcap_size_bytes": len(pcap),
    }
    _update(scanner_doc, scanner)
    _update(target_doc, target)
    files = {"scanner.json": json.dumps(scanner_doc, ensure_ascii=False, indent=2).encode("utf-8"),
             "target.json": json.dumps(target_doc, ensure_ascii=False, indent=2).encode("utf-8"),
             "command.log": log_bytes}
    for name, data in files.items():
        if name not in drop:
            (session_dir / name).write_bytes(data)
    if "pcap" in drop:
        pcap_path.unlink()
    return {"dir": session_dir, "pcap": pcap_path, "times": times}


def build(tmp_path: Path, set_name: str = "dev"):
    return lc.build_manifest(set_name, tmp_path / "sessions", tmp_path / "pcaps", now=NOW)


def excluded_reason(report, run_id: str) -> str:
    matches = [item["reason"] for item in report.excluded if item["run_id"] == run_id]
    assert len(matches) == 1, (run_id, report.excluded)
    return matches[0]


# --------------------------------------------------------------------------
# Run tốt
# --------------------------------------------------------------------------
def test_good_scan_run_in_manifest_and_loads_back(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    times = session["times"]
    manifest, report = build(tmp_path)
    assert report.excluded == [] and [item["run_id"] for item in report.accepted] == [GOOD_ID]
    assert manifest["schema"] == "portscan-manifest-1" and manifest["set_name"] == "dev"
    assert manifest["created_at"] == "2026-11-02T09:30:15Z"
    assert "KHÔNG lấy từ output của detector" in manifest["label_source"] and "192.168.56.1" in manifest["label_source"]
    (run,) = manifest["runs"]
    assert run["run_id"] == GOOD_ID and run["pcap"] == f"dev/{GOOD_ID}.pcap" and run["data_origin"] == "lab"
    assert run["sha256"] == hashlib.sha256(session["pcap"].read_bytes()).hexdigest()
    assert run["scenario"] == {"kind": "scan", "ports": 8, "rate_pps": 5, "port_state": "closed"}
    assert run["collected_at"] == lm.utc_text(datetime.fromtimestamp(times["scan_start"] // SECOND, timezone.utc))
    (label,) = run["labels"]
    assert (label["src"], label["dst"], label["label"]) == (SRC, DST, "scan")
    summary, _attempts, _responses = read_pcap(session["pcap"].read_bytes())
    assert label["start_ns"] == min(summary.start_ns, times["scan_start"])        # = gói đầu tiên của PCAP
    assert label["end_ns"] == summary.end_ns + 1                                  # phủ hết capture
    assert label["scan_start_ns"] == times["scan_start"]
    evidence = "\n".join(label["evidence"])
    assert "sudo nmap -sS -Pn -n -e eth1 --max-rate 5 -p 20000-20007 192.168.56.20" in evidence
    assert lc.ns_to_utc_text(times["scan_start"]) in evidence and lc.ns_to_utc_text(times["scan_end"]) in evidence
    assert hashlib.sha256(session["dir"].joinpath("command.log").read_bytes()).hexdigest() in evidence
    assert run["sha256"] in evidence
    assert "0.000012345" in evidence and "0.000021000" in evidence               # độ lệch chrony hai máy
    assert all(isinstance(item, str) and item for item in label["evidence"])
    assert isinstance(label["start_ns"], int) and isinstance(label["end_ns"], int)

    # Đọc lại bằng chính bộ kiểm của dự án (có kiểm sha256 PCAP)
    path = tmp_path / "check.json"
    path.write_bytes(lm.json_text(manifest).encode("utf-8"))
    loaded = lm.load_manifest(path, tmp_path / "pcaps", verify_files=True)
    assert loaded.runs[0].ground_truths[0].label.value == "scan"
    assert loaded.origin_counts() == {"lab": 1}


def test_good_run_has_no_label_window_warning_and_notes_noise(tmp_path: Path) -> None:
    make_session(tmp_path)
    _manifest, report = build(tmp_path)
    assert not any("cửa sổ" in warning for warning in report.warnings), report.warnings
    assert any("UDP" in warning and "ARP" in warning for warning in report.warnings)    # nhiễu nền chỉ để biết


def test_normal_run_gets_normal_label_without_scan_start(tmp_path: Path) -> None:
    run_id = "dev_normal-web_a"
    make_session(tmp_path, run_id, n_syn=6, ports=[80, 8080, 80, 8080, 80, 8080])
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    (run,) = manifest["runs"]
    assert run["scenario"] == {"kind": "normal", "ports": 2, "rate_pps": 2, "port_state": "open"}
    (label,) = run["labels"]
    assert label["label"] == "normal" and "scan_start_ns" not in label


def test_label_depends_only_on_scenario_kind_not_on_pcap_content(tmp_path: Path) -> None:
    """Cùng kịch bản scan, PCAP khác hẳn (cổng khác, nhiều SYN hơn) vẫn ra đúng nhãn 'scan' như nhau."""
    make_session(tmp_path, "dev_scan-closed-8p-5pps_a", n_syn=8)
    make_session(tmp_path, "dev_scan-closed-8p-5pps_b", n_syn=40)
    manifest, report = build(tmp_path)
    assert report.excluded == []
    assert {run["labels"][0]["label"] for run in manifest["runs"]} == {"scan"}


def test_runs_sorted_and_counts_by_scenario_and_missing(tmp_path: Path) -> None:
    make_session(tmp_path, "dev_scan-closed-8p-5pps_b", n_syn=9)       # PCAP phải khác nhau (sha256 không được trùng)
    make_session(tmp_path, "dev_scan-closed-8p-5pps_a")
    make_session(tmp_path, "dev_normal-web_a", n_syn=6, ports=[80, 8080, 80, 8080, 80, 8080])
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == ["dev_normal-web_a", "dev_scan-closed-8p-5pps_a",
                                                            "dev_scan-closed-8p-5pps_b"]
    assert report.runs_by_scenario == {"normal-web": 1, "scan-closed-8p-5pps": 2}
    assert len(report.missing_scenarios) == 33 - 2
    assert "normal-burst" in report.missing_scenarios and "normal-web" not in report.missing_scenarios
    assert any("2/33" in warning for warning in report.warnings)


def test_only_scan_runs_warns_about_missing_normal(tmp_path: Path) -> None:
    make_session(tmp_path)
    _manifest, report = build(tmp_path)
    assert any("'normal'" in warning for warning in report.warnings)


def test_other_set_sessions_are_ignored_not_excluded(tmp_path: Path) -> None:
    make_session(tmp_path)
    make_session(tmp_path, "test_scan-closed-8p-5pps_a", set_name="test", n_syn=9)
    manifest, report = build(tmp_path, "dev")
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_ID]
    assert report.ignored_other_set == ["test_scan-closed-8p-5pps_a"] and report.excluded == []
    manifest_test, report_test = build(tmp_path, "test")
    assert [run["run_id"] for run in manifest_test["runs"]] == ["test_scan-closed-8p-5pps_a"]
    assert report_test.ignored_other_set == [GOOD_ID]


# --------------------------------------------------------------------------
# Điều kiện LOẠI run: mỗi điều kiện bị bắt riêng, run tốt kế bên vẫn được nhận
# --------------------------------------------------------------------------
GOOD_NEIGHBOUR = "dev_scan-closed-8p-5pps_z"


def _expect_excluded(tmp_path: Path, run_id: str, needle: str) -> None:
    make_session(tmp_path, GOOD_NEIGHBOUR, n_syn=9)      # run tốt (PCAP khác) để chắc rằng chỉ run hỏng bị loại
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_NEIGHBOUR]
    assert needle in excluded_reason(report, run_id)


def test_exclude_nonzero_exit_code(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"exit_code": 1})
    _expect_excluded(tmp_path, GOOD_ID, "exit_code=1")


@pytest.mark.parametrize("who,field,value,needle", [
    ("scanner", "chrony_offset_s", 0.2, "độ lệch chrony của scanner"),
    ("target", "chrony_offset_s", -0.06, "độ lệch chrony của target"),
    ("scanner", "chrony_offset_s", None, "không đọc được độ lệch chrony"),
    ("target", "chrony_leap_status", "Not synchronised", "Leap status"),
    ("scanner", "chrony_leap_status", "Insert second", "Leap status"),
])
def test_exclude_clock_skew_or_leap(tmp_path: Path, who: str, field: str, value, needle: str) -> None:
    make_session(tmp_path, **{who: {field: value}})
    _expect_excluded(tmp_path, GOOD_ID, needle)


def test_clock_skew_allowed_flag_keeps_run_with_warning(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"chrony_offset_s": 0.2, "allow_clock_skew": True})
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_ID]
    assert any("LAB_ALLOW_CLOCK_SKEW" in warning for warning in report.warnings)


def test_chrony_exactly_at_threshold_is_accepted(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"chrony_offset_s": 0.05}, target={"chrony_offset_s": -0.05})
    manifest, report = build(tmp_path)
    assert report.excluded == [] and len(manifest["runs"]) == 1


@pytest.mark.parametrize("missing", ["scanner.json", "target.json", "command.log", "pcap"])
def test_exclude_missing_file(tmp_path: Path, missing: str) -> None:
    make_session(tmp_path, drop=(missing,))
    _expect_excluded(tmp_path, GOOD_ID, "thiếu tệp")


def test_exclude_pcap_sha_mismatch(tmp_path: Path) -> None:
    make_session(tmp_path, target={"pcap_sha256": "0" * 64})
    _expect_excluded(tmp_path, GOOD_ID, "sha256 của PCAP")


def test_exclude_pcap_size_mismatch(tmp_path: Path) -> None:
    make_session(tmp_path, target={"pcap_size_bytes": 1})
    _expect_excluded(tmp_path, GOOD_ID, "kích thước PCAP")


def test_exclude_command_log_sha_mismatch(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"command_log_sha256": "f" * 64})
    _expect_excluded(tmp_path, GOOD_ID, "command.log")


@pytest.mark.parametrize("override", [
    {"scan_start_ns": T0 - 2 * SECOND},                         # bắt đầu quét trước khi capture bắt đầu
    {"scan_end_ns": T0 + 80 * SECOND},                          # kết thúc sau khi capture dừng
])
def test_exclude_scan_marks_outside_capture(tmp_path: Path, override: dict) -> None:
    make_session(tmp_path, scanner=override)
    _expect_excluded(tmp_path, GOOD_ID, "nằm ngoài khoảng capture")


def test_scan_start_slightly_before_capture_is_tolerated_and_window_still_valid(tmp_path: Path) -> None:
    """Lệch 0,03 giây (trong dung sai 0,05 giây): giữ run; start_ns lùi tới scan_start_ns nên manifest vẫn hợp lệ."""
    early = T0 - 30_000_000
    session = make_session(tmp_path, scanner={"scan_start_ns": early},
                           times_override={"first_packet": T0 + 1_000_000_000})
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    label = manifest["runs"][0]["labels"][0]
    assert label["start_ns"] == early and label["scan_start_ns"] == early
    assert session["pcap"].exists()


def test_scan_end_after_last_packet_is_fine(tmp_path: Path) -> None:
    """scan_end sau gói cuối (nmap chờ cổng lọc rồi thoát, đuôi im lặng) là hợp lệ; so với khoảng capture, không so với gói."""
    times = timeline(8)
    run_id = "dev_scan-filtered-8p-5pps_a"                  # cổng lọc: SYN không có phản hồi nào
    make_session(tmp_path, run_id, noise=False, replies=False,
                 times_override={"capture_stop": times["scan_end"] + 20 * SECOND,
                                 "marker": times["last_syn"] + TAIL_NEEDED_NS})
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    assert manifest["runs"][0]["labels"][0]["scan_start_ns"] == times["scan_start"]


def test_exclude_pcap_packets_outside_capture_interval(tmp_path: Path) -> None:
    """capture_stop sớm hơn gói UDP ở đuôi PCAP: mốc gói và target.json mâu thuẫn nhau (đồng hồ/tệp sai)."""
    make_session(tmp_path, target={"capture_stop_ns": T0 + 10 * SECOND})
    _expect_excluded(tmp_path, GOOD_ID, "ngoài khoảng capture")


def test_exclude_fewer_syns_than_ports(tmp_path: Path) -> None:
    make_session(tmp_path, n_syn=5, ports=[20000 + i for i in range(5)])         # kịch bản 8 cổng nhưng chỉ 5 SYN
    _expect_excluded(tmp_path, GOOD_ID, "chỉ có 5 cổng đích khác nhau")


def test_exclude_normal_run_with_no_syn(tmp_path: Path) -> None:
    make_session(tmp_path, "dev_normal-web_a", n_syn=0, ports=[])
    make_session(tmp_path, GOOD_NEIGHBOUR)
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_NEIGHBOUR]
    assert "cần ít nhất 2" in excluded_reason(report, "dev_normal-web_a")


def test_syns_from_other_pairs_do_not_count_toward_scenario(tmp_path: Path) -> None:
    times = timeline(8)
    records = [_rec(times["first_syn"] + 200_000_000 * i, syn("192.168.56.1", DST, 40000 + i, 20000 + i))
               for i in range(8)]
    make_session(tmp_path, pcap_bytes=make_pcap(records))
    _expect_excluded(tmp_path, GOOD_ID, "chỉ có 0 cổng đích khác nhau")


def test_capture_stop_must_leave_trw_timeout_after_scan_end(tmp_path: Path) -> None:
    """capture_stop_ns >= scan_end_ns + 3 giây + 0,05 giây; đúng biên thì nhận, thiếu 0,01 giây thì loại."""
    times = timeline(8)
    boundary = times["scan_end"] + 3 * SECOND + 50_000_000
    make_session(tmp_path, noise=False, times_override={"capture_stop": boundary,
                                                        "marker": times["last_syn"] + TAIL_NEEDED_NS})
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_ID]


def test_exclude_capture_stopped_too_early_after_scan_end(tmp_path: Path) -> None:
    scan_end = timeline(8)["scan_end"]
    make_session(tmp_path, noise=False, times_override={"capture_stop": scan_end + 3 * SECOND + 40_000_000})
    _expect_excluded(tmp_path, GOOD_ID, "capture dừng quá sớm")


def test_exclude_capture_stopped_right_at_scan_end(tmp_path: Path) -> None:
    scan_end = timeline(8)["scan_end"]
    make_session(tmp_path, noise=False, times_override={"capture_stop": scan_end})
    _expect_excluded(tmp_path, GOOD_ID, "capture dừng quá sớm")


def _filtered_session(tmp_path: Path, *, marker_offset_ns: int | None, marker_kind: str = "icmp",
                      run_id: str = "dev_scan-filtered-8p-5pps_a") -> dict:
    """Run cổng lọc: chỉ SYN, KHÔNG phản hồi, KHÔNG nhiễu nền; capture_stop = scan_end + 20 giây (như quiet tail thật).
    ``marker_offset_ns``: gói đánh dấu không phải TCP đặt muộn hơn SYN cuối bấy nhiêu ns (None: không có gói đánh dấu)."""
    times = timeline(8)
    override = {"capture_stop": times["scan_end"] + 20 * SECOND}
    if marker_offset_ns is not None:
        override["marker"] = times["last_syn"] + marker_offset_ns
    return make_session(tmp_path, run_id, noise=False, replies=False, times_override=override, marker_kind=marker_kind)


def test_exclude_filtered_only_run_without_any_packet_after_last_syn(tmp_path: Path) -> None:
    """N1: capture_stop xa scan_end 20 giây nhưng gói cuối PCAP chính là SYN cuối -> mọi thử bị CENSORED, TRW mù: phải loại."""
    _filtered_session(tmp_path, marker_offset_ns=None)
    _expect_excluded(tmp_path, "dev_scan-filtered-8p-5pps_a", "gói cuối cùng trong PCAP quá sớm")


@pytest.mark.parametrize("kind", ["icmp", "arp"])
def test_filtered_only_run_with_late_non_tcp_marker_is_accepted(tmp_path: Path, kind: str) -> None:
    """Gói ICMP/ARP muộn hơn SYN cuối >= 3,05 giây kéo summary.end_ns ra xa nên run được nhận; parser vẫn bỏ qua gói đó."""
    session = _filtered_session(tmp_path, marker_offset_ns=TAIL_NEEDED_NS, marker_kind=kind)
    summary, attempts, responses = read_pcap(session["pcap"].read_bytes())
    times = timeline(8)
    assert summary.end_ns == times["last_syn"] + TAIL_NEEDED_NS                  # gói không phải TCP vẫn tính vào end_ns
    assert len(attempts) == 8 and len(responses) == 0                                # gói đánh dấu không thành attempt
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    assert manifest["runs"][0]["labels"][0]["label"] == "scan"


def test_tail_marker_boundary_exact_threshold_accepted_one_microsecond_short_rejected(tmp_path: Path) -> None:
    """Biên chính xác: đúng bằng SYN cuối + 3,05 giây thì nhận; thiếu 1 micro-giây (đơn vị nhỏ nhất của PCAP) thì loại."""
    _filtered_session(tmp_path, marker_offset_ns=TAIL_NEEDED_NS - 1_000)
    _expect_excluded(tmp_path, "dev_scan-filtered-8p-5pps_a", "gói cuối cùng trong PCAP quá sớm")


def test_tail_marker_boundary_exact_threshold_is_accepted(tmp_path: Path) -> None:
    _filtered_session(tmp_path, marker_offset_ns=TAIL_NEEDED_NS)
    manifest, report = build(tmp_path)
    assert report.excluded == [] and len(manifest["runs"]) == 1


def test_normal_run_also_needs_a_packet_after_last_syn(tmp_path: Path) -> None:
    """Kịch bản normal cũng bị kiểm: PCAP chỉ gồm SYN rồi dừng thì không có gói nào sau SYN cuối."""
    times = timeline(6)
    run_id = "dev_normal-web_a"
    make_session(tmp_path, run_id, n_syn=6, ports=[80, 8080] * 3, noise=False, replies=False,
                 times_override={"capture_stop": times["scan_end"] + 20 * SECOND})
    make_session(tmp_path, GOOD_NEIGHBOUR)
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_NEIGHBOUR]
    assert "gói cuối cùng trong PCAP quá sớm" in excluded_reason(report, run_id)


def test_exclude_scan_run_with_syn_to_port_outside_scenario_port_set(tmp_path: Path) -> None:
    """Kịch bản closed-8p chỉ chạm 20000-20007; một SYN tới cổng 9000 (ngoài tập cổng) làm run bị loại."""
    ports = [20000 + i for i in range(8)] + [9000]
    make_session(tmp_path, n_syn=9, ports=ports)
    _expect_excluded(tmp_path, GOOD_ID, "ngoài tập cổng")


def test_retransmitted_syns_to_same_port_do_not_count_as_distinct_ports(tmp_path: Path) -> None:
    """Đếm theo cổng đích KHÁC NHAU: 8 SYN nhưng chỉ 1 cổng (toàn SYN gửi lại) không đủ cho kịch bản 8 cổng."""
    make_session(tmp_path, n_syn=8, ports=[20000] * 8)
    _expect_excluded(tmp_path, GOOD_ID, "chỉ có 1 cổng đích khác nhau")


def test_seven_distinct_ports_with_retransmits_are_not_enough_for_eight(tmp_path: Path) -> None:
    make_session(tmp_path, n_syn=12, ports=[20000 + i % 7 for i in range(12)])
    _expect_excluded(tmp_path, GOOD_ID, "chỉ có 7 cổng đích khác nhau")


def test_scan_run_with_retransmitted_syns_over_full_port_set_is_accepted(tmp_path: Path) -> None:
    """Đủ 8 cổng khác nhau, thêm SYN gửi lại (nmap gửi lại với cổng lọc) vẫn hợp lệ."""
    ports = [20000 + i for i in range(8)] + [20003, 20003, 20005]
    make_session(tmp_path, n_syn=11, ports=ports)
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    assert manifest["runs"][0]["labels"][0]["label"] == "scan"


def test_normal_retry_closed_run_is_accepted_as_normal_with_two_ports(tmp_path: Path) -> None:
    """Một cổng đóng cố định 20000 xen cổng 80: ports=2, port_state mixed, nhãn normal (nhãn chỉ theo kịch bản)."""
    run_id = "dev_normal-retry-closed_a"
    make_session(tmp_path, run_id, n_syn=30, ports=[20000, 80] * 15)
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    (run,) = manifest["runs"]
    assert run["scenario"] == {"kind": "normal", "ports": 2, "rate_pps": 1, "port_state": "mixed"}
    (label,) = run["labels"]
    assert label["label"] == "normal" and "scan_start_ns" not in label


def test_exclude_normal_retry_closed_with_port_outside_set(tmp_path: Path) -> None:
    run_id = "dev_normal-retry-closed_a"
    make_session(tmp_path, run_id, n_syn=30, ports=[20000, 80] * 14 + [20001, 8080])
    _expect_excluded(tmp_path, run_id, "ngoài tập cổng")


def test_exclude_normal_retry_closed_missing_one_of_its_two_ports(tmp_path: Path) -> None:
    run_id = "dev_normal-retry-closed_a"
    make_session(tmp_path, run_id, n_syn=15, ports=[20000] * 15)
    _expect_excluded(tmp_path, run_id, "chỉ có 1 cổng đích khác nhau")


# --- Hai ca bình thường KHÓ: normal-multi-slow / normal-multi-fast (12 cổng mở, mỗi cổng một lần) -----------------------
# PCAP bên dưới là dữ liệu TỔNG HỢP dựng bằng byte trong test (SYN rồi SYN-ACK cho cổng mở), KHÔNG phải PCAP lab thật.
MULTI_PORTS = [22, 80, 8080] + list(range(8081, 8090))


@pytest.mark.parametrize("scenario,rate", [("normal-multi-slow", 1), ("normal-multi-fast", 12)])
def test_synthetic_normal_multi_run_is_accepted_as_normal_with_twelve_ports(tmp_path: Path, scenario: str, rate: int) -> None:
    """12 cổng đích khác nhau, đều mở (SYN-ACK): nhận với nhãn normal, ports=12, port_state=open (nhãn chỉ theo kịch bản)."""
    run_id = f"dev_{scenario}_a"
    make_session(tmp_path, run_id, n_syn=12, ports=MULTI_PORTS, reply_flags=SYN | ACK)
    manifest, report = build(tmp_path)
    assert report.excluded == [], report.excluded
    (run,) = manifest["runs"]
    assert run["run_id"] == run_id
    assert run["scenario"] == {"kind": "normal", "ports": 12, "rate_pps": rate, "port_state": "open"}
    (label,) = run["labels"]
    assert label["label"] == "normal" and "scan_start_ns" not in label
    assert (label["src"], label["dst"]) == (SRC, DST)


@pytest.mark.parametrize("scenario", ["normal-multi-slow", "normal-multi-fast"])
def test_exclude_synthetic_normal_multi_missing_one_port(tmp_path: Path, scenario: str) -> None:
    run_id = f"dev_{scenario}_a"
    make_session(tmp_path, run_id, n_syn=11, ports=MULTI_PORTS[:11], reply_flags=SYN | ACK)       # thiếu cổng 8089
    _expect_excluded(tmp_path, run_id, "chỉ có 11 cổng đích khác nhau")


@pytest.mark.parametrize("scenario", ["normal-multi-slow", "normal-multi-fast"])
def test_exclude_synthetic_normal_multi_with_port_outside_set(tmp_path: Path, scenario: str) -> None:
    run_id = f"dev_{scenario}_a"
    make_session(tmp_path, run_id, n_syn=13, ports=MULTI_PORTS + [20000], reply_flags=SYN | ACK)  # đủ 12 cổng nhưng thêm 20000
    _expect_excluded(tmp_path, run_id, "ngoài tập cổng")


def test_normal_multi_run_with_retransmitted_syn_still_counts_distinct_ports(tmp_path: Path) -> None:
    """SYN gửi lại tới cùng một cổng không được tính thêm cổng: 11 cổng khác nhau + lặp lại vẫn bị loại."""
    run_id = "dev_normal-multi-slow_a"
    make_session(tmp_path, run_id, n_syn=14, ports=MULTI_PORTS[:11] + [22, 80, 8080], reply_flags=SYN | ACK)
    _expect_excluded(tmp_path, run_id, "chỉ có 11 cổng đích khác nhau")


def test_catalog_has_33_scenarios_with_6_normal() -> None:
    catalog = lc.scenario_catalog()
    assert len(catalog) == 33
    assert sorted(name for name, spec in catalog.items() if spec.kind == "normal") == sorted([
        "normal-web", "normal-services", "normal-burst", "normal-retry-closed", "normal-multi-slow", "normal-multi-fast"])
    assert sum(1 for spec in catalog.values() if spec.kind == "scan") == 27


def test_port_sets_match_catalog_rules() -> None:
    """Quy tắc tập cổng của kịch bản quét: closed từ 20000, filtered từ 9000, mixed = 3 mở + ceil((N-3)/2) đóng + còn lại lọc."""
    catalog = lc.scenario_catalog()
    assert catalog["scan-closed-8p-5pps"].port_set == frozenset(range(20000, 20008))
    assert catalog["scan-filtered-32p-5pps"].port_set == frozenset(range(9000, 9032))
    assert catalog["scan-mixed-8p-5pps"].port_set == frozenset({22, 80, 8080, 20000, 20001, 20002, 9000, 9001})
    for spec in catalog.values():
        assert len(spec.port_set) == spec.ports, spec.name
    assert catalog["normal-retry-closed"].port_set == frozenset({80, 20000})
    multi = frozenset({22, 80, 8080} | set(range(8081, 8090)))
    assert catalog["normal-multi-slow"].port_set == catalog["normal-multi-fast"].port_set == multi and len(multi) == 12


def test_allow_clock_skew_warning_says_chrony_and_leap_of_both_machines_are_not_checked(tmp_path: Path) -> None:
    """LAB_ALLOW_CLOCK_SKEW=1: lab_collect bỏ qua cả chrony lẫn Leap status của cả hai máy; cảnh báo phải nói đúng như vậy."""
    make_session(tmp_path, scanner={"allow_clock_skew": True, "chrony_offset_s": 0.2},
                 target={"chrony_leap_status": "Not synchronised", "chrony_offset_s": -0.3})
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_ID]
    (warning,) = [item for item in report.warnings if "LAB_ALLOW_CLOCK_SKEW" in item]
    assert "chrony" in warning and "Leap" in warning and "cả scanner lẫn target" in warning


def test_exclude_unknown_scenario(tmp_path: Path) -> None:
    make_session(tmp_path, "dev_scan-closed-9p-5pps_a", scenario_name="scan-closed-9p-5pps")
    _expect_excluded(tmp_path, "dev_scan-closed-9p-5pps_a", "không có trong danh mục")


def test_exclude_scenario_fields_differing_from_catalog(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"scenario": {"kind": "scan", "ports": 9, "rate_pps": 5, "port_state": "closed"}})
    _expect_excluded(tmp_path, GOOD_ID, "khác danh mục")


def test_exclude_scenario_name_mismatching_run_id(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"scenario_name": "normal-web"})
    _expect_excluded(tmp_path, GOOD_ID, "scenario_name")


@pytest.mark.parametrize("override", [{"dst": "192.168.56.1"}, {"src": "192.168.56.99"}, {"dst": "10.0.0.5"}])
def test_exclude_wrong_source_or_destination(tmp_path: Path, override: dict) -> None:
    make_session(tmp_path, scanner=override)
    _expect_excluded(tmp_path, GOOD_ID, "chỉ chấp nhận 192.168.56.10 -> 192.168.56.20")


def test_exclude_wrong_interface(tmp_path: Path) -> None:
    make_session(tmp_path, target={"interface": "eth0"})
    _expect_excluded(tmp_path, GOOD_ID, "card mạng")


@pytest.mark.parametrize("side,override,needle", [
    ("scanner", {"extra": 1}, "khóa không hợp lệ"),
    ("scanner", {"hostname": DELETE}, "thiếu khóa"),
    ("target", {"extra": 1}, "khóa không hợp lệ"),
    ("target", {"pcap_sha256": DELETE}, "thiếu khóa"),
    ("scanner", {"scan_start_ns": 1.8e18}, "số nguyên"),
    ("scanner", {"scan_start_ns": True}, "số nguyên"),
    ("target", {"capture_start_ns": "1800000000000000000"}, "số nguyên"),
    ("scanner", {"schema": "portscan-session-2"}, "schema"),
    ("target", {"side": "scanner"}, "side"),
    ("scanner", {"run_id": "dev_scan-closed-8p-5pps_b"}, "không khớp tên thư mục"),
    ("target", {"pcap_file": "khac.pcap"}, "pcap_file"),
    ("scanner", {"set_name": "test"}, "set_name"),
    ("scanner", {"allow_clock_skew": "no"}, "allow_clock_skew"),
    ("scanner", {"command_log_sha256": "XYZ"}, "64 ký tự hex"),
])
def test_exclude_strict_session_json(tmp_path: Path, side: str, override: dict, needle: str) -> None:
    make_session(tmp_path, **{side: override})
    _expect_excluded(tmp_path, GOOD_ID, needle)


def test_exclude_duplicate_json_keys(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    path = session["dir"] / "scanner.json"
    path.write_bytes(path.read_bytes().replace(b'"side": "scanner",', b'"side": "scanner", "side": "scanner",'))
    _expect_excluded(tmp_path, GOOD_ID, "bị lặp")


def test_exclude_nan_in_session_json(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    path = session["dir"] / "target.json"
    assert b"2.1e-05" in path.read_bytes()
    path.write_bytes(path.read_bytes().replace(b"2.1e-05", b"NaN"))
    _expect_excluded(tmp_path, GOOD_ID, "NaN")


def test_exclude_oversized_session_json(tmp_path: Path) -> None:
    session = make_session(tmp_path)
    (session["dir"] / "scanner.json").write_bytes(b" " * (lc.MAX_SESSION_JSON_BYTES + 10))
    _expect_excluded(tmp_path, GOOD_ID, "lớn hơn giới hạn")


def test_exclude_truncated_pcap_even_with_matching_sha(tmp_path: Path) -> None:
    valid = build_pcap([20000 + i for i in range(8)], timeline(8))
    make_session(tmp_path, pcap_bytes=valid[:-7])                    # record cuối bị cắt (tcpdump bị kill cứng)
    _expect_excluded(tmp_path, GOOD_ID, "PCAP không đọc được")


def test_exclude_empty_and_non_pcap(tmp_path: Path) -> None:
    make_session(tmp_path, pcap_bytes=make_pcap([]))                 # có header nhưng không có gói
    _expect_excluded(tmp_path, GOOD_ID, "không có gói nào")
    other = tmp_path / "other"
    other.mkdir()
    make_session(other, pcap_bytes=b"khong phai pcap")
    make_session(other, GOOD_NEIGHBOUR)
    manifest, report = lc.build_manifest("dev", other / "sessions", other / "pcaps", now=NOW)
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_NEIGHBOUR]
    assert "PCAP không đọc được" in excluded_reason(report, GOOD_ID)


def test_exclude_duplicate_pcap_between_runs(tmp_path: Path) -> None:
    first = make_session(tmp_path, "dev_scan-closed-8p-5pps_a")
    make_session(tmp_path, "dev_scan-closed-8p-5pps_b", pcap_bytes=first["pcap"].read_bytes(),
                 target={"pcap_file": "dev_scan-closed-8p-5pps_b.pcap"})
    manifest, report = build(tmp_path)
    assert [run["run_id"] for run in manifest["runs"]] == ["dev_scan-closed-8p-5pps_a"]
    assert "trùng sha256" in excluded_reason(report, "dev_scan-closed-8p-5pps_b")


def test_exclude_dev_run_sharing_pcap_with_test_set(tmp_path: Path) -> None:
    """Rò rỉ dev/test: PCAP dev trùng sha256 với PCAP của một phiên test thì run dev bị loại."""
    leaked = make_session(tmp_path, "test_scan-closed-8p-5pps_a", set_name="test")
    make_session(tmp_path, GOOD_ID, pcap_bytes=leaked["pcap"].read_bytes())
    make_session(tmp_path, GOOD_NEIGHBOUR, n_syn=9)
    manifest, report = build(tmp_path, "dev")
    assert [run["run_id"] for run in manifest["runs"]] == [GOOD_NEIGHBOUR]
    assert "rò rỉ dev/test" in excluded_reason(report, GOOD_ID)


def test_bad_directory_names_are_excluded_with_reason(tmp_path: Path) -> None:
    make_session(tmp_path)
    (tmp_path / "sessions" / "dev_khong hop le").mkdir()
    manifest, report = build(tmp_path)
    assert len(manifest["runs"]) == 1
    assert "run_id" in excluded_reason(report, "dev_khong hop le")


def test_no_valid_runs_raises_with_report_and_never_returns_empty_manifest(tmp_path: Path) -> None:
    make_session(tmp_path, scanner={"exit_code": 2})
    with pytest.raises(lc.NoValidRunsError) as caught:
        build(tmp_path)
    assert caught.value.report.accepted == [] and len(caught.value.report.excluded) == 1
    with pytest.raises(lc.CollectError):
        lc.build_manifest("dev", tmp_path / "khong_co", tmp_path / "pcaps", now=NOW)


def test_build_rejects_bad_set_and_naive_now(tmp_path: Path) -> None:
    make_session(tmp_path)
    with pytest.raises(lc.CollectError):
        lc.build_manifest("prod", tmp_path / "sessions", tmp_path / "pcaps", now=NOW)
    with pytest.raises(lm.ExperimentError):
        lc.build_manifest("dev", tmp_path / "sessions", tmp_path / "pcaps", now=datetime(2026, 11, 2))


# --------------------------------------------------------------------------
# Ghi kết quả
# --------------------------------------------------------------------------
def test_publish_writes_manifest_and_report_and_refuses_overwrite(tmp_path: Path) -> None:
    make_session(tmp_path)
    make_session(tmp_path, "dev_scan-closed-8p-5pps_b", scanner={"exit_code": 1})
    manifest, report = build(tmp_path)
    labels_dir = tmp_path / "labels"
    manifest_path, report_path = lc.publish_outputs("dev", manifest, report, labels_dir, tmp_path / "pcaps")
    assert manifest_path == labels_dir / "dev_manifest.json" and report_path == labels_dir / "dev_collect_report.json"
    assert sorted(item.name for item in labels_dir.iterdir()) == ["dev_collect_report.json", "dev_manifest.json"]
    loaded = lm.load_manifest(manifest_path, tmp_path / "pcaps", verify_files=True)
    assert [run.run_id for run in loaded.runs] == [GOOD_ID]
    report_doc = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_doc["schema"] == "portscan-collect-report-1"
    assert report_doc["manifest_sha256"] == loaded.manifest_sha256 == hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    assert [item["run_id"] for item in report_doc["excluded"]] == ["dev_scan-closed-8p-5pps_b"]
    assert report_doc["accepted"] == [{"run_id": GOOD_ID, "scenario_name": "scan-closed-8p-5pps", "kind": "scan"}]
    assert report_doc["runs_by_scenario"] == {"scan-closed-8p-5pps": 1}
    assert b"\r" not in manifest_path.read_bytes()
    before = manifest_path.read_bytes()
    with pytest.raises(lc.CollectError, match="không ghi đè"):
        lc.publish_outputs("dev", manifest, report, labels_dir, tmp_path / "pcaps")
    assert manifest_path.read_bytes() == before


def test_publish_refuses_when_only_report_exists_and_leaves_no_manifest(tmp_path: Path) -> None:
    make_session(tmp_path)
    manifest, report = build(tmp_path)
    labels_dir = tmp_path / "labels"
    labels_dir.mkdir()
    (labels_dir / "dev_collect_report.json").write_text("cũ", encoding="utf-8")
    with pytest.raises(lc.CollectError, match="không ghi đè"):
        lc.publish_outputs("dev", manifest, report, labels_dir, tmp_path / "pcaps")
    assert sorted(item.name for item in labels_dir.iterdir()) == ["dev_collect_report.json"]
    assert (labels_dir / "dev_collect_report.json").read_text(encoding="utf-8") == "cũ"


def test_publish_refuses_empty_manifest(tmp_path: Path) -> None:
    report = lc.CollectReport(set_name="dev", created_at="2026-11-02T09:30:15Z")
    with pytest.raises(lc.CollectError, match="rỗng"):
        lc.publish_outputs("dev", {"runs": []}, report, tmp_path / "labels", tmp_path / "pcaps")
    assert not (tmp_path / "labels").exists()


def test_publish_leaves_nothing_behind_when_verification_fails(tmp_path: Path) -> None:
    make_session(tmp_path)
    manifest, report = build(tmp_path)
    (tmp_path / "pcaps" / "dev" / f"{GOOD_ID}.pcap").write_bytes(b"da bi sua sau khi gom")    # sha256 không còn khớp
    labels_dir = tmp_path / "labels"
    with pytest.raises(lm.ManifestError):
        lc.publish_outputs("dev", manifest, report, labels_dir, tmp_path / "pcaps")
    assert list(labels_dir.iterdir()) == []                                                    # không manifest, không tệp tạm


def test_publish_rolls_back_manifest_if_report_cannot_be_published(tmp_path: Path, monkeypatch) -> None:
    make_session(tmp_path)
    manifest, report = build(tmp_path)
    real_link = lc._link_no_overwrite
    calls = []

    def flaky(temp: Path, final: Path) -> None:
        calls.append(final.name)
        if final.name.endswith("collect_report.json"):
            raise lc.CollectError("giả lập lỗi khi ghi báo cáo")
        real_link(temp, final)

    monkeypatch.setattr(lc, "_link_no_overwrite", flaky)
    labels_dir = tmp_path / "labels"
    with pytest.raises(lc.CollectError, match="giả lập"):
        lc.publish_outputs("dev", manifest, report, labels_dir, tmp_path / "pcaps")
    assert calls == ["dev_manifest.json", "dev_collect_report.json"]
    assert list(labels_dir.iterdir()) == []                                                    # manifest đã được gỡ lại


def test_link_no_overwrite_primitive(tmp_path: Path) -> None:
    temp, final = tmp_path / "a.tmp", tmp_path / "a.json"
    temp.write_text("mới", encoding="utf-8")
    final.write_text("cũ", encoding="utf-8")
    with pytest.raises(lc.CollectError):
        lc._link_no_overwrite(temp, final)
    assert final.read_text(encoding="utf-8") == "cũ"
    final.unlink()
    lc._link_no_overwrite(temp, final)
    assert final.read_text(encoding="utf-8") == "mới" and not temp.exists()


def test_main_end_to_end_in_tmp_and_second_run_refused(tmp_path: Path, monkeypatch, capsys) -> None:
    make_session(tmp_path)
    make_session(tmp_path, "dev_scan-closed-8p-5pps_b", scanner={"exit_code": 1})
    monkeypatch.setattr(lc, "DEFAULT_SET_NAME", "dev")      # đặt tường minh: test không phụ thuộc giá trị mặc định thật
    monkeypatch.setattr(lc, "DEFAULT_SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(lc, "DEFAULT_PCAP_BASE_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(lc, "DEFAULT_LABELS_DIR", tmp_path / "labels")
    lc.main()
    out = capsys.readouterr().out
    assert "1 run đạt, 1 run bị loại" in out and "LOẠI dev_scan-closed-8p-5pps_b" in out
    assert (tmp_path / "labels" / "dev_manifest.json").is_file()
    before = (tmp_path / "labels" / "dev_manifest.json").read_bytes()
    with pytest.raises(SystemExit) as caught:
        lc.main()
    assert caught.value.code == 1 and "không ghi đè" in capsys.readouterr().out
    assert (tmp_path / "labels" / "dev_manifest.json").read_bytes() == before


def test_main_with_no_valid_run_writes_nothing(tmp_path: Path, monkeypatch, capsys) -> None:
    make_session(tmp_path, scanner={"exit_code": 3})
    monkeypatch.setattr(lc, "DEFAULT_SET_NAME", "dev")      # phiên giả là dev_*; đặt tường minh thay vì dựa vào mặc định
    monkeypatch.setattr(lc, "DEFAULT_SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(lc, "DEFAULT_PCAP_BASE_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(lc, "DEFAULT_LABELS_DIR", tmp_path / "labels")
    with pytest.raises(SystemExit) as caught:
        lc.main()
    assert caught.value.code == 1
    out = capsys.readouterr().out
    assert "manifest rỗng bị cấm" in out and "exit_code=3" in out
    assert not (tmp_path / "labels").exists()


# --------------------------------------------------------------------------
# Đánh giá cuối: mặc định của công cụ là tập test (dev đã gom xong và không được ghi đè)
# --------------------------------------------------------------------------
def test_default_set_name_is_test_for_final_evaluation() -> None:
    assert lc.DEFAULT_SET_NAME == "test"


def test_main_with_default_set_collects_only_test_and_never_touches_dev_outputs(tmp_path: Path, monkeypatch, capsys) -> None:
    """Không đặt DEFAULT_SET_NAME: main() phải dùng mặc định thật ("test"), bỏ qua phiên dev_*, không đụng dev_manifest.json."""
    make_session(tmp_path, "test_scan-closed-8p-5pps_a", set_name="test", n_syn=8)
    make_session(tmp_path, "test_scan-closed-8p-5pps_b", set_name="test", n_syn=9)
    make_session(tmp_path, "dev_scan-closed-8p-5pps_a", n_syn=10)
    make_session(tmp_path, "dev_scan-closed-8p-5pps_b", n_syn=11)
    labels = tmp_path / "labels"
    labels.mkdir()
    dev_sentinel = "dev đã gom, không được đụng vào".encode("utf-8")
    (labels / "dev_manifest.json").write_bytes(dev_sentinel)
    (labels / "dev_collect_report.json").write_bytes(dev_sentinel)
    monkeypatch.setattr(lc, "DEFAULT_SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(lc, "DEFAULT_PCAP_BASE_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(lc, "DEFAULT_LABELS_DIR", labels)
    lc.main()
    out = capsys.readouterr().out
    assert "Tập 'test': 2 run đạt, 0 run bị loại." in out and "Bỏ qua 2 thư mục phiên của tập khác." in out
    assert sorted(item.name for item in labels.iterdir()) == [
        "dev_collect_report.json", "dev_manifest.json", "test_collect_report.json", "test_manifest.json"]
    assert (labels / "dev_manifest.json").read_bytes() == dev_sentinel          # tệp dev nguyên vẹn từng byte
    assert (labels / "dev_collect_report.json").read_bytes() == dev_sentinel
    manifest = json.loads((labels / "test_manifest.json").read_text(encoding="utf-8"))
    report = json.loads((labels / "test_collect_report.json").read_text(encoding="utf-8"))
    assert manifest["set_name"] == "test" and report["set_name"] == "test"
    assert [run["run_id"] for run in manifest["runs"]] == ["test_scan-closed-8p-5pps_a", "test_scan-closed-8p-5pps_b"]
    assert report["ignored_other_set"] == ["dev_scan-closed-8p-5pps_a", "dev_scan-closed-8p-5pps_b"]
    assert report["excluded"] == []


def test_main_with_default_set_does_not_create_dev_outputs_when_absent(tmp_path: Path, monkeypatch, capsys) -> None:
    make_session(tmp_path, "test_scan-closed-8p-5pps_a", set_name="test")
    make_session(tmp_path, "dev_scan-closed-8p-5pps_a", n_syn=9)
    monkeypatch.setattr(lc, "DEFAULT_SESSIONS_DIR", tmp_path / "sessions")
    monkeypatch.setattr(lc, "DEFAULT_PCAP_BASE_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(lc, "DEFAULT_LABELS_DIR", tmp_path / "labels")
    lc.main()
    capsys.readouterr()
    assert sorted(item.name for item in (tmp_path / "labels").iterdir()) == ["test_collect_report.json", "test_manifest.json"]


def test_default_set_excludes_test_run_sharing_pcap_with_dev_set(tmp_path: Path) -> None:
    """Rò rỉ dev/test theo chiều ngược lại (dùng mặc định thật là "test"): PCAP test trùng sha256 với phiên dev bị loại."""
    leaked = make_session(tmp_path, "dev_scan-closed-8p-5pps_a")
    make_session(tmp_path, "test_scan-closed-8p-5pps_a", set_name="test", pcap_bytes=leaked["pcap"].read_bytes())
    make_session(tmp_path, "test_scan-closed-8p-5pps_b", set_name="test", n_syn=9)
    manifest, report = build(tmp_path, lc.DEFAULT_SET_NAME)
    assert [run["run_id"] for run in manifest["runs"]] == ["test_scan-closed-8p-5pps_b"]
    assert "rò rỉ dev/test" in excluded_reason(report, "test_scan-closed-8p-5pps_a")
    assert report.ignored_other_set == ["dev_scan-closed-8p-5pps_a"]


# --------------------------------------------------------------------------
# Cấu trúc: nhãn độc lập với detector, không có CLI, danh mục khớp scenarios.sh
# --------------------------------------------------------------------------
def _module_tree() -> ast.Module:
    return ast.parse((h.EXPERIMENTS_DIR / "lab_collect.py").read_text(encoding="utf-8"))


def test_module_does_not_import_or_call_detectors() -> None:
    tree = _module_tree()
    forbidden_modules = ("portscan_lab.detectors", "portscan_lab.analysis", "portscan_lab.normalize",
                         "portscan_lab.evaluate")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith(forbidden_modules), alias.name
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            assert not module.startswith(forbidden_modules), module
            for alias in node.names:
                assert not alias.name.startswith(("detect_", "analyze_pcap", "normalize_events", "evaluate_")), alias.name
        elif isinstance(node, ast.Name):
            assert not node.id.startswith(("detect_", "analyze_pcap", "normalize_events")), node.id
        elif isinstance(node, ast.Attribute):
            assert not node.attr.startswith(("detect_", "analyze_pcap", "normalize_events")), node.attr
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == "portscan_lab.pcap"
                for alias in node.names}
    assert imported == {"read_pcap"}                                 # parser chỉ để loại run hỏng


def test_module_is_not_a_cli() -> None:
    source = (h.EXPERIMENTS_DIR / "lab_collect.py").read_text(encoding="utf-8")
    assert "argparse" not in source and "sys.argv" not in source and "click" not in source
    tree = _module_tree()
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
    assert main.args.args == [] and main.args.vararg is None and main.args.kwonlyargs == []
    names = {target.id for node in tree.body if isinstance(node, ast.Assign) for target in node.targets
             if isinstance(target, ast.Name)}
    assert {"DEFAULT_SESSIONS_DIR", "DEFAULT_PCAP_BASE_DIR", "DEFAULT_LABELS_DIR", "DEFAULT_SET_NAME"} <= names
    assert lc.DEFAULT_SESSIONS_DIR == lc._REPO_ROOT / "data" / "raw" / "lab" / "sessions"
    assert lc.DEFAULT_PCAP_BASE_DIR == lc._REPO_ROOT / "data" / "raw" / "lab"
    assert lc.DEFAULT_LABELS_DIR == lc._REPO_ROOT / "data" / "labels"


def test_catalog_names_match_scenarios_sh_text() -> None:
    text = (h.EXPERIMENTS_DIR / "lab" / "scenarios.sh").read_text(encoding="utf-8")

    def array(name: str) -> list[str]:
        return re.search(rf"^{name}=\(([^)]*)\)", text, re.M).group(1).split()

    names = {f"scan-{s}-{n}p-{r}pps" for s in array("LAB_SCAN_STATES") for n in array("LAB_SCAN_PORT_COUNTS")
             for r in array("LAB_SCAN_RATES")} | set(array("LAB_NORMAL_SCENARIOS"))
    assert names == set(lc.scenario_catalog())
    for name, (ports, rate, state, port_set) in lc.NORMAL_SCENARIOS.items():
        port_text = ",".join(str(port) for port in sorted(port_set))
        assert re.search(rf'lab_normal_define {name} {ports} {rate:g} {state} \d+ "{port_text}"', text), name


def test_session_key_constants_are_complete_and_unique() -> None:
    assert len(set(lc.SCANNER_KEYS)) == len(lc.SCANNER_KEYS) == 22
    assert len(set(lc.TARGET_KEYS)) == len(lc.TARGET_KEYS) == 14
    scanner_sh = (h.EXPERIMENTS_DIR / "lab" / "scanner_session.sh").read_text(encoding="utf-8")
    for key in lc.SCANNER_KEYS:
        assert f'"{key}"' in scanner_sh, key
    target_sh = (h.EXPERIMENTS_DIR / "lab" / "target_capture.sh").read_text(encoding="utf-8")
    for key in lc.TARGET_KEYS:
        assert f'"{key}"' in target_sh, key


def test_no_files_leak_outside_tmp(tmp_path: Path) -> None:
    repo = h.EXPERIMENTS_DIR.parent
    before = {path for path in (repo / "data").rglob("*") if path.is_file()} if (repo / "data").exists() else set()
    make_session(tmp_path)
    build(tmp_path)
    after = {path for path in (repo / "data").rglob("*") if path.is_file()} if (repo / "data").exists() else set()
    assert before == after
