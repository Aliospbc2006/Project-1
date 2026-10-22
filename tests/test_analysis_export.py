"""Kiểm tra chuỗi đầy đủ PCAP -> chuẩn hóa -> detector -> JSON/CSV, và metadata của lần chạy."""

import csv
from datetime import datetime, timedelta, timezone, tzinfo
import hashlib
import io
import json

import pytest

from pcap_builder import ACK, RST, SYN, make_pcap, reply, syn
from portscan_lab.analysis import analyze_pcap, read_git_commit
from portscan_lab.export import export_csv, export_json
from portscan_lab.models import Algorithm, ConfigError, DetectorConfig, InputError

NOW = datetime(2026, 10, 21, 12, 0, 0, tzinfo=timezone.utc)
SW = DetectorConfig(Algorithm.SW, threshold=3, window_ns=10_000_000_000)
CUSUM = DetectorConfig(Algorithm.CUSUM, threshold=2, bin_width_ns=1_000_000_000, kappa=0.5)
TRW = DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.9, p_false_alarm=0.1,
                     response_timeout_ns=5_000_000_000)


def scan_pcap() -> bytes:
    """Một máy quét 4 cổng: cổng 80 mở (SYN-ACK), các cổng còn lại đóng (RST-ACK)."""
    records = []
    for i, port in enumerate([80, 81, 82, 83]):
        records.append((1 + i, 0, syn(dport=port, seq=10 * i)))
        flags = SYN | ACK if port == 80 else RST | ACK
        records.append((1 + i, 500_000, reply(flags, dport=port, seq=10 * i)))
    return make_pcap(records)


def test_full_chain_results_and_hash() -> None:
    data = scan_pcap()
    run = analyze_pcap(data, [TRW, SW, CUSUM], now=NOW, commit="abc")
    pair = ("192.0.2.10", "198.51.100.20")

    assert run.metadata.input_sha256 == hashlib.sha256(data).hexdigest()
    assert (run.metadata.commit, run.metadata.created_at) == ("abc", "2026-10-21T12:00:00Z")
    assert run.metadata.dependencies == (("portscan-lab", "0.1.0"),)
    assert [c.algorithm_id.value for c in run.configs] == ["CUSUM", "SW", "TRW"]   # sắp theo tên
    assert (run.summary.packet_count, len(run.normalization.attempts), len(run.normalization.trials)) == (8, 4, 4)
    assert all(run.results[a][0].pair == pair for a in Algorithm)
    assert run.results[Algorithm.SW][0].first_alert.evidence_index == 4   # cổng khác nhau thứ 3 (packet 4)
    assert run.results[Algorithm.TRW][0].first_alert is not None           # L: -1.39, 0, 1.39, 2.77 >= log 9 ở cổng 83


def test_only_configured_algorithms_run() -> None:
    run = analyze_pcap(scan_pcap(), [SW], now=NOW, commit="x")

    assert list(run.results) == [Algorithm.SW]


def test_export_is_deterministic_and_independent_of_config_order() -> None:
    data = scan_pcap()
    first = analyze_pcap(data, [SW, CUSUM, TRW], now=NOW, commit="abc")
    second = analyze_pcap(data, [TRW, CUSUM, SW], now=NOW, commit="abc")

    assert export_json(first) == export_json(second)
    assert export_csv(first) == export_csv(second)


def test_json_structure_and_formatting() -> None:
    text = export_json(analyze_pcap(scan_pcap(), [SW, TRW], now=NOW, commit="abc"))
    doc = json.loads(text)

    assert text.endswith("}\n") and text.startswith('{\n  "bundle_version": 1,')    # thụt 2 dấu cách
    assert list(doc) == sorted(doc)                                                  # khóa đã sắp xếp
    assert (doc["bundle_version"], doc["schema_version"]) == (1, 2)
    assert doc["normalization"] == {"attempt_count": 4, "trial_count": 4, "duplicate_attempts": 0,
                                    "unmatched_responses": 0}
    assert [c["algorithm_id"] for c in doc["configs"]] == ["SW", "TRW"]
    assert doc["configs"][0]["schema_version"] == 2 and doc["configs"][0]["kappa"] is None
    # Kết quả sắp theo (thuật toán, cặp); mỗi đối tượng lồng nhau đều có schema_version.
    assert [r["algorithm_id"] for r in doc["results"]] == ["SW", "TRW"]
    assert doc["results"][0]["first_alert"]["schema_version"] == 2
    assert doc["results"][0]["pair"] == ["192.0.2.10", "198.51.100.20"]
    assert doc["parse_summary"]["status"] == "ok"


def test_csv_has_metadata_row_then_result_rows() -> None:
    rows = list(csv.reader(io.StringIO(export_csv(analyze_pcap(scan_pcap(), [SW, CUSUM], now=NOW, commit="abc")),
                                       newline="")))

    assert rows[0] == ["record_type", "algorithm_id", "pair_src_ip", "pair_dst_ip", "record_json"]
    assert rows[1][0] == "metadata" and "results" not in json.loads(rows[1][4])
    assert [r[:4] for r in rows[2:]] == [["result", "CUSUM", "192.0.2.10", "198.51.100.20"],
                                         ["result", "SW", "192.0.2.10", "198.51.100.20"]]
    assert json.loads(rows[2][4])["algorithm_id"] == "CUSUM"


def test_empty_header_only_pcap_runs_and_bad_file_raises() -> None:
    run = analyze_pcap(make_pcap([]), [SW, CUSUM, TRW], now=NOW, commit="abc")

    assert run.results == {a: () for a in Algorithm}
    assert json.loads(export_json(run))["results"] == []
    with pytest.raises(InputError):
        analyze_pcap(b"khong phai pcap", [SW])


def test_default_now_and_commit_are_filled(monkeypatch) -> None:
    monkeypatch.setattr("portscan_lab.analysis.read_git_commit", lambda: "fake-commit")
    run = analyze_pcap(scan_pcap(), [SW])

    assert run.metadata.commit == "fake-commit"
    assert datetime.strptime(run.metadata.created_at, "%Y-%m-%dT%H:%M:%SZ")   # đúng định dạng


def test_read_git_commit_returns_none_outside_a_repo(tmp_path, monkeypatch) -> None:
    # Đặt "trần" để git không leo lên một repo cha nào đó của thư mục tạm.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))

    assert read_git_commit(repo_dir=tmp_path) is None


def test_read_git_commit_of_this_project_is_sha_or_none() -> None:
    commit = read_git_commit()

    assert commit is None or len(commit.removesuffix("+dirty")) in (40, 64)


def test_empty_or_duplicate_configs_are_rejected() -> None:
    other_sw = DetectorConfig(Algorithm.SW, threshold=5, window_ns=1_000_000_000)

    with pytest.raises(ConfigError, match="ít nhất một cấu hình"):
        analyze_pcap(scan_pcap(), [], now=NOW, commit="abc")
    with pytest.raises(ConfigError, match="không trùng"):
        analyze_pcap(scan_pcap(), [SW, other_sw], now=NOW, commit="abc")


def test_naive_now_is_rejected() -> None:
    with pytest.raises(InputError, match="múi giờ"):
        analyze_pcap(scan_pcap(), [SW], now=datetime(2026, 10, 21, 12, 0, 0), commit="abc")


class _NoOffset(tzinfo):
    """Múi giờ "rỗng": có đối tượng tzinfo nhưng ``utcoffset()`` trả ``None`` (không biết độ lệch)."""

    def utcoffset(self, dt):
        return None


def test_now_with_unknown_utcoffset_is_rejected() -> None:
    # ``tzinfo`` không phải None nhưng độ lệch không xác định -> vẫn là giờ máy, phải bị từ chối.
    now = datetime(2026, 10, 21, 12, 0, 0, tzinfo=_NoOffset())

    with pytest.raises(InputError, match="múi giờ"):
        analyze_pcap(scan_pcap(), [SW], now=now, commit="abc")


def test_created_at_is_converted_to_utc() -> None:
    # 19:00 ở múi giờ +07:00 là 12:00 UTC; hậu tố "Z" chỉ đúng khi đã đổi sang UTC.
    local = datetime(2026, 10, 21, 19, 0, 0, tzinfo=timezone(timedelta(hours=7)))

    assert analyze_pcap(scan_pcap(), [SW], now=local, commit="abc").metadata.created_at == "2026-10-21T12:00:00Z"
