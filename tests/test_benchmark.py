"""Kiểm tra script benchmark ``experiments/benchmark.py``.

Mọi PCAP ở đây là dữ liệu TỔNG HỢP nhỏ (do ``generate_synthetic_pcap`` tạo), KHÔNG phải
PCAP lab hay PCAP công khai. Kết quả ghi vào ``tmp_path``, không đụng ``experiments/results``.
Test không kiểm tra giá trị thời gian cụ thể (phụ thuộc máy), chỉ kiểm tra cấu trúc, công
thức thống kê (tính tay) và các ràng buộc "cùng công việc".
"""

import csv
import dataclasses
import gc
import hashlib
import importlib.util
import io
import itertools
import json
from pathlib import Path
import struct
import sys
import types

import pytest

from portscan_lab.models import Algorithm, ConfigError, DetectorConfig, InputError, ResponseKind, TrialOutcome
from portscan_lab.normalize import normalize_events
from portscan_lab.pcap import read_pcap

_BENCHMARK_PATH = Path(__file__).resolve().parents[1] / "experiments" / "benchmark.py"
_spec = importlib.util.spec_from_file_location("benchmark_under_test", _BENCHMARK_PATH)
benchmark = importlib.util.module_from_spec(_spec)
sys.modules["benchmark_under_test"] = benchmark  # dataclass cần module có trong sys.modules
# Nạp theo đường dẫn mà không để Python ghi ``experiments/__pycache__/benchmark.*.pyc`` (rồi khôi phục cờ).
_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    _spec.loader.exec_module(benchmark)
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode


@pytest.fixture(autouse=True)
def no_bytecode_in_child_processes(monkeypatch) -> None:
    """Không cho tiến trình con của benchmark (đo bộ nhớ) ghi ``experiments/__pycache__``.

    ``measure_peak_memory`` chạy ``sys.executable`` KHÔNG kèm ``-B``; nếu môi trường chưa đặt
    ``PYTHONDONTWRITEBYTECODE`` thì tiến trình con để lại tệp ``.pyc`` trong thư mục nguồn.
    Biến môi trường được đặt tạm cho mỗi test và tự khôi phục; hành vi benchmark không đổi.
    """
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


# --------------------------------------------------------------------------
# Thống kê và throughput (kỳ vọng tính tay)
# --------------------------------------------------------------------------
def test_statistics_odd_length_by_hand() -> None:
    # Dãy đã sắp: 10, 20, 30, 40, 50 (n=5). Vị trí phân vị inclusive = (n-1)*p = 4p:
    # Q1 ở vị trí 1 -> 20; median ở vị trí 2 -> 30; Q3 ở vị trí 3 -> 40. IQR = 40 - 20 = 20.
    stats = benchmark.compute_statistics([50, 10, 30, 20, 40])  # cố ý không sắp sẵn
    assert (stats.count, stats.median_ns, stats.q1_ns, stats.q3_ns, stats.iqr_ns) == (5, 30, 20, 40, 20)
    assert (stats.min_ns, stats.max_ns) == (10, 50)


def test_statistics_even_length_interpolates() -> None:
    # Dãy 1, 2, 3, 4 (n=4): vị trí Q1 = 3*0.25 = 0.75 -> 1 + 0.75*(2-1) = 1.75;
    # median = (2+3)/2 = 2.5; vị trí Q3 = 3*0.75 = 2.25 -> 3 + 0.25*(4-3) = 3.25. IQR = 1.5.
    stats = benchmark.compute_statistics([4, 1, 3, 2])
    assert (stats.median_ns, stats.q1_ns, stats.q3_ns, stats.iqr_ns) == (2.5, 1.75, 3.25, 1.5)
    assert (stats.min_ns, stats.max_ns) == (1, 4)


def test_statistics_skewed_series_median_is_not_mean() -> None:
    # Dãy lệch 1, 2, 100 (n=3): median = 2 (trung bình sẽ là 34,33...).
    # Q1 ở vị trí 0,5 -> 1 + 0,5*(2-1) = 1,5; Q3 ở vị trí 1,5 -> 2 + 0,5*(100-2) = 51; IQR = 49,5.
    stats = benchmark.compute_statistics([100, 1, 2])
    assert (stats.median_ns, stats.q1_ns, stats.q3_ns, stats.iqr_ns) == (2, 1.5, 51, 49.5)


def test_statistics_single_value_has_zero_iqr() -> None:
    stats = benchmark.compute_statistics([7])
    assert (stats.count, stats.median_ns, stats.q1_ns, stats.q3_ns, stats.iqr_ns) == (1, 7, 7, 7, 0)
    assert (stats.min_ns, stats.max_ns) == (7, 7)


def test_statistics_empty_series_is_vietnamese_error() -> None:
    with pytest.raises(benchmark.BenchmarkError, match="dãy rỗng"):
        benchmark.compute_statistics([])


def test_throughput_by_hand() -> None:
    # 1000 gói, 2 MiB (2_097_152 byte), median 0,5 s = 500_000_000 ns:
    # gói/giây = 1000 / 0,5 = 2000; MiB/giây = 2 / 0,5 = 4.
    per_second, mib_per_second = benchmark.compute_throughput(1000, 2 * 1024 * 1024, 500_000_000)
    assert per_second == pytest.approx(2000)
    assert mib_per_second == pytest.approx(4)
    # Median 0 hoặc đầu vào rỗng: không chia cho 0, không bịa số.
    assert benchmark.compute_throughput(1000, 10, 0) == (None, None)
    assert benchmark.compute_throughput(0, 0, 100) == (None, None)


# --------------------------------------------------------------------------
# PCAP tổng hợp
# --------------------------------------------------------------------------
def test_synthetic_pcap_is_deterministic_and_seed_dependent() -> None:
    first = benchmark.generate_synthetic_pcap(300, seed=5)
    assert first == benchmark.generate_synthetic_pcap(300, seed=5)   # cùng seed -> cùng byte
    assert first != benchmark.generate_synthetic_pcap(300, seed=6)   # khác seed -> khác byte


@pytest.mark.parametrize("packet_count", [1, 2, 7, 200, 1500])
def test_synthetic_pcap_has_exact_packet_count(packet_count: int) -> None:
    summary, _, _ = read_pcap(benchmark.generate_synthetic_pcap(packet_count, seed=3))
    assert summary.packet_count == packet_count
    assert dict(summary.skipped) == {}  # mọi gói đều là TCP SYN/SYN-ACK/RST-ACK hợp lệ


def test_synthetic_pcap_has_syn_replies_and_retransmits() -> None:
    summary, attempts, responses = read_pcap(benchmark.generate_synthetic_pcap(2000, seed=1))
    assert len(attempts) + len(responses) == summary.packet_count == 2000
    assert attempts and {r.kind for r in responses} == {ResponseKind.SYN_ACK, ResponseKind.RST_ACK}
    normalization = normalize_events(attempts, responses, capture_end_ns=summary.end_ns)
    assert normalization.duplicate_attempts > 0                    # có SYN lặp bị loại
    assert len(normalization.attempts) == len(attempts) - normalization.duplicate_attempts
    # Có cặp quét: một nguồn chạm nhiều cổng đích khác nhau; cặp bình thường chỉ vài cổng.
    ports: dict = {}
    for attempt in normalization.attempts:
        ports.setdefault(attempt.pair, set()).add(attempt.dst_port)
    assert max(len(p) for p in ports.values()) >= 20
    assert min(len(p) for p in ports.values()) <= 3


@pytest.mark.parametrize("bad", [0, -5])
def test_synthetic_pcap_rejects_bad_size(bad: int) -> None:
    with pytest.raises(ConfigError, match="phải là số nguyên >= 1"):
        benchmark.generate_synthetic_pcap(bad, seed=1)


# --------------------------------------------------------------------------
# Cấu hình sai
# --------------------------------------------------------------------------
@pytest.mark.parametrize("kwargs, message", [
    ({"measured_runs": 0}, "measured_runs phải >= 1"),
    ({"warmup_runs": -1}, "warmup_runs phải >= 0"),
    ({"synthetic_packet_counts": (100, 0)}, "Kích thước PCAP tổng hợp"),
    ({"synthetic_packet_counts": ()}, "Cần ít nhất một đầu vào"),
    ({"detector_configs": ()}, "ít nhất một cấu hình detector"),
    ({"memory_timeout_s": 0}, "memory_timeout_s phải > 0"),
    ({"run_id": "../escape"}, "run_id chỉ được gồm"),
    ({"run_id": ""}, "run_id chỉ được gồm"),
    # run_id chỉ gồm dấu chấm: thư mục kết quả sẽ trỏ lên/ngay thư mục cha.
    ({"run_id": "."}, "chỉ gồm dấu chấm"),
    ({"run_id": ".."}, "chỉ gồm dấu chấm"),
    ({"run_id": "..."}, "chỉ gồm dấu chấm"),
])
def test_invalid_config_is_vietnamese_config_error(kwargs, message) -> None:
    with pytest.raises(ConfigError, match=message):
        benchmark.BenchmarkConfig(**kwargs)


@pytest.mark.parametrize("run_id", [
    "NUL", "nul", "Con", "PRN", "aux", "COM1", "com9", "LPT1", "lpt9",
    "NUL.txt", "con.tar.gz",   # Windows coi tên thiết bị + đuôi vẫn là thiết bị
    # Chữ số mũ: PureWindowsPath("COM\u00b9").is_reserved() là True (Python 3.12) và isalnum() cũng True.
    "COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "lpt\u00b2", "LPT\u00b3", "com\u00b9.txt",
])
def test_windows_device_names_are_rejected_as_run_id(run_id: str) -> None:
    with pytest.raises(ConfigError, match="tên thiết bị của Windows"):
        benchmark.BenchmarkConfig(run_id=run_id)


@pytest.mark.parametrize("run_id", ["COM10", "LPT0", "COM0", "console", "NULL", "run.1", "a..b", "chay_thu-2"])
def test_similar_but_legal_run_ids_are_accepted(run_id: str) -> None:
    # COM0/LPT0/COM10 không phải tên thiết bị đã dành riêng ở đây; NULL, console là tên thường.
    assert benchmark.BenchmarkConfig(run_id=run_id).run_id == run_id


def test_missing_pcap_path_is_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="Không tìm thấy tệp PCAP"):
        benchmark.BenchmarkConfig(public_pcaps=(tmp_path / "khong_co.pcap",))


def test_duplicate_detector_algorithm_rejected() -> None:
    sw = DetectorConfig(Algorithm.SW, threshold=8, window_ns=10_000_000_000)
    with pytest.raises(ConfigError, match="mỗi thuật toán chỉ một cấu hình"):
        benchmark.BenchmarkConfig(detector_configs=(sw, sw))


# --------------------------------------------------------------------------
# Chạy toàn bộ với dữ liệu nhỏ
# --------------------------------------------------------------------------
def small_config(tmp_path: Path, **overrides) -> "benchmark.BenchmarkConfig":
    """Cấu hình nhỏ: một PCAP tổng hợp ~200 gói, 1 warm-up + 3 lần đo, ghi vào tmp_path."""
    values = dict(
        synthetic_packet_counts=(200,), warmup_runs=1, measured_runs=3, seed=11,
        results_root=tmp_path / "results", tmp_dir=tmp_path / "tmp", run_id="chay_thu",
        measure_memory=False,
    )
    values.update(overrides)
    return benchmark.BenchmarkConfig(**values)


def read_rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_full_run_writes_expected_files_and_rows(tmp_path: Path) -> None:
    config = small_config(tmp_path)
    result = benchmark.run_benchmark(config)
    run_dir = tmp_path / "results" / "chay_thu"
    assert result.run_dir == run_dir
    assert sorted(p.name for p in run_dir.iterdir()) == ["metadata.json", "raw_runs.csv", "summary.csv"]

    # 7 công đoạn (read_parse, normalize, detect_sw, detect_cusum, detect_trw, detect_total,
    # end_to_end) x 1 đầu vào x (1 warm-up + 3 lần đo) = 7 x 4 = 28 dòng thô; 7 dòng tóm tắt.
    stages = ["read_parse", "normalize", "detect_sw", "detect_cusum", "detect_trw", "detect_total", "end_to_end"]
    assert list(benchmark.stage_names(config.detector_configs)) == stages
    raw = read_rows(run_dir / "raw_runs.csv")
    summary = read_rows(run_dir / "summary.csv")
    assert len(raw) == 1 * 7 * (1 + 3) == 28
    assert len(summary) == 1 * 7 == 7
    assert sum(1 for row in raw if row["is_warmup"] == "1") == 7           # mỗi công đoạn 1 warm-up
    assert sum(1 for row in raw if row["is_warmup"] == "0") == 21          # mỗi công đoạn 3 lần đo
    assert [row["stage"] for row in summary] == stages
    assert [int(row["sequence"]) for row in raw] == list(range(28))        # thứ tự đo liên tục

    for column in benchmark.RAW_COLUMNS:
        assert column in raw[0]
    for column in benchmark.SUMMARY_COLUMNS:
        assert column in summary[0]
    assert all(int(row["elapsed_ns"]) > 0 for row in raw)
    assert all(row["result_digest"] for row in raw)
    assert {row["measured_runs"] for row in summary} == {"3"}
    # Thống kê của dòng tóm tắt phải khớp với 3 lần đo (không tính warm-up) trong file thô.
    for row in summary:
        timings = [int(r["elapsed_ns"]) for r in raw if r["stage"] == row["stage"] and r["is_warmup"] == "0"]
        stats = benchmark.compute_statistics(timings)
        assert float(row["median_ns"]) == stats.median_ns
        assert int(row["min_ns"]) == min(timings) and int(row["max_ns"]) == max(timings)
        # Throughput tính TRÊN MEDIAN (không phải min/mean): gói/giây = số gói / (median_ns / 1e9);
        # MiB/giây = (byte / 2**20) / (median_ns / 1e9). Số gói = 200, byte lấy từ chính dòng CSV.
        seconds = float(row["median_ns"]) / 1e9
        assert int(row["packet_count"]) == 200
        assert float(row["packets_per_second"]) == pytest.approx(200 / seconds, rel=1e-9)
        assert float(row["mib_per_second"]) == pytest.approx(int(row["pcap_bytes"]) / 2**20 / seconds, rel=1e-9)
        if float(row["median_ns"]) != int(row["min_ns"]):   # median khác min thì không được tính theo min
            assert float(row["packets_per_second"]) != pytest.approx(200 / (int(row["min_ns"]) / 1e9), rel=1e-9)
    # Chứng cứ cùng công việc: mỗi dòng thô kèm số attempt/trial của chính đầu vào.
    summary_200, attempts_200, responses_200 = read_pcap(benchmark.generate_synthetic_pcap(200, 11))
    expected = normalize_events(attempts_200, responses_200, capture_end_ns=summary_200.end_ns,
                                response_timeout_ns=3_000_000_000)  # timeout TRW mặc định = 3 s
    assert {row["attempts_after_dedup"] for row in raw} == {str(len(expected.attempts))}
    assert {row["trial_count"] for row in raw} == {str(len(expected.trials))}
    # Các thư mục/tệp tạm đã được dọn.
    assert not (tmp_path / "tmp").exists() or not any((tmp_path / "tmp").iterdir())


def test_summary_statistics_and_throughput_use_median_with_fake_clock(tmp_path: Path, monkeypatch) -> None:
    # Đồng hồ giả, xác định: mỗi công đoạn có đúng 3 lần đo (0 warm-up) với 4 ms, 1 ms, 2 ms.
    # Dãy sắp: 1, 2, 4 ms. median = 2 ms; Q1 ở vị trí 0,5 -> 1 + 0,5*(2-1) = 1,5 ms;
    # Q3 ở vị trí 1,5 -> 2 + 0,5*(4-2) = 3 ms; IQR = 1,5 ms; min = 1 ms; max = 4 ms.
    # Throughput trên MEDIAN: 200 gói / 0,002 s = 100_000 gói/giây (nếu nhầm sang min 1 ms sẽ ra 200_000).
    ticks = itertools.cycle([4_000_000, 1_000_000, 2_000_000])
    monkeypatch.setattr(benchmark, "_time_call", lambda function: (next(ticks), function()))
    config = small_config(tmp_path, warmup_runs=0, measured_runs=3)
    result = benchmark.run_benchmark(config)
    for row in result.summary_rows:
        assert (row["median_ns"], row["q1_ns"], row["q3_ns"], row["iqr_ns"]) == (2_000_000, 1_500_000, 3_000_000,
                                                                              1_500_000)
        assert (row["min_ns"], row["max_ns"]) == (1_000_000, 4_000_000)
        assert row["packets_per_second"] == pytest.approx(100_000)
        assert row["mib_per_second"] == pytest.approx(row["pcap_bytes"] / 2**20 / 0.002)
    on_disk = read_rows(tmp_path / "results" / "chay_thu" / "summary.csv")
    assert all(float(row["packets_per_second"]) == pytest.approx(100_000) for row in on_disk)


def test_metadata_fields_and_hash_match(tmp_path: Path) -> None:
    config = small_config(tmp_path)
    metadata = benchmark.run_benchmark(config).metadata
    on_disk = json.loads((tmp_path / "results" / "chay_thu" / "metadata.json").read_text(encoding="utf-8"))
    assert on_disk == json.loads(json.dumps(metadata))  # tệp ghi đúng bằng dữ liệu trả về

    for key in ("benchmark_schema_version", "run_id", "started_at_utc", "finished_at_utc", "config",
                "inputs", "git", "system", "timing", "platform_note", "memory_scope", "data_note"):
        assert key in on_disk
    assert on_disk["run_id"] == "chay_thu"
    assert on_disk["timing"]["clock"] == "time.perf_counter_ns"
    assert "gc.disable" in on_disk["timing"]["gc_policy"]
    assert on_disk["timing"]["measurement_order"]["stages"] == on_disk["timing"]["stages"]
    # Phạm vi thời gian đo: không gồm đọc tệp từ đĩa (tệp đọc vào bộ nhớ một lần, ngoài vùng đo).
    assert "KHÔNG gồm việc đọc tệp PCAP từ đĩa" in on_disk["timing"]["scope_note"]
    assert "bộ nhớ" in on_disk["timing"]["scope_note"] and "read_parse" in on_disk["timing"]["scope_note"]
    assert "minh họa, chưa tune" in on_disk["config"]["detector_params_note"]
    assert [c["algorithm_id"] for c in on_disk["config"]["detector_configs"]] == ["SW", "CUSUM", "TRW"]  # đúng thứ tự cấu hình mặc định
    for key in ("os", "python_version", "cpu_logical_cores", "portscan_lab_version", "machine"):
        assert key in on_disk["system"]
    assert on_disk["system"]["python_version"] and on_disk["system"]["portscan_lab_version"] == "0.1.0"
    assert set(on_disk["git"]) == {"commit", "working_tree_dirty", "note"}

    (entry,) = on_disk["inputs"]
    pcap = benchmark.generate_synthetic_pcap(200, 11)   # tạo lại cùng seed -> cùng byte
    assert entry["source"] == "synthetic" and entry["relative_path"] is None
    assert entry["sha256"] == hashlib.sha256(pcap).hexdigest()
    assert entry["bytes"] == len(pcap) and entry["packet_count"] == 200
    assert entry["generator"]["seed"] == 11 and "TỔNG HỢP" in entry["generator"]["note"]


def test_public_input_is_labeled_and_hashed(tmp_path: Path) -> None:
    pcap_path = tmp_path / "mau.pcap"
    pcap_path.write_bytes(benchmark.generate_synthetic_pcap(120, 2))
    config = small_config(tmp_path, synthetic_packet_counts=(), public_pcaps=(pcap_path,), measured_runs=1,
                          warmup_runs=0)
    result = benchmark.run_benchmark(config)
    (entry,) = result.metadata["inputs"]
    assert entry["source"] == "public" and entry["input_id"] == "public__mau.pcap"
    assert entry["sha256"] == hashlib.sha256(pcap_path.read_bytes()).hexdigest()
    assert entry["relative_path"].endswith("mau.pcap")
    assert len(result.raw_rows) == 7 * 1                    # 0 warm-up + 1 lần đo, 7 công đoạn
    assert pcap_path.exists()                               # tệp có sẵn không bị xóa


@pytest.mark.parametrize("system, expected", [
    ("Windows", "số đo sơ bộ, không phải benchmark cuối"),
    ("Darwin", "số đo sơ bộ, không phải benchmark cuối"),
    ("Linux", "cần xác minh máy, CPU governor và tải nền"),
])
def test_platform_note_follows_operating_system(tmp_path: Path, monkeypatch, system, expected) -> None:
    monkeypatch.setattr(benchmark.platform, "system", lambda: system)
    config = small_config(tmp_path, synthetic_packet_counts=(60,), measured_runs=1, warmup_runs=0)
    note = benchmark.run_benchmark(config).metadata["platform_note"]
    assert expected in note
    assert ("không phải benchmark cuối" in note) == (system != "Linux")
    assert benchmark.platform_note_for(system) == note


def test_existing_result_directory_is_not_overwritten(tmp_path: Path) -> None:
    config = small_config(tmp_path, synthetic_packet_counts=(60,), measured_runs=1, warmup_runs=0)
    benchmark.run_benchmark(config)
    run_dir = tmp_path / "results" / "chay_thu"
    before = {p.name: p.read_bytes() for p in run_dir.iterdir()}
    with pytest.raises(ConfigError, match="đã tồn tại, không ghi đè"):
        benchmark.run_benchmark(config)
    assert {p.name: p.read_bytes() for p in run_dir.iterdir()} == before


def test_default_results_dir_is_outside_gitignore_and_tmp_is_ignored() -> None:
    config = benchmark.BenchmarkConfig()
    assert config.results_root.parts[-3:] == ("experiments", "results", "benchmark")
    assert config.tmp_dir.parts[-2:] == ("experiments", ".tmp")
    assert (config.synthetic_packet_counts, config.warmup_runs, config.measured_runs) == (
        (1_000, 10_000, 100_000), 1, 5)


# --------------------------------------------------------------------------
# "Cùng một công việc"
# --------------------------------------------------------------------------
def test_ensure_same_work_detects_difference() -> None:
    same = {"digest": "aaaa", "pairs": {"SW": 3}}
    benchmark._ensure_same_work("x", "detect_sw", same, dict(same), "lần chạy #1")  # không lỗi
    with pytest.raises(benchmark.BenchmarkError, match="khác nhau giữa các lần chạy"):
        benchmark._ensure_same_work("x", "detect_sw", same, {"digest": "bbbb", "pairs": {"SW": 3}}, "lần chạy #1")


def test_run_fails_when_detector_result_changes_between_runs(tmp_path: Path, monkeypatch) -> None:
    real = benchmark.detect_sw
    calls = {"n": 0}

    def flaky(attempts, config):
        """Giả lập detector không ổn định: từ lần gọi thứ hai bỏ bớt một cặp kết quả."""
        calls["n"] += 1
        results = real(attempts, config)
        return results if calls["n"] == 1 else results[:-1]

    monkeypatch.setattr(benchmark, "detect_sw", flaky)
    config = small_config(tmp_path, measured_runs=2)
    with pytest.raises(benchmark.BenchmarkError, match="detect_sw.*khác nhau giữa các lần chạy"):
        benchmark.run_benchmark(config)
    assert not (tmp_path / "results" / "chay_thu").exists()   # lỗi thì không ghi kết quả dở dang


def consistent_fingerprints() -> dict:
    """Bộ dấu vân tay GIẢ nhưng nhất quán giữa các công đoạn (mỗi số đếm một giá trị riêng)."""
    normalize_fp = {"attempts_after_dedup": 5, "trial_count": 4, "duplicate_attempts": 1,
                    "unmatched_responses": 2, "digest": "n"}
    results_fp = {"algo_digests": {"CUSUM": "c", "SW": "s", "TRW": "t"}, "digest": "total"}
    # Số thô: 6 attempt = 5 giữ lại + 1 lặp; 3 phản hồi (read_parse đếm) cùng gói tổng 9.
    raw_fp = {"packet_count": 9, "raw_attempts": 6, "raw_responses": 3}
    return {
        "read_parse": {**raw_fp, "digest": "p"},
        # end_to_end: "digest" là digest detector (ghi đè), "normalize_digest" giữ digest chuẩn hóa.
        "normalize": normalize_fp,
        "end_to_end": {**normalize_fp, **results_fp, **raw_fp, "normalize_digest": normalize_fp["digest"]},
        "detect_sw": {"algo_digests": {"SW": "s"}}, "detect_cusum": {"algo_digests": {"CUSUM": "c"}},
        "detect_trw": {"algo_digests": {"TRW": "t"}},
        "detect_total": {"digest": "total"},
    }


def test_cross_stage_check_accepts_consistent_stages() -> None:
    benchmark._verify_cross_stage("x", benchmark.default_detector_configs(), consistent_fingerprints())


@pytest.mark.parametrize("algo", ["SW", "CUSUM", "TRW"])
def test_cross_stage_check_detects_detector_digest_mismatch(algo: str) -> None:
    fingerprints = consistent_fingerprints()
    fingerprints[f"detect_{algo.lower()}"] = {"algo_digests": {algo: "khac"}}
    with pytest.raises(benchmark.BenchmarkError, match=f"detect_{algo.lower()}"):
        benchmark._verify_cross_stage("x", benchmark.default_detector_configs(), fingerprints)


def test_cross_stage_check_detects_detect_total_mismatch() -> None:
    fingerprints = consistent_fingerprints()
    fingerprints["detect_total"] = {"digest": "khac"}
    with pytest.raises(benchmark.BenchmarkError, match="detect_total"):
        benchmark._verify_cross_stage("x", benchmark.default_detector_configs(), fingerprints)


@pytest.mark.parametrize("stage", ["end_to_end", "normalize"])
@pytest.mark.parametrize("key", ["attempts_after_dedup", "trial_count", "duplicate_attempts", "unmatched_responses"])
def test_cross_stage_check_detects_each_normalization_count_mismatch(stage: str, key: str) -> None:
    # Làm lệch ĐÚNG MỘT số đếm (+1) ở một phía: phải báo lỗi và nêu đúng tên số đếm đó.
    fingerprints = consistent_fingerprints()
    fingerprints[stage][key] += 1
    with pytest.raises(benchmark.BenchmarkError, match=f"end_to_end và normalize khác nhau ở {key}"):
        benchmark._verify_cross_stage("x", benchmark.default_detector_configs(), fingerprints)


@pytest.mark.parametrize("stage", ["end_to_end", "normalize"])
def test_cross_stage_check_detects_normalize_digest_mismatch_when_counts_equal(stage: str) -> None:
    # Bốn số đếm chuẩn hóa GIỐNG HỆT nhau, chỉ digest chuẩn hóa (outcome/thứ tự packet_index) khác
    # ở một phía -> phải báo lỗi. Trước khi sửa, "digest" của detector ghi đè digest chuẩn hóa nên
    # chỗ hở này không bị phát hiện.
    fingerprints = consistent_fingerprints()
    key = "normalize_digest" if stage == "end_to_end" else "digest"
    fingerprints[stage][key] = "khac"
    with pytest.raises(benchmark.BenchmarkError, match="normalize và end_to_end khác nhau ở digest chuẩn hóa"):
        benchmark._verify_cross_stage("x", benchmark.default_detector_configs(), fingerprints)


def test_end_to_end_fingerprint_keeps_detector_digest_and_normalize_digest_separate() -> None:
    # "digest" của end_to_end vẫn là digest kết quả detector (detect_total và cột result_digest dựa vào
    # đó); digest chuẩn hóa nằm riêng ở "normalize_digest" và bằng digest của công đoạn normalize.
    data = benchmark.generate_synthetic_pcap(300, seed=4)
    runners, _, _ = benchmark._build_stage_runners(data, benchmark.default_detector_configs())
    e2e = runners["end_to_end"][1](runners["end_to_end"][0]())
    norm = runners["normalize"][1](runners["normalize"][0]())
    total = runners["detect_total"][1](runners["detect_total"][0]())
    assert e2e["normalize_digest"] == norm["digest"]
    assert e2e["digest"] == total["digest"] and e2e["digest"] != norm["digest"]


def silent_syn_then_late_answered_syn_pcap() -> bytes:
    """PCAP tay 3 gói để timeout 3 s và 5 s cho outcome KHÁC NHAU nhưng số đếm GIỐNG NHAU.

    * Gói 0 (t0): SYN A (cổng 1000), KHÔNG có phản hồi.
    * Gói 1 (t0 + 4 s): SYN B (cổng 1001); gói 2 (t0 + 4 s + 1 ms): SYN-ACK của B.
      Hết capture = t0 + 4,001 s.
    Tính tay outcome của A: hạn = t0 + timeout.
      - timeout 3 s: hạn t0 + 3 s <= t0 + 4,001 s  -> TIMEOUT;
      - timeout 5 s: hạn t0 + 5 s  >  t0 + 4,001 s -> CENSORED.
    B có phản hồi nên luôn SUCCESS. Cả hai trường hợp đều có 2 attempt, 2 trial, 0 lặp, 0 phản hồi
    không ghép được -> chỉ outcome (và digest chuẩn hóa) khác nhau.
    """
    src, dst = benchmark._ip(192, 0, 2, 1), benchmark._ip(198, 51, 100, 10)
    syn_a = benchmark._tcp_frame(src, dst, 40000, 1000, 111, 0, benchmark._FLAG_SYN)
    syn_b = benchmark._tcp_frame(src, dst, 40001, 1001, 222, 0, benchmark._FLAG_SYN)
    reply_b = benchmark._tcp_frame(dst, src, 1001, 40001, 333, 223, benchmark._FLAG_SYN_ACK)
    t0_us = benchmark._BASE_TIME_NS // 1000
    records = [(t0_us, syn_a), (t0_us + 4_000_000, syn_b), (t0_us + 4_001_000, reply_b)]
    out = bytearray(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1))
    for micros, frame in records:
        out += struct.pack("<IIII", micros // 1_000_000, micros % 1_000_000, len(frame), len(frame))
        out += frame
    return bytes(out)


def test_hand_made_pcap_has_different_outcomes_but_equal_counts_for_3s_and_5s_timeout() -> None:
    # Kiểm tra chính PCAP tay ở trên đúng như comment tính tay (điều kiện của test tích hợp bên dưới).
    summary, attempts, responses = read_pcap(silent_syn_then_late_answered_syn_pcap())
    assert summary.packet_count == 3 and len(attempts) == 2 and len(responses) == 1
    by_timeout = {seconds: normalize_events(attempts, responses, capture_end_ns=summary.end_ns,
                                            response_timeout_ns=seconds * 1_000_000_000)
                  for seconds in (3, 5)}
    counts = {s: (len(r.attempts), len(r.trials), r.duplicate_attempts, r.unmatched_responses)
              for s, r in by_timeout.items()}
    assert counts[3] == counts[5] == (2, 2, 0, 0)
    assert [t.outcome for t in by_timeout[3].trials] == [TrialOutcome.TIMEOUT, TrialOutcome.SUCCESS]
    assert [t.outcome for t in by_timeout[5].trials] == [TrialOutcome.CENSORED, TrialOutcome.SUCCESS]


def test_hand_made_pcap_runs_when_all_stages_use_the_same_timeout(tmp_path: Path) -> None:
    # Đối chứng: không phá gì thì benchmark chạy bình thường trên PCAP tay (guard không báo sai).
    pcap_path = tmp_path / "tay.pcap"
    pcap_path.write_bytes(silent_syn_then_late_answered_syn_pcap())
    config = small_config(tmp_path, synthetic_packet_counts=(), public_pcaps=(pcap_path,), warmup_runs=0,
                          measured_runs=2)
    result = benchmark.run_benchmark(config)
    assert result.metadata["inputs"][0]["work"]["trial_count"] == 2


def test_run_fails_when_normalize_stage_uses_a_different_timeout(tmp_path: Path, monkeypatch) -> None:
    # Giả lập lỗi "runner normalize quên truyền response_timeout_ns" (rơi về mặc định 5 s thay vì 3 s của
    # TRW): từ lần gọi thứ hai trở đi ``normalize_events`` bị ép timeout 5 s. Lần gọi đầu là bước chuẩn bị
    # đầu vào (đúng 3 s). Số đếm giữ nguyên (2/2/0/0) nên chỉ digest chuẩn hóa phát hiện được.
    real = benchmark.normalize_events
    calls = {"n": 0}

    def wrong_timeout(attempts, responses, **kwargs):
        calls["n"] += 1
        if calls["n"] >= 2:
            kwargs["response_timeout_ns"] = 5 * 1_000_000_000
        return real(attempts, responses, **kwargs)

    monkeypatch.setattr(benchmark, "normalize_events", wrong_timeout)
    pcap_path = tmp_path / "tay.pcap"
    pcap_path.write_bytes(silent_syn_then_late_answered_syn_pcap())
    config = small_config(tmp_path, synthetic_packet_counts=(), public_pcaps=(pcap_path,), warmup_runs=0,
                          measured_runs=2)
    with pytest.raises(benchmark.BenchmarkError, match="normalize và end_to_end khác nhau ở digest chuẩn hóa"):
        benchmark.run_benchmark(config)
    assert calls["n"] >= 2                                     # runner normalize thật sự đã chạy
    assert not (tmp_path / "results" / "chay_thu").exists()   # lỗi thì không ghi kết quả dở dang


@pytest.mark.parametrize("stage", ["end_to_end", "read_parse"])
@pytest.mark.parametrize("key", ["packet_count", "raw_attempts", "raw_responses"])
def test_cross_stage_check_detects_read_parse_vs_end_to_end_mismatch(stage: str, key: str) -> None:
    fingerprints = consistent_fingerprints()
    fingerprints[stage][key] += 1
    with pytest.raises(benchmark.BenchmarkError, match=f"read_parse và end_to_end khác nhau ở {key}"):
        benchmark._verify_cross_stage("x", benchmark.default_detector_configs(), fingerprints)


def test_end_to_end_fingerprint_raw_counts_equal_read_parse_counts() -> None:
    # Trên PCAP thật, số thô tính ngược từ kết quả chuẩn hóa phải bằng số đếm của read_pcap.
    data = benchmark.generate_synthetic_pcap(400, seed=8)
    runners, _, _ = benchmark._build_stage_runners(data, benchmark.default_detector_configs())
    run, fingerprint_of = runners["end_to_end"]
    e2e = fingerprint_of(run())
    parse_run, parse_fingerprint_of = runners["read_parse"]
    parse = parse_fingerprint_of(parse_run())
    for key in ("packet_count", "raw_attempts", "raw_responses"):
        assert e2e[key] == parse[key]
    assert parse["packet_count"] == 400


def test_end_to_end_fingerprint_counts_unmatched_responses_and_duplicates() -> None:
    # Bỏ bớt attempt để có phản hồi không ghép được; số thô tính ngược vẫn phải khớp read_pcap:
    # raw_attempts = attempt giữ lại + bản lặp; raw_responses = phản hồi đã ghép + chưa ghép.
    summary, attempts, responses = read_pcap(benchmark.generate_synthetic_pcap(600, seed=9))
    kept = list(attempts)[: len(attempts) // 2]
    normalization = normalize_events(kept, responses, capture_end_ns=summary.end_ns)
    assert normalization.unmatched_responses > 0 and normalization.duplicate_attempts > 0   # điều kiện của ca này
    run = types.SimpleNamespace(normalization=normalization, results={}, summary=summary)
    fingerprint = benchmark._fp_end_to_end(run)
    assert fingerprint["raw_attempts"] == len(kept)
    assert fingerprint["raw_responses"] == len(responses)
    assert fingerprint["packet_count"] == summary.packet_count == 600


@pytest.mark.parametrize("field", ["packet_count", "raw_attempts", "raw_responses"])
def test_run_fails_when_read_parse_disagrees_with_end_to_end(tmp_path: Path, monkeypatch, field: str) -> None:
    real = benchmark.read_pcap
    calls = {"n": 0}

    def skewed(data):
        """Từ lần gọi thứ hai (công đoạn read_parse) luôn báo lệch một số đếm, nhất quán giữa các lần."""
        calls["n"] += 1
        summary, attempts, responses = real(data)
        if calls["n"] == 1:                      # lần chuẩn bị đầu vào: giữ nguyên
            return summary, attempts, responses
        if field == "packet_count":
            summary = dataclasses.replace(summary, packet_count=summary.packet_count + 1)
        elif field == "raw_attempts":
            attempts = attempts[:-1]
        else:
            responses = responses[:-1]
        return summary, attempts, responses

    monkeypatch.setattr(benchmark, "read_pcap", skewed)
    with pytest.raises(benchmark.BenchmarkError, match=f"read_parse và end_to_end khác nhau ở {field}"):
        benchmark.run_benchmark(small_config(tmp_path, measured_runs=2))
    assert not (tmp_path / "results" / "chay_thu").exists()


def test_run_fails_when_detector_output_differs_but_counts_are_equal(tmp_path: Path, monkeypatch) -> None:
    # Detector giả: từ lần gọi thứ hai đổi max_score của một cặp. Số cặp và số cặp có cảnh báo
    # GIỮ NGUYÊN, chỉ digest nội dung thay đổi -> chỉ digest mới phát hiện được.
    real = benchmark.detect_cusum
    calls = {"n": 0}

    def drifting(attempts, config):
        calls["n"] += 1
        results = real(attempts, config)
        if calls["n"] == 1:
            return results
        changed = dataclasses.replace(results[0], max_score=results[0].max_score + 1)
        return (changed, *results[1:])

    monkeypatch.setattr(benchmark, "detect_cusum", drifting)
    with pytest.raises(benchmark.BenchmarkError, match="detect_cusum.*khác nhau giữa các lần chạy"):
        benchmark.run_benchmark(small_config(tmp_path, measured_runs=2))


def test_result_fingerprint_digest_changes_with_content_not_only_counts() -> None:
    attempts = read_pcap(benchmark.generate_synthetic_pcap(200, 11))[1]
    normalization = normalize_events(attempts, [], capture_end_ns=10**19)
    config = benchmark.default_detector_configs()[0]
    results = benchmark.detect_sw(normalization.attempts, config)
    changed = (dataclasses.replace(results[0], max_score=results[0].max_score + 1), *results[1:])
    first = benchmark._fp_results({Algorithm.SW: results})
    second = benchmark._fp_results({Algorithm.SW: changed})
    assert first["pairs"] == second["pairs"] and first["alerted_pairs"] == second["alerted_pairs"]
    assert first["algo_digests"] != second["algo_digests"] and first["digest"] != second["digest"]


def test_run_fails_when_parse_output_differs_but_counts_are_equal(tmp_path: Path, monkeypatch) -> None:
    # read_pcap giả: từ lần gọi thứ ba (lần chạy đo thứ hai của read_parse) end_ns lệch 1 ns,
    # còn số gói/attempt/phản hồi giữ nguyên -> chỉ digest (repr của summary) phát hiện được.
    real = benchmark.read_pcap
    calls = {"n": 0}

    def drifting(data):
        calls["n"] += 1                               # 1 = chuẩn bị, 2 = lần đo đầu, 3 = lần đo hai
        summary, attempts, responses = real(data)
        if calls["n"] >= 3:
            summary = dataclasses.replace(summary, end_ns=summary.end_ns + 1)
        return summary, attempts, responses

    monkeypatch.setattr(benchmark, "read_pcap", drifting)
    config = small_config(tmp_path, warmup_runs=0, measured_runs=2)
    with pytest.raises(benchmark.BenchmarkError, match="read_parse.*khác nhau giữa các lần chạy"):
        benchmark.run_benchmark(config)


def test_parse_fingerprint_digest_depends_on_summary() -> None:
    summary, attempts, responses = read_pcap(benchmark.generate_synthetic_pcap(100, 2))
    changed = dataclasses.replace(summary, end_ns=summary.end_ns + 1)
    first = benchmark._fp_parse((summary, attempts, responses))
    second = benchmark._fp_parse((changed, attempts, responses))
    assert {k: first[k] for k in ("packet_count", "raw_attempts", "raw_responses")} == {
        k: second[k] for k in ("packet_count", "raw_attempts", "raw_responses")}
    assert first["digest"] != second["digest"]


def test_normalize_and_detect_stages_do_not_call_read_pcap(monkeypatch) -> None:
    # Vùng đo của normalize/detect không được đọc/parse lại PCAP (đầu vào chuẩn bị NGOÀI vùng đo).
    data = benchmark.generate_synthetic_pcap(150, seed=3)
    real = benchmark.read_pcap
    calls = {"n": 0}

    def counting(raw):
        calls["n"] += 1
        return real(raw)

    monkeypatch.setattr(benchmark, "read_pcap", counting)
    runners, _, _ = benchmark._build_stage_runners(data, benchmark.default_detector_configs())
    assert calls["n"] == 1                            # chỉ bước chuẩn bị đọc PCAP một lần
    for stage, (run, _) in runners.items():
        before = calls["n"]
        run()
        # Chỉ read_parse gọi read_pcap (đúng một lần); end_to_end gọi bản riêng trong analyze_pcap.
        assert calls["n"] - before == (1 if stage == "read_parse" else 0), stage


# --------------------------------------------------------------------------
# Đồng hồ và bộ gom rác trong vùng đo
# --------------------------------------------------------------------------
@pytest.fixture
def restore_gc():
    """Trả lại đúng trạng thái gc ban đầu của pytest sau test (test có thể bật/tắt gc)."""
    original = gc.isenabled()
    yield
    if original:
        gc.enable()
    else:
        gc.disable()


def test_time_call_returns_clock_difference_and_result(monkeypatch) -> None:
    ticks = iter([1_000, 1_750])                      # đầu vùng đo 1000 ns, cuối vùng đo 1750 ns
    monkeypatch.setattr(benchmark, "time", types.SimpleNamespace(perf_counter_ns=lambda: next(ticks)))
    elapsed, result = benchmark._time_call(lambda: "kết quả")
    assert (elapsed, result) == (750, "kết quả")      # 1750 - 1000


def test_time_call_disables_gc_inside_and_reenables_after(restore_gc) -> None:
    gc.enable()
    inside = []
    benchmark._time_call(lambda: inside.append(gc.isenabled()))
    assert inside == [False]                          # trong vùng đo gc phải tắt
    assert gc.isenabled() is True                     # trước đó bật -> sau đó bật lại


def test_time_call_keeps_gc_disabled_if_it_was_disabled(restore_gc) -> None:
    gc.disable()
    inside = []
    benchmark._time_call(lambda: inside.append(gc.isenabled()))
    assert inside == [False]
    assert gc.isenabled() is False                    # trước đó tắt -> KHÔNG được tự bật lên


@pytest.mark.parametrize("was_enabled", [True, False])
def test_time_call_restores_gc_when_function_raises(restore_gc, was_enabled: bool) -> None:
    (gc.enable if was_enabled else gc.disable)()

    def boom():
        raise ValueError("lỗi giả")

    with pytest.raises(ValueError, match="lỗi giả"):
        benchmark._time_call(boom)
    assert gc.isenabled() is was_enabled              # ngoại lệ vẫn khôi phục đúng trạng thái cũ


def test_time_call_collects_before_every_run_and_never_inside_measured_region(monkeypatch) -> None:
    # Ghi lại thứ tự sự kiện: mỗi lần chạy phải là collect -> disable -> tick -> hàm -> tick -> enable.
    # gc.collect() nằm TRƯỚC vùng đo (trước tick đầu) và không bao giờ nằm giữa hai tick.
    events: list[str] = []
    fake_gc = types.SimpleNamespace(
        collect=lambda: events.append("collect"), isenabled=lambda: True,
        disable=lambda: events.append("disable"), enable=lambda: events.append("enable"))
    fake_time = types.SimpleNamespace(perf_counter_ns=lambda: (events.append("tick"), len(events))[1])
    monkeypatch.setattr(benchmark, "gc", fake_gc)
    monkeypatch.setattr(benchmark, "time", fake_time)
    for _ in range(3):
        benchmark._time_call(lambda: events.append("fn"))
    assert events == ["collect", "disable", "tick", "fn", "tick", "enable"] * 3


def test_run_benchmark_calls_gc_collect_once_per_run_including_warmup(tmp_path: Path, monkeypatch) -> None:
    # small_config: 7 công đoạn x (1 warm-up + 3 lần đo) = 28 lần chạy -> đúng 28 lần gc.collect().
    calls = {"n": 0}

    def counting_collect(*args):
        calls["n"] += 1
        return gc.collect(*args)

    proxy = types.SimpleNamespace(collect=counting_collect, isenabled=gc.isenabled, disable=gc.disable,
                                  enable=gc.enable)
    monkeypatch.setattr(benchmark, "gc", proxy)
    config = small_config(tmp_path)
    benchmark.run_benchmark(config)
    runs = len(benchmark.stage_names(config.detector_configs)) * (config.warmup_runs + config.measured_runs)
    assert runs == 28 and calls["n"] == runs


# --------------------------------------------------------------------------
# main(): không chết UnicodeEncodeError khi stdout bị chuyển hướng (Windows cp1252)
# --------------------------------------------------------------------------
def test_cp1252_stream_cannot_print_vietnamese_without_reconfigure() -> None:
    # Đối chứng: chứng minh luồng cp1252 giả thật sự gây UnicodeEncodeError với chữ tiếng Việt.
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    with pytest.raises(UnicodeEncodeError):
        stream.write("công đoạn")


def test_main_survives_cp1252_stdout_and_writes_only_to_tmp(tmp_path: Path, monkeypatch) -> None:
    config = small_config(tmp_path, synthetic_packet_counts=(60,), measured_runs=1, warmup_runs=0)
    monkeypatch.setattr(benchmark, "BenchmarkConfig", lambda: config)   # chặn cấu hình mặc định (results thật)
    raw = io.BytesIO()
    fake_stdout = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stdout", fake_stdout)
    benchmark.main()                                  # trước khi sửa: UnicodeEncodeError ở dòng đầu tiên
    fake_stdout.flush()
    text = raw.getvalue().decode("utf-8")             # sau reconfigure: luồng ghi UTF-8
    assert "công đoạn" in text and "Đầu vào synthetic_60pkts" in text and "Đã ghi kết quả vào" in text
    assert (tmp_path / "results" / "chay_thu" / "summary.csv").is_file()


def test_configure_output_encoding_tolerates_streams_without_reconfigure(monkeypatch) -> None:
    monkeypatch.setattr(sys, "stdout", io.StringIO())             # không có reconfigure
    benchmark._configure_output_encoding()                        # không được ném lỗi

    class Refusing:
        def reconfigure(self, **kwargs):
            raise ValueError("không đổi được")

    monkeypatch.setattr(sys, "stdout", Refusing())                # có reconfigure nhưng từ chối
    benchmark._configure_output_encoding()


def test_source_does_not_point_to_missing_scratchpad_script() -> None:
    assert "run_public" not in _BENCHMARK_PATH.read_text(encoding="utf-8")
    assert "scratchpad" not in benchmark.DETECTOR_PARAMS_NOTE
    assert "docs/" not in benchmark.DETECTOR_PARAMS_NOTE
    assert ".md" not in benchmark.DETECTOR_PARAMS_NOTE      # không nhắc tệp tài liệu kế hoạch đã xóa
    assert "tham số minh họa, chưa tune" in benchmark.DETECTOR_PARAMS_NOTE


def test_docs_explain_measured_runs_for_final_benchmark() -> None:
    assert "measured_runs=10" in benchmark.__doc__
    assert "measured_runs=10" in benchmark.BenchmarkConfig.__doc__
    assert "KHÔNG gồm việc đọc tệp PCAP từ đĩa" in benchmark.__doc__
    assert benchmark.BenchmarkConfig(measured_runs=10).measured_runs == 10


# --------------------------------------------------------------------------
# Peak memory
# --------------------------------------------------------------------------
def test_ru_maxrss_unit_conversion() -> None:
    assert benchmark._normalize_ru_maxrss(2048, "Linux") == 2048 * 1024   # Linux: KiB -> byte
    assert benchmark._normalize_ru_maxrss(2048, "Darwin") == 2048         # macOS: đã là byte


def test_parse_proc_status() -> None:
    text = "Name:\tpython\nVmHWM:\t    1234 kB\nVmRSS:\t     1000 kB\nMemTotal:\t 8 kB\n"
    assert benchmark._parse_proc_status_kib(text, "VmHWM") == 1234 * 1024
    assert benchmark._parse_proc_status_kib(text, "VmRSS") == 1000 * 1024
    assert benchmark._parse_proc_status_kib(text, "VmSwap") is None


def test_read_memory_usage_is_positive_or_none_with_reason(monkeypatch) -> None:
    # Chạy cả khi có và khi KHÔNG có psutil: test không được phụ thuộc vào psutil.
    for psutil_module in (benchmark.psutil, None):
        monkeypatch.setattr(benchmark, "psutil", psutil_module)
        reading = benchmark.read_memory_usage()
        if reading.peak_rss_bytes is None:
            assert reading.reason
        else:
            assert reading.peak_rss_bytes > 0 and reading.reason is None
        assert reading.current_rss_bytes is None or reading.current_rss_bytes > 0


def fake_psutil(peak_wset, rss: int = 3_000_000):
    """psutil giả cho nhánh Windows: ``Process().memory_info()`` trả ``peak_wset`` và ``rss``."""
    info = types.SimpleNamespace(rss=rss) if peak_wset is None else types.SimpleNamespace(peak_wset=peak_wset, rss=rss)
    return types.SimpleNamespace(Process=lambda: types.SimpleNamespace(memory_info=lambda: info))


def test_windows_with_psutil_uses_peak_wset_in_bytes(monkeypatch) -> None:
    monkeypatch.setattr(benchmark.platform, "system", lambda: "Windows")
    monkeypatch.setattr(benchmark, "psutil", fake_psutil(peak_wset=5_000_000, rss=3_000_000))
    reading = benchmark.read_memory_usage()
    assert (reading.peak_rss_bytes, reading.current_rss_bytes, reading.reason) == (5_000_000, 3_000_000, None)
    assert "peak_wset" in reading.method


def test_windows_without_psutil_returns_none_with_vietnamese_reason(monkeypatch) -> None:
    # Không còn nhánh ctypes dự phòng: thiếu psutil thì KHÔNG đo, không bịa số.
    monkeypatch.setattr(benchmark.platform, "system", lambda: "Windows")
    monkeypatch.setattr(benchmark, "psutil", None)
    reading = benchmark.read_memory_usage()
    assert reading.peak_rss_bytes is None and reading.current_rss_bytes is None
    assert reading.method == "không có"
    assert "psutil" in reading.reason and "không đo" in reading.reason
    assert not hasattr(benchmark, "_windows_counters_via_ctypes")


def test_windows_psutil_without_peak_wset_returns_none_with_reason(monkeypatch) -> None:
    monkeypatch.setattr(benchmark.platform, "system", lambda: "Windows")
    monkeypatch.setattr(benchmark, "psutil", fake_psutil(peak_wset=None))
    reading = benchmark.read_memory_usage()
    assert reading.peak_rss_bytes is None and "peak_wset" in reading.reason


def test_read_memory_usage_matches_psutil_units() -> None:
    # Kiểm tra ĐƠN VỊ (byte, không phải KiB/MiB) bằng cách so với psutil đo cùng tiến trình.
    psutil = pytest.importorskip("psutil")
    reading = benchmark.read_memory_usage()
    if reading.peak_rss_bytes is None:
        pytest.skip("hệ điều hành này không đo được peak RSS (đã có lý do trong reading.reason)")
    rss_now = psutil.Process().memory_info().rss
    assert reading.peak_rss_bytes > 1024 * 1024                              # một tiến trình Python > 1 MiB
    assert reading.peak_rss_bytes >= 0.5 * rss_now                           # peak không nhỏ hơn RSS hiện tại
    assert reading.peak_rss_bytes <= 16 * rss_now                            # và không gấp bội (sai đơn vị)
    if reading.current_rss_bytes is not None:
        assert 0.5 * rss_now <= reading.current_rss_bytes <= 2 * rss_now      # cùng bậc độ lớn với psutil


def test_peak_memory_in_child_process(tmp_path: Path) -> None:
    pcap_path = tmp_path / "nho.pcap"
    pcap_path.write_bytes(benchmark.generate_synthetic_pcap(300, 4))
    measurement = benchmark.measure_peak_memory(pcap_path, benchmark.default_detector_configs(), timeout_s=120)
    if measurement.peak_rss_bytes is None:
        assert measurement.reason                                    # không đo được thì phải nêu lý do
    else:
        # Một tiến trình Python đã import portscan_lab luôn dùng hơn 1 MiB (thường vài chục MiB);
        # nhỏ hơn nghĩa là sai đơn vị (ví dụ chia 1024). Trần 4 GiB cho PCAP 300 gói loại lỗi nhân 1024.
        assert 1024 * 1024 < measurement.peak_rss_bytes < 4 * 2**30
        for value in (measurement.baseline_rss_bytes, measurement.baseline_peak_rss_bytes):
            assert value is None or value > 1024 * 1024
        assert measurement.peak_rss_growth_bytes is None or measurement.peak_rss_growth_bytes >= 0
        assert measurement.peak_rss_bytes >= (measurement.baseline_peak_rss_bytes or 0)


def test_peak_memory_failure_returns_none_with_reason(tmp_path: Path) -> None:
    measurement = benchmark.measure_peak_memory(tmp_path / "khong_co.pcap", benchmark.default_detector_configs(),
                                                timeout_s=120)
    assert measurement.peak_rss_bytes is None and measurement.peak_rss_growth_bytes is None
    assert "thoát với mã" in measurement.reason


def test_full_run_with_memory_fills_end_to_end_row_only(tmp_path: Path) -> None:
    config = small_config(tmp_path, synthetic_packet_counts=(150,), measured_runs=1, warmup_runs=0,
                          measure_memory=True)
    result = benchmark.run_benchmark(config)
    memory_cells = {row["stage"]: row.get("peak_rss_bytes") for row in result.summary_rows}
    assert all(value is None for stage, value in memory_cells.items() if stage != "end_to_end")
    summary = read_rows(tmp_path / "results" / "chay_thu" / "summary.csv")
    e2e = next(row for row in summary if row["stage"] == "end_to_end")
    if e2e["peak_rss_bytes"]:
        assert int(e2e["peak_rss_bytes"]) > 0
    else:
        assert e2e["peak_rss_note"]                                   # trống thì phải có lý do
    assert result.metadata["inputs"][0]["memory"] is not None
