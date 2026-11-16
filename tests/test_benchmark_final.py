"""Kiểm tra ``experiments/benchmark_final.py`` (benchmark CUỐI với tham số đã khóa).

Các PCAP dựng trong ``tmp_path`` là dữ liệu TỔNG HỢP nhỏ chỉ để thử logic; chúng được khai ``data_origin = "lab"``
trong manifest tạm vì script từ chối đầu vào không phải lab, nhưng KHÔNG phải PCAP lab thật và không bao giờ được ghi
ra ngoài ``tmp_path``. Test không kiểm tra giá trị thời gian (phụ thuộc máy). Test đọc ``frozen_params.json`` và
``test_manifest.json`` thật (có trong Git) nhưng KHÔNG sửa chúng; riêng test dùng PCAP lab thật sẽ bị bỏ qua khi các
tệp PCAP (không nằm trong Git) không có trên máy.
"""

import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import sys

import pytest

from portscan_lab.models import Algorithm, ConfigError, DetectorConfig

_ROOT = Path(__file__).resolve().parents[1]
_MODULE_PATH = _ROOT / "experiments" / "benchmark_final.py"
_spec = importlib.util.spec_from_file_location("benchmark_final_under_test", _MODULE_PATH)
bf = importlib.util.module_from_spec(_spec)
sys.modules["benchmark_final_under_test"] = bf  # dataclass cần module có trong sys.modules
# Nạp theo đường dẫn mà không để Python ghi ``experiments/__pycache__`` (rồi khôi phục cờ).
_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True
try:
    _spec.loader.exec_module(bf)
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode

SECOND_NS = 1_000_000_000
REAL_FROZEN = _ROOT / "data" / "labels" / "frozen_params.json"
REAL_TEST_MANIFEST = _ROOT / "data" / "labels" / "test_manifest.json"
REAL_PCAP_BASE = _ROOT / "data" / "raw" / "lab"


@pytest.fixture(autouse=True)
def no_bytecode_in_child_processes(monkeypatch) -> None:
    """Không cho tiến trình con (đo bộ nhớ, nếu bật) ghi ``experiments/__pycache__``."""
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")


# --------------------------------------------------------------------------
# Dựng dữ liệu tạm
# --------------------------------------------------------------------------
def _write_lab_fixture(tmp_path: Path, names=("tiny_a.pcap", "tiny_b.pcap")) -> tuple[Path, Path, tuple[str, ...]]:
    """Tạo thư mục PCAP tạm + manifest test tạm; trả ``(manifest, base_dir, đường dẫn tương đối)``.

    Mỗi PCAP có số gói khác nhau nên sha256 khác nhau (manifest cấm trùng sha256).
    """
    base = tmp_path / "lab"
    (base / "test").mkdir(parents=True)
    runs, relatives = [], []
    for index, name in enumerate(names):
        data = bf.benchmark.generate_synthetic_pcap(40 + 10 * index, seed=7)
        (base / "test" / name).write_bytes(data)
        relative = f"test/{name}"
        relatives.append(relative)
        runs.append({
            "run_id": f"fixture_{index}", "pcap": relative, "sha256": hashlib.sha256(data).hexdigest(),
            "data_origin": "lab", "collected_at": "2026-11-11T00:00:00Z",
            "scenario": {"kind": "normal", "ports": 2, "rate_pps": 10, "port_state": "open"},
            "labels": [{"src": "192.0.2.1", "dst": "198.51.100.1", "label": "normal", "start_ns": 1, "end_ns": 2,
                        "evidence": ["bằng chứng giả cho test"]}],
        })
    manifest = tmp_path / "test_manifest.json"
    manifest.write_text(json.dumps({
        "schema": "portscan-manifest-1", "set_name": "test", "created_at": "2026-11-11T00:00:00Z",
        "label_source": "nhãn giả cho test, không phải nhãn thật", "runs": runs}), encoding="utf-8")
    return manifest, base, tuple(relatives)


def _small_config(tmp_path: Path, **overrides) -> "bf.FinalBenchmarkConfig":
    """Cấu hình nhỏ cho test: 1 PCAP tổng hợp 200 gói, 2 PCAP lab tạm, 1 lần đo, không đo bộ nhớ, bỏ kiểm tra Linux/Git."""
    manifest, base, relatives = _write_lab_fixture(tmp_path)
    values = dict(
        test_manifest_path=manifest, pcap_base_dir=base, lab_pcaps=relatives, synthetic_packet_counts=(200,),
        warmup_runs=0, measured_runs=1, measure_memory=False, require_linux=False, require_clean_tree=False,
        results_root=tmp_path / "results", tmp_dir=tmp_path / "bench_tmp", run_id="t1",
        uv_lock_path=_ROOT / "uv.lock",
    )
    values.update(overrides)
    return bf.FinalBenchmarkConfig(**values)


EXPECTED_FROZEN = {
    Algorithm.SW: dict(threshold=4, window_ns=10 * SECOND_NS),
    Algorithm.CUSUM: dict(threshold=4, bin_width_ns=1 * SECOND_NS, kappa=1),
    Algorithm.TRW: dict(theta_normal=0.7, theta_scan=0.2, p_detect=0.99, p_false_alarm=0.01,
                        response_timeout_ns=1 * SECOND_NS),
}


def _assert_frozen_values(configs) -> None:
    """Khẳng định ba cấu hình có đúng giá trị khóa mong đợi (SW K=4/W=10s; CUSUM 1s, kappa=1, h=4; TRW 0.7/0.2...)."""
    by_algo = {c.algorithm_id: c for c in configs}
    assert set(by_algo) == set(Algorithm) and len(configs) == 3
    for algorithm, expected in EXPECTED_FROZEN.items():
        expected_config = DetectorConfig(algorithm, **expected)
        assert by_algo[algorithm] == expected_config


# --------------------------------------------------------------------------
# Cấu hình mặc định và tham số khóa
# --------------------------------------------------------------------------
def test_default_config_values() -> None:
    config = bf.FinalBenchmarkConfig()
    assert (config.warmup_runs, config.measured_runs) == (1, 10)
    assert config.synthetic_packet_counts == (1_000, 10_000, 100_000)
    assert config.seed == bf.benchmark.BenchmarkConfig.seed
    assert config.lab_pcaps == (
        "test/test_scan-closed-128p-50pps_a.pcap",
        "test/test_scan-filtered-128p-5pps_a.pcap",
        "test/test_normal-burst_c.pcap",
    )
    assert config.require_linux is True and config.require_clean_tree is True
    assert config.measure_memory is True
    assert config.results_root == _ROOT / "experiments" / "results" / "benchmark_final"
    assert config.frozen_params_path == REAL_FROZEN and config.test_manifest_path == REAL_TEST_MANIFEST
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.measured_runs = 5  # type: ignore[misc]


def test_duplicate_lab_pcaps_rejected() -> None:
    with pytest.raises(ConfigError, match="trùng"):
        bf.FinalBenchmarkConfig(lab_pcaps=("test/a.pcap", "test/a.pcap"))


def test_real_frozen_params_give_the_three_frozen_detectors() -> None:
    frozen = bf.load_frozen(REAL_FROZEN)
    configs = bf.frozen_detector_configs(frozen)
    assert [c.algorithm_id for c in configs] == list(Algorithm)
    _assert_frozen_values(configs)


def test_modified_frozen_params_rejected(tmp_path: Path) -> None:
    data = json.loads(REAL_FROZEN.read_text(encoding="utf-8"))
    data["params"]["SW"]["threshold"] = 5          # sửa tay mà không tính lại content_sha256
    tampered = tmp_path / "frozen_params.json"
    tampered.write_text(json.dumps(data), encoding="utf-8")
    config = _small_config(tmp_path, frozen_params_path=tampered)
    with pytest.raises(bf.ExperimentError, match="nguyên vẹn"):
        bf.prepare_final_benchmark(config)
    assert not (tmp_path / "results").exists()


def test_dedup_interval_must_match_core_default() -> None:
    frozen = bf.load_frozen(REAL_FROZEN)
    other = dataclasses.replace(frozen, dedup_interval_ns=bf.DEFAULT_DEDUP_INTERVAL_NS + 1)
    with pytest.raises(bf.FinalBenchmarkError, match="dedup_interval_ns"):
        bf.frozen_detector_configs(other)


def test_prepare_passes_frozen_detectors_into_benchmark_config(tmp_path: Path) -> None:
    prepared = bf.prepare_final_benchmark(_small_config(tmp_path))
    bench = prepared.benchmark_config
    _assert_frozen_values(bench.detector_configs)
    assert (bench.warmup_runs, bench.measured_runs) == (0, 1)
    assert bench.synthetic_packet_counts == (200,)
    assert [p.name for p in bench.lab_pcaps] == ["tiny_a.pcap", "tiny_b.pcap"]


# --------------------------------------------------------------------------
# Kiểm tra PCAP lab
# --------------------------------------------------------------------------
def test_wrong_lab_pcap_hash_rejected(tmp_path: Path) -> None:
    config = _small_config(tmp_path)
    target = config.pcap_base_dir / config.lab_pcaps[0]
    target.write_bytes(target.read_bytes() + b"x")   # đổi PCAP sau khi ghi manifest
    with pytest.raises(bf.ExperimentError, match="sha256"):
        bf.run_final_benchmark(config)
    assert not (tmp_path / "results").exists()        # lỗi trước khi đo: không tạo kết quả


def test_missing_lab_pcap_rejected(tmp_path: Path) -> None:
    config = _small_config(tmp_path)
    (config.pcap_base_dir / config.lab_pcaps[1]).unlink()
    with pytest.raises(bf.FinalBenchmarkError, match="Không tìm thấy PCAP lab"):
        bf.run_final_benchmark(config)
    assert not (tmp_path / "results").exists()


def test_lab_pcap_not_in_manifest_rejected(tmp_path: Path) -> None:
    config = _small_config(tmp_path, lab_pcaps=("test/khong_co_trong_manifest.pcap",))
    with pytest.raises(bf.FinalBenchmarkError, match="không có trong manifest"):
        bf.prepare_final_benchmark(config)


def test_non_lab_origin_rejected(tmp_path: Path) -> None:
    config = _small_config(tmp_path)
    document = json.loads(config.test_manifest_path.read_text(encoding="utf-8"))
    document["runs"][0]["data_origin"] = "synthetic"
    config.test_manifest_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(bf.FinalBenchmarkError, match="không phải PCAP lab"):
        bf.prepare_final_benchmark(config)


def test_dev_manifest_rejected(tmp_path: Path) -> None:
    config = _small_config(tmp_path)
    document = json.loads(config.test_manifest_path.read_text(encoding="utf-8"))
    document["set_name"] = "dev"
    config.test_manifest_path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(bf.FinalBenchmarkError, match="'test'"):
        bf.prepare_final_benchmark(config)


# --------------------------------------------------------------------------
# Linux và cây Git sạch
# --------------------------------------------------------------------------
def test_not_linux_rejected(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    config = _small_config(tmp_path, require_linux=True)
    with pytest.raises(bf.FinalBenchmarkError, match="Linux"):
        bf.run_final_benchmark(config)
    assert not (tmp_path / "results").exists()


def test_linux_passes_the_check(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    bf.check_linux(_small_config(tmp_path, require_linux=True))   # không ném lỗi


def test_dirty_tree_rejected(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bf, "source_commit",
                        lambda: {"commit": "a" * 40, "working_tree_dirty": True, "note": None})
    config = _small_config(tmp_path, require_clean_tree=True)
    with pytest.raises(bf.FinalBenchmarkError, match="chưa commit"):
        bf.run_final_benchmark(config)
    assert not (tmp_path / "results").exists()


def test_unreadable_git_rejected_when_clean_required(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bf, "source_commit",
                        lambda: {"commit": None, "working_tree_dirty": None, "note": "không đọc được Git"})
    with pytest.raises(bf.FinalBenchmarkError, match="Git"):
        bf.check_git(_small_config(tmp_path, require_clean_tree=True))


def test_clean_tree_records_commit(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bf, "source_commit",
                        lambda: {"commit": "b" * 40, "working_tree_dirty": False, "note": None})
    info = bf.check_git(_small_config(tmp_path, require_clean_tree=True))
    assert info["commit"] == "b" * 40 and info["working_tree_dirty"] is False and info["clean_tree_required"] is True


# --------------------------------------------------------------------------
# Ảo hóa
# --------------------------------------------------------------------------
def test_virtualization_detects_wsl2(tmp_path: Path) -> None:
    proc = tmp_path / "version"
    proc.write_text("Linux version 5.15.0-microsoft-standard-WSL2 (root@x) (gcc)\n", encoding="utf-8")
    info = bf.detect_virtualization(proc)
    assert info["wsl2_detected"] is True and info["note"] == bf.WSL2_NOTE and info["reason"] is None


def test_virtualization_only_microsoft_is_not_confirmed_wsl2(tmp_path: Path) -> None:
    proc = tmp_path / "version"
    proc.write_text("Linux version 4.4.0-19041-Microsoft (Microsoft@Microsoft.com) (gcc)\n", encoding="utf-8")
    info = bf.detect_virtualization(proc)
    assert info["wsl2_detected"] is None and info["note"] == "có thể là WSL1, không xác nhận được WSL2"
    assert info["note"] != bf.WSL2_NOTE


def test_virtualization_not_wsl(tmp_path: Path) -> None:
    proc = tmp_path / "version"
    proc.write_text("Linux version 6.8.0-generic (buildd@lcy02) (gcc)\n", encoding="utf-8")
    info = bf.detect_virtualization(proc)
    assert info["wsl2_detected"] is False and info["note"] == "không phát hiện WSL; không rõ có ảo hóa hay không"


def test_virtualization_unreadable_is_none_with_reason(tmp_path: Path) -> None:
    info = bf.detect_virtualization(tmp_path / "khong_ton_tai")
    assert info["wsl2_detected"] is None and info["note"] is None and info["reason"]


# --------------------------------------------------------------------------
# Chạy end-to-end nhỏ
# --------------------------------------------------------------------------
def test_small_end_to_end_writes_final_context(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bf, "source_commit",
                        lambda: {"commit": "c" * 40, "working_tree_dirty": False, "note": None})
    config = _small_config(tmp_path, require_clean_tree=True)
    result = bf.run_final_benchmark(config)

    run_dir = tmp_path / "results" / "t1"
    assert result.run_dir == run_dir
    assert {p.name for p in run_dir.iterdir()} == {"raw_runs.csv", "summary.csv", "metadata.json",
                                                   "final_context.json"}
    context = json.loads((run_dir / "final_context.json").read_text(encoding="utf-8"))
    assert context == json.loads(json.dumps(result.context))    # file khớp giá trị trả về
    assert context["run_id"] == "t1"
    assert context["git"] == {"commit": "c" * 40, "working_tree_dirty": False, "clean_tree_required": True,
                              "note": None}
    assert context["python_version"] == platform.python_version()

    frozen = bf.load_frozen(REAL_FROZEN)
    assert context["frozen_params"]["file_sha256"] == frozen.file_sha256
    assert context["frozen_params"]["content_sha256"] == frozen.data["content_sha256"]
    assert context["frozen_params"]["params"] == frozen.data["params"]
    assert context["test_manifest"]["sha256"] == hashlib.sha256(config.test_manifest_path.read_bytes()).hexdigest()
    lock = _ROOT / "uv.lock"
    assert context["uv_lock"]["sha256"] == hashlib.sha256(lock.read_bytes()).hexdigest()

    assert [item["manifest_pcap"] for item in context["lab_pcaps"]] == list(config.lab_pcaps)
    for item in context["lab_pcaps"]:
        actual = (config.pcap_base_dir / item["manifest_pcap"]).read_bytes()
        assert item["sha256"] == hashlib.sha256(actual).hexdigest() and item["bytes"] == len(actual)
        assert item["sha256_matches_manifest"] is True
    assert context["virtualization"]["source"] == "/proc/version"

    # Tham số detector đã khóa thật sự được benchmark dùng (metadata do benchmark.run_benchmark ghi).
    metadata = json.loads((run_dir / "metadata.json").read_text(encoding="utf-8"))
    assert metadata["config"]["detector_configs"] == [bf.benchmark._config_to_plain(c)
                                                      for c in bf.frozen_detector_configs(frozen)]
    assert metadata["config"]["measured_runs"] == 1 and metadata["config"]["warmup_runs"] == 0
    inputs = {info["input_id"]: info for info in metadata["inputs"]}
    assert set(inputs) == {f"synthetic_200pkts_seed{config.seed}", "lab__tiny_a.pcap", "lab__tiny_b.pcap"}
    assert inputs["lab__tiny_a.pcap"]["sha256"] == context["lab_pcaps"][0]["sha256"]
    assert not (tmp_path / "bench_tmp").exists() or not list((tmp_path / "bench_tmp").iterdir())

    # Ghi chú tham số trong metadata phải nói về tham số ĐÃ KHÓA, không còn ghi chú "minh họa" của benchmark.py.
    text = (run_dir / "metadata.json").read_text(encoding="utf-8")
    for stale in ("minh họa", "chưa tune", "K=8"):
        assert stale not in text
    note = metadata["config"]["detector_params_note"]
    assert note == bf.frozen_params_note(bf.frozen_detector_configs(frozen))
    for expected in ("frozen_params.json", "đã khóa trên tập dev", "SW K=4, W=10 s", "CUSUM bin 1 s, kappa=1, ngưỡng 4",
                     "TRW theta 0,7/0,2, P_D=0,99, P_F=0,01, timeout 1 s"):
        assert expected in note
    assert result.benchmark_result.metadata["config"]["detector_params_note"] == note   # dict trả về khớp tệp
    assert context["original_detector_params_note"] == bf.benchmark.DETECTOR_PARAMS_NOTE
    assert "K=8" in context["original_detector_params_note"]          # chuỗi gốc được giữ để truy nguyên
    assert b"\r\n" not in (run_dir / "metadata.json").read_bytes()      # xuống dòng LF như đã hứa
    json.loads(text)                                                   # vẫn là JSON hợp lệ


def _run_with_tampered_metadata(tmp_path: Path, monkeypatch, tamper) -> None:
    """Chạy benchmark nhỏ nhưng cho ``tamper`` sửa ``metadata.inputs`` ngay sau ``run_benchmark`` (giả lập đổi tệp giữa chừng)."""
    real_run = bf.benchmark.run_benchmark

    def run_then_tamper(config, **kwargs):
        result = real_run(config, **kwargs)
        tamper(result.metadata["inputs"])
        return result

    monkeypatch.setattr(bf.benchmark, "run_benchmark", run_then_tamper)
    bf.run_final_benchmark(_small_config(tmp_path))


def test_input_changed_during_measurement_rejected(tmp_path: Path, monkeypatch) -> None:
    def change_sha(inputs) -> None:
        next(i for i in inputs if i["input_id"] == "lab__tiny_a.pcap")["sha256"] = "0" * 64

    with pytest.raises(bf.FinalBenchmarkError, match="KHÔNG hợp lệ"):
        _run_with_tampered_metadata(tmp_path, monkeypatch, change_sha)
    assert not (tmp_path / "results" / "t1" / "final_context.json").exists()   # không ghi ngữ cảnh cho kết quả hỏng


def test_missing_lab_input_id_in_metadata_rejected(tmp_path: Path, monkeypatch) -> None:
    def rename_input(inputs) -> None:
        next(i for i in inputs if i["input_id"] == "lab__tiny_b.pcap")["input_id"] = "lab__ten_khac.pcap"

    with pytest.raises(bf.FinalBenchmarkError, match="KHÔNG hợp lệ"):
        _run_with_tampered_metadata(tmp_path, monkeypatch, rename_input)


def test_missing_uv_lock_gives_none_with_reason(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(bf, "source_commit",
                        lambda: {"commit": "d" * 40, "working_tree_dirty": False, "note": None})
    config = _small_config(tmp_path, uv_lock_path=tmp_path / "khong_co_uv.lock")
    result = bf.run_final_benchmark(config)
    assert result.context["uv_lock"]["sha256"] is None and result.context["uv_lock"]["reason"]


def test_existing_results_directory_not_overwritten(tmp_path: Path) -> None:
    config = _small_config(tmp_path)
    (config.results_root / "t1").mkdir(parents=True)
    with pytest.raises(ConfigError, match="đã tồn tại"):
        bf.run_final_benchmark(config)


def test_summary_table_fits_longest_lab_input_name() -> None:
    longest = "lab__test_scan-filtered-128p-5pps_a.pcap"
    rows = [{"input_id": longest, "stage": "end_to_end", "median_ns": 1.0, "iqr_ns": 0.0, "packets_per_second": None}]
    lines = bf.summary_table(rows)
    assert len(longest) < bf.INPUT_COLUMN_WIDTH
    assert lines[1].index("end_to_end") == bf.INPUT_COLUMN_WIDTH and lines[0].index("công đoạn") == bf.INPUT_COLUMN_WIDTH


def test_summary_table_formats_vietnamese_header() -> None:
    rows = [{"input_id": "x", "stage": "end_to_end", "median_ns": 2_500_000.0, "iqr_ns": 100_000.0,
             "packets_per_second": 1500.0}]
    lines = bf.summary_table(rows)
    assert "công đoạn" in lines[0] and "2.500" in lines[1] and "1,500" in lines[1]


# --------------------------------------------------------------------------
# PCAP lab thật (không nằm trong Git): bỏ qua khi thiếu
# --------------------------------------------------------------------------
def test_real_lab_pcaps_match_real_manifest(tmp_path: Path) -> None:
    missing = [rel for rel in bf.DEFAULT_LAB_TEST_PCAPS if not (REAL_PCAP_BASE / rel).is_file()]
    if missing:
        pytest.skip(f"Không có PCAP lab thật trên máy này (không nằm trong Git): {missing}")
    config = bf.FinalBenchmarkConfig(require_linux=False, require_clean_tree=False,
                                     results_root=tmp_path / "results", tmp_dir=tmp_path / "tmp")
    prepared = bf.prepare_final_benchmark(config)
    assert [item.run.pcap for item in prepared.lab_files] == list(bf.DEFAULT_LAB_TEST_PCAPS)
    _assert_frozen_values(prepared.benchmark_config.detector_configs)
    assert (prepared.benchmark_config.warmup_runs, prepared.benchmark_config.measured_runs) == (1, 10)
    assert prepared.benchmark_config.synthetic_packet_counts == (1_000, 10_000, 100_000)
