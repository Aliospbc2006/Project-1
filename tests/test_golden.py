"""So khớp đầu ra mới với golden sinh từ MÃ CŨ (commit fcaa963); xem ``tests/golden/README.md``.

Golden là fixture TỔNG HỢP, không phải PCAP lab thật. Hai khóa phụ thuộc môi trường
(``metadata.runtime`` và ``metadata.dependencies``) được bỏ khi so. Số thực so bằng
``pytest.approx`` (dung sai nhỏ cho số thực; công thức TRW hiện dùng lại log1p y hệt mã cũ nên
thực tế khớp từng bit); phần còn lại phải bằng nhau chính xác.
"""

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path

import pytest

from portscan_lab.analysis import analyze_pcap
from portscan_lab.export import export_csv, export_json
from portscan_lab.models import Algorithm, DetectorConfig

GOLDEN = Path(__file__).parent / "golden"
SCENARIOS = sorted(p.stem for p in GOLDEN.glob("*.pcap"))
NOW = datetime(2026, 10, 21, 12, 0, 0, tzinfo=timezone.utc)
CONFIGS = [
    DetectorConfig(Algorithm.SW, threshold=5, window_ns=10_000_000_000),
    DetectorConfig(Algorithm.CUSUM, threshold=4, bin_width_ns=1_000_000_000, kappa=0.5),
    DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99, p_false_alarm=0.01,
                   response_timeout_ns=5_000_000_000),
]


def without_environment(doc: dict) -> dict:
    """Bỏ hai khóa của metadata thay đổi theo máy/môi trường."""
    doc["metadata"].pop("runtime")
    doc["metadata"].pop("dependencies")
    return doc


def assert_same(actual, expected, where="$") -> None:
    """So sánh sâu: float dùng approx, kiểu (int/float) và giá trị khác phải bằng chính xác."""
    if isinstance(expected, dict):
        assert actual.keys() == expected.keys(), where
        for key in expected:
            assert_same(actual[key], expected[key], f"{where}.{key}")
    elif isinstance(expected, list):
        assert len(actual) == len(expected), where
        for i, (a, e) in enumerate(zip(actual, expected)):
            assert_same(a, e, f"{where}[{i}]")
    elif isinstance(expected, float):
        assert type(actual) is float and actual == pytest.approx(expected, rel=1e-12), where
    else:
        assert actual == expected and type(actual) is type(expected), where


@pytest.fixture(params=SCENARIOS)
def scenario(request):
    """Chạy một kịch bản golden; trả ``(tên, run)``."""
    name = request.param
    run = analyze_pcap((GOLDEN / f"{name}.pcap").read_bytes(), CONFIGS, now=NOW, commit="0" * 40)
    return name, run


def test_there_are_seven_scenarios() -> None:
    assert len(SCENARIOS) == 7


def test_json_matches_golden(scenario) -> None:
    name, run = scenario
    expected = json.loads((GOLDEN / f"{name}.json").read_text("utf-8"))

    assert_same(without_environment(json.loads(export_json(run))), without_environment(expected))


def test_csv_matches_golden(scenario) -> None:
    name, run = scenario
    read = lambda text: list(csv.reader(io.StringIO(text, newline="")))
    actual, expected = read(export_csv(run)), read((GOLDEN / f"{name}.csv").read_text("utf-8"))

    assert actual[0] == expected[0] and len(actual) == len(expected)
    for got, want in zip(actual[1:], expected[1:]):
        assert got[:4] == want[:4]                      # record_type, thuật toán, cặp
        got_json, want_json = json.loads(got[4]), json.loads(want[4])
        if got[0] == "metadata":
            got_json, want_json = without_environment(got_json), without_environment(want_json)
        assert_same(got_json, want_json)


def test_trials_match_golden(scenario) -> None:
    name, run = scenario
    expected = json.loads((GOLDEN / f"{name}.trials.json").read_text("utf-8"))
    actual = [[t.attempt.packet_index, t.attempt.src_ip, t.attempt.dst_ip, t.attempt.dst_port, t.outcome.value]
              for t in run.normalization.trials]

    assert actual == expected
