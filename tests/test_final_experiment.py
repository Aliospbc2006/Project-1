"""Test cho ``experiments/final_experiment.py`` (P15: chạy đánh giá cuối trên tập test với tham số đã khóa).

Mọi dữ liệu là TỔNG HỢP dựng trong test (``_exp_helpers``), KHÔNG phải PCAP lab thật; mọi kết quả ghi vào ``tmp_path``.
Bộ dữ liệu dev/test được thiết kế để TÍNH TAY, phép tính nằm ở các comment bên dưới.

Tham số khóa trong các test: SW K=6 W=30 s (ứng viên SW duy nhất ``C``), CUSUM h=4 kappa=1 bin 1 s, TRW timeout 1 s.

Tập test (capture của từng run kết thúc ở gói cuối):
  * t1 (cuối 3600 ms): X1 scan 7 cổng/3,6 s; Y1 normal 2 cổng.
  * t2 (cuối 2510 ms): X2 scan 3 cổng; Y2 normal 6 cổng cách 500 ms.
  * t3 (cuối 5000 ms): Y3 normal 4 cổng trong 0,3 s; Z3 unknown (loại khỏi chấm điểm); W3 không có nhãn.
Kết quả tính tay (TP, FP, TN, FN):
  * SW K=6: X1 TP (cổng thứ 6 lúc 3000 ms), Y1 TN, X2 FN (3<6), Y2 FP (6 cổng >= 6, lúc 2510 ms), Y3 TN (4<6)
    -> (1,1,2,1): recall 1/2, FPR 1/3, precision 1/2, F1 1/2, độ trễ TP 3 s.
  * CUSUM: điểm tích lũy cao nhất của X1 là 3 (< h=4), của Y2 là 3, của Y3 là 3 (4 cổng - kappa 1) -> không ai cảnh báo
    -> (0,0,3,2): recall 0, FPR 0, precision N/A, F1 0.
  * TRW (timeout 1 s, cần 4 lần TIMEOUT đã quan sát: 4*ln4 = 5,55 >= ln99): X1 TP (4 trial đầu có hạn <= 3600 ms, cảnh
    báo lúc 1800+1000 = 2800 ms), Y1 TN (2 trial), X2 FN (3 trial), Y2 FP (4 trial có hạn <= 2510 ms, cảnh báo 2510 ms;
    hạn đúng bằng cuối capture vẫn là TIMEOUT), Y3 FP (4 trial, cảnh báo 1300 ms)
    -> (1,2,1,1): recall 1/2, FPR 2/3, precision 1/3, F1 2/5, độ trễ TP 2,8 s.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

import _exp_helpers as h
from portscan_lab.analysis import analyze_pcap
from portscan_lab.evaluate import EvaluationRun, evaluate_runs
from portscan_lab.models import Algorithm, ConfigError

lm = h.load_experiment("lab_manifest")
ps = h.load_experiment("param_search")
fe = h.load_experiment("final_experiment")

FROZEN_NOW = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)
RUN_NOW = datetime(2026, 11, 3, 12, 0, 0, tzinfo=timezone.utc)
FIXED = datetime(2026, 1, 1, tzinfo=timezone.utc)
SEC = h.SECOND
C = h.sw(6, 30)
A = h.sw(3, 30)

EXPECTED_CONFUSION = {"SW": (1, 1, 2, 1), "CUSUM": (0, 0, 3, 2), "TRW": (1, 2, 1, 1)}


# --------------------------------------------------------------------------
# Hàm dùng chung
# --------------------------------------------------------------------------
def freeze(tmp_path: Path, *, origin: str = "synthetic", sw=C, now: datetime = FROZEN_NOW, tag: str = "a",
           **kwargs) -> tuple[Path, Path]:
    """Chạy tìm kiếm trên bộ dev tính tay và trả ``(frozen_params.json, dev_manifest.json)``."""
    dev_manifest = h.write_dev_manifest(tmp_path / f"dev_{tag}", origin=origin)
    result = ps.run_search(ps.SearchConfig(manifest_path=dev_manifest, output_root=tmp_path / f"search_{tag}",
                                           run_id="s1", grid=h.tiny_grid(sw), now=now, commit="testcommit", **kwargs))
    return result.run_dir / "frozen_params.json", dev_manifest


def final(tmp_path: Path, frozen: Path, test_manifest: Path | None = None, **kwargs):
    if test_manifest is None:
        test_manifest = h.write_final_manifest(tmp_path / "lab")
    config = fe.FinalConfig(test_manifest_path=test_manifest, frozen_params_path=frozen,
                            output_root=tmp_path / "final", run_id=kwargs.pop("run_id", "f1"),
                            now=kwargs.pop("now", RUN_NOW), commit=kwargs.pop("commit", "testcommit"), **kwargs)
    return fe.run_final(config)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def metric_index(result) -> dict[tuple[str, str, str], dict[str, str]]:
    rows = read_csv(result.run_dir / "metrics.csv")
    return {(row["scope_type"], row["scope"], row["algorithm"]): row for row in rows}


def confusion_of(row: dict[str, str]) -> tuple[int, int, int, int]:
    return int(row["tp"]), int(row["fp"]), int(row["tn"]), int(row["fn"])


def manifest_with(tmp_path: Path, mutate, *, collected_at: str = "2026-11-02T10:00:00Z") -> Path:
    """Dựng manifest test từ bộ test tính tay rồi cho ``mutate(runs)`` chỉnh các mục ``runs``."""
    runs = h.final_runs(tmp_path / "lab", collected_at=collected_at)
    mutate(runs)
    return h.write_manifest(tmp_path / "lab" / "test_manifest.json", h.manifest_doc("test", runs))


def resign(data: dict) -> str:
    """Giả lập người cố ý sửa rồi tính lại mã băm (để thử các kiểm tra phía sau mã băm)."""
    body = {k: v for k, v in data.items() if k != "content_sha256"}
    return json.dumps({**body, "content_sha256": lm.sha256_hex(lm.canonical_json(body))}, ensure_ascii=False, indent=2)


def mutate_and_resign(path: Path, change) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(resign(data), encoding="utf-8")


# --------------------------------------------------------------------------
# Kết quả đúng theo tính tay
# --------------------------------------------------------------------------
def test_overall_confusion_matches_hand_calculation(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen)
    for algorithm, expected in EXPECTED_CONFUSION.items():
        c = result.evaluations[Algorithm(algorithm)].confusion
        assert (c.tp, c.fp, c.tn, c.fn) == expected, algorithm
    rows = metric_index(result)
    for algorithm, expected in EXPECTED_CONFUSION.items():
        assert confusion_of(rows[("all", "all", algorithm)]) == expected


def test_overall_metrics_and_latency_match_hand_calculation(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    rows = metric_index(final(tmp_path, frozen))
    sw, cusum, trw = rows[("all", "all", "SW")], rows[("all", "all", "CUSUM")], rows[("all", "all", "TRW")]
    assert (float(sw["recall"]), float(sw["precision"]), float(sw["f1"])) == (0.5, 0.5, 0.5)
    assert float(sw["fpr"]) == pytest.approx(1 / 3)
    assert float(sw["latency_median_ns"]) == 3 * SEC and sw["latency_detected"] == "1" and sw["missed"] == "1"
    assert float(trw["recall"]) == 0.5 and float(trw["fpr"]) == pytest.approx(2 / 3)
    assert float(trw["precision"]) == pytest.approx(1 / 3) and float(trw["f1"]) == pytest.approx(0.4)
    assert float(trw["latency_median_ns"]) == 2.8 * SEC
    assert float(cusum["recall"]) == 0.0 and float(cusum["fpr"]) == 0.0 and float(cusum["f1"]) == 0.0
    assert cusum["precision"] == "N/A" and cusum["latency_median_ns"] == "N/A"      # mẫu số 0 là N/A, khác 0
    assert (cusum["missed"], cusum["latency_detected"]) == ("2", "0")


def test_counts_columns_n_runs_n_units(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    row = metric_index(final(tmp_path, frozen))[("all", "all", "SW")]
    assert (row["n_runs"], row["n_units"], row["n_scan"], row["n_normal"]) == ("3", "5", "2", "3")
    assert row["excluded_unknown"] == "1"          # Z3 bị loại khỏi chấm điểm
    assert row["unlabeled_pairs"] == "1"           # W3 không có nhãn


def test_results_equal_independent_core_computation(tmp_path: Path) -> None:
    """Đối chiếu với tính độc lập: analyze_pcap + evaluate_runs gọi thẳng với đúng cấu hình khóa."""
    frozen_path, _ = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")
    result = final(tmp_path, frozen_path, test_manifest)
    frozen = ps.load_frozen(frozen_path)
    manifest = lm.load_manifest(test_manifest)
    runs = []
    for run in manifest.runs:
        analysis = analyze_pcap(run.pcap_path.read_bytes(), tuple(frozen.configs.values()),
                                dedup_interval_ns=frozen.dedup_interval_ns, now=FIXED, commit="x")
        runs.append(EvaluationRun(run.run_id, analysis.results, run.ground_truths))
    expected = evaluate_runs(runs)
    for algorithm in Algorithm:
        assert result.evaluations[algorithm].units == expected[algorithm].units
        assert result.evaluations[algorithm].confusion == expected[algorithm].confusion


def test_units_csv_lists_every_labeled_unit_with_outcome_and_latency(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen)
    rows = read_csv(result.run_dir / "units.csv")
    assert len(rows) == 15                                  # 5 đơn vị có nhãn scan/normal x 3 thuật toán; Z3 và W3 vắng
    assert {row["dst"] for row in rows} == {"10.0.9.1"} and "10.0.4.1" not in {row["src"] for row in rows}
    pick = {(row["algorithm"], row["src"]): row for row in rows}
    sw_x1 = pick[("SW", "10.0.2.1")]
    assert (sw_x1["label"], sw_x1["outcome"], sw_x1["latency_ns"]) == ("scan", "TP", str(3 * SEC))
    assert sw_x1["alert_ns"] == str(h.ns(3000)) and sw_x1["data_origin"] == "synthetic"
    assert (sw_x1["scenario_kind"], sw_x1["scenario_ports"], sw_x1["scenario_port_state"]) == ("scan", "7", "open")
    assert pick[("SW", "10.0.3.2")]["outcome"] == "FP" and pick[("SW", "10.0.3.2")]["latency_ns"] == ""
    trw_y3 = pick[("TRW", "10.0.3.3")]
    assert (trw_y3["outcome"], trw_y3["alert_ns"], trw_y3["scenario_kind"]) == ("FP", str(h.ns(1300)), "normal")
    assert trw_y3["scenario_ports"] == ""                   # null hiện thành ô trống ở CSV


# --------------------------------------------------------------------------
# Nhóm theo kịch bản
# --------------------------------------------------------------------------
def test_group_rows_match_hand_calculation(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    rows = metric_index(final(tmp_path, frozen))
    cell_open = "kind=scan|ports=7|rate_pps=2|port_state=open"
    cell_closed = "kind=scan|ports=3|rate_pps=2|port_state=closed"
    cell_normal = "kind=normal|ports=null|rate_pps=null|port_state=null"
    expected = {
        ("cell", cell_open, "SW"): (1, 0, 1, 0), ("cell", cell_open, "TRW"): (1, 0, 1, 0),
        ("cell", cell_open, "CUSUM"): (0, 0, 1, 1),
        ("cell", cell_closed, "SW"): (0, 1, 0, 1), ("cell", cell_closed, "TRW"): (0, 1, 0, 1),
        ("cell", cell_closed, "CUSUM"): (0, 0, 1, 1),
        ("cell", cell_normal, "SW"): (0, 0, 1, 0), ("cell", cell_normal, "TRW"): (0, 1, 0, 0),
        ("kind", "scan", "SW"): (1, 1, 1, 1), ("kind", "scan", "TRW"): (1, 1, 1, 1),
        ("kind", "normal", "SW"): (0, 0, 1, 0), ("kind", "normal", "TRW"): (0, 1, 0, 0),
        ("ports", "7", "SW"): (1, 0, 1, 0), ("ports", "3", "SW"): (0, 1, 0, 1), ("ports", "null", "TRW"): (0, 1, 0, 0),
        ("rate_pps", "2", "SW"): (1, 1, 1, 1), ("rate_pps", "null", "SW"): (0, 0, 1, 0),
        ("port_state", "open", "TRW"): (1, 0, 1, 0), ("port_state", "closed", "SW"): (0, 1, 0, 1),
        ("port_state", "null", "CUSUM"): (0, 0, 1, 0),
    }
    for key, confusion in expected.items():
        assert confusion_of(rows[key]) == confusion, key


def test_groups_report_na_not_zero_when_denominator_is_zero(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    rows = metric_index(final(tmp_path, frozen))
    normal_only = rows[("kind", "normal", "SW")]                  # nhóm chỉ có normal: không có scan -> Recall N/A
    assert normal_only["recall"] == "N/A" and normal_only["f1"] == "N/A" and normal_only["precision"] == "N/A"
    assert float(normal_only["fpr"]) == 0.0                       # FPR tính được và bằng 0 thật
    trw_normal = rows[("kind", "normal", "TRW")]
    assert trw_normal["recall"] == "N/A" and float(trw_normal["fpr"]) == 1.0 and float(trw_normal["precision"]) == 0.0


def test_groups_carry_their_own_sample_sizes(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    rows = metric_index(final(tmp_path, frozen))
    sizes = {key[:2]: (row["n_runs"], row["n_units"], row["n_scan"], row["n_normal"])
             for key, row in rows.items() if key[2] == "SW"}
    assert sizes[("all", "all")] == ("3", "5", "2", "3")
    assert sizes[("kind", "scan")] == ("2", "4", "2", "2") and sizes[("kind", "normal")] == ("1", "1", "0", "1")
    assert sizes[("ports", "7")] == ("1", "2", "1", "1") and sizes[("ports", "null")] == ("1", "1", "0", "1")
    assert sizes[("rate_pps", "2")] == ("2", "4", "2", "2")


def test_scenario_groups_structure_and_order() -> None:
    manifest_runs = []
    for run_id, scenario in [("r1", {"kind": "scan", "ports": 7, "rate_pps": 2, "port_state": "open"}),
                             ("r2", {"kind": "scan", "ports": 3, "rate_pps": 2, "port_state": "closed"}),
                             ("r3", {"kind": "normal", "ports": None, "rate_pps": None, "port_state": None})]:
        manifest_runs.append(type("R", (), {"run_id": run_id, "scenario": lm.Scenario(**scenario)})())
    groups = fe.scenario_groups(manifest_runs)
    names = [(kind, scope) for kind, scope, _ in groups]
    assert names == [
        ("cell", "kind=normal|ports=null|rate_pps=null|port_state=null"),
        ("cell", "kind=scan|ports=3|rate_pps=2|port_state=closed"),
        ("cell", "kind=scan|ports=7|rate_pps=2|port_state=open"),
        ("kind", "normal"), ("kind", "scan"),
        ("ports", "3"), ("ports", "7"), ("ports", "null"),
        ("rate_pps", "2"), ("rate_pps", "null"),
        ("port_state", "closed"), ("port_state", "null"), ("port_state", "open"),
    ]
    members = {(kind, scope): [r.run_id for r in runs] for kind, scope, runs in groups}
    assert members[("kind", "scan")] == ["r1", "r2"] and members[("rate_pps", "2")] == ["r1", "r2"]
    assert members[("ports", "null")] == ["r3"] and members[("kind", "normal")] == ["r3"]


def _fake_runs(*scenarios: dict):
    return [type("R", (), {"run_id": f"r{i}", "scenario": lm.Scenario(**s)})() for i, s in enumerate(scenarios, 1)]


def _scan(ports, rate, state="closed"):
    return {"kind": "scan", "ports": ports, "rate_pps": rate, "port_state": state}


def test_integer_valued_float_joins_the_integer_group() -> None:
    groups = fe.scenario_groups(_fake_runs(_scan(7, 2), _scan(7.0, 2.0), _scan(3, 2.0)))
    members = {(kind, scope): [r.run_id for r in runs] for kind, scope, runs in groups}
    assert members[("rate_pps", "2")] == ["r1", "r2", "r3"]                 # 2 và 2.0 cùng một nhóm
    assert members[("ports", "7")] == ["r1", "r2"]                           # ports 7.0 cùng nhóm với 7
    assert not any(scope.startswith("2.") for kind, scope in members if kind == "rate_pps")
    assert members[("cell", "kind=scan|ports=7|rate_pps=2|port_state=closed")] == ["r1", "r2"]
    assert fe._normalize("rate_pps", 2.0) == 2 and isinstance(fe._normalize("rate_pps", 2.0), int)
    assert fe._normalize("rate_pps", 2.5) == 2.5 and fe._normalize("kind", "scan") == "scan"


def test_non_integer_float_keeps_its_own_group_and_numeric_order() -> None:
    groups = fe.scenario_groups(_fake_runs(_scan(10, 10), _scan(2, 2.5), _scan(2, 2), _scan(None, None)))
    order = lambda field: [scope for kind, scope, _ in groups if kind == field]
    assert order("rate_pps") == ["2", "2.5", "10", "null"]                    # thứ tự SỐ (2 < 2.5 < 10), null cuối
    assert order("ports") == ["2", "10", "null"]                              # không phải "10" < "2" như khi sắp theo chuỗi
    cells = [scope for kind, scope, _ in groups if kind == "cell"]
    assert cells == ["kind=scan|ports=2|rate_pps=2|port_state=closed", "kind=scan|ports=2|rate_pps=2.5|port_state=closed",
                     "kind=scan|ports=10|rate_pps=10|port_state=closed", "kind=scan|ports=null|rate_pps=null|port_state=closed"]


def test_group_order_end_to_end_with_float_manifest_values(tmp_path: Path) -> None:
    def floats(runs):
        runs[0]["scenario"]["rate_pps"] = 2.0          # t1 ghi 2.0, t2 ghi 2: phải cùng một nhóm

    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen, manifest_with(tmp_path, floats))
    scopes = [row["scope"] for row in read_csv(result.run_dir / "metrics.csv") if row["scope_type"] == "rate_pps"]
    assert sorted(set(scopes)) == ["2", "null"] and "2.0" not in scopes
    sw = metric_index(result)[("rate_pps", "2", "SW")]
    assert (sw["n_runs"], sw["n_units"]) == ("2", "4")


def test_forged_frozen_claims_flag_is_rejected_by_final(tmp_path: Path) -> None:
    """Tệp khóa làm giả: dev tổng hợp nhưng cờ claims_allowed=true, hash tính lại -> final từ chối (không ghi claims_allowed=true)."""
    frozen, _ = freeze(tmp_path)
    mutate_and_resign(frozen, lambda d: d.update(claims_allowed=True))
    with pytest.raises(lm.ExperimentError, match="mâu thuẫn"):
        final(tmp_path, frozen, h.write_final_manifest(tmp_path / "lab", origin="lab"))
    assert not (tmp_path / "final").exists()


def test_forged_origin_counts_in_frozen_file_are_rejected_by_final(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    mutate_and_resign(frozen, lambda d: d.update(data_origin_counts={"lab": 1, "x": 1}, claims_allowed=False))
    with pytest.raises(lm.ExperimentError, match="nguồn dữ liệu lạ: x"):
        final(tmp_path, frozen)
    assert not (tmp_path / "final").exists()


def test_final_claims_follow_recomputed_flag_with_lab_dev_and_synthetic_test(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path, origin="lab")
    mutate_and_resign(frozen, lambda d: d.update(claims_note="ghi chú tự sửa"))     # chỉ đổi ghi chú, cờ vẫn đúng
    result = final(tmp_path, frozen)
    assert result.metadata["claims_allowed"] is False and len(result.metadata["claims_reasons"]) == 1
    assert "ghi chú tự sửa" not in result.metadata["claims_note"]


def test_metadata_limitations_cover_forgery_and_near_duplicate_caveats(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    text = " ".join(final(tmp_path, frozen).metadata["limitations"])
    assert "chữ ký số" in text and "frozen_at" in text and "MỘT lần" in text and "gần trùng" in text


def test_metadata_lists_scenario_group_membership(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    groups = {(g["scope_type"], g["scope"]): g["runs"] for g in final(tmp_path, frozen).metadata["scenario_groups"]}
    assert groups[("kind", "scan")] == ["test_t1", "test_t2"] and groups[("ports", "null")] == ["test_t3"]


# --------------------------------------------------------------------------
# Tham số khóa là nguồn duy nhất; nhãn chỉ từ manifest
# --------------------------------------------------------------------------
def test_frozen_parameters_drive_the_results(tmp_path: Path) -> None:
    """Khóa SW K=3 thay vì K=6 thì kết quả SW phải đổi: X1 TP, X2 TP (3>=3), Y1 TN, Y2 FP, Y3 FP (4>=3)."""
    frozen, _ = freeze(tmp_path, sw=A)
    result = final(tmp_path, frozen)
    c = result.evaluations[Algorithm.SW].confusion
    assert (c.tp, c.fp, c.tn, c.fn) == (2, 2, 1, 0)
    assert result.metadata["frozen_params"]["params"]["SW"]["threshold"] == 3


def test_analysis_uses_frozen_configs_and_frozen_dedup_interval(tmp_path: Path, monkeypatch) -> None:
    frozen_path, _ = freeze(tmp_path, dedup_interval_ns=7 * SEC)
    frozen = ps.load_frozen(frozen_path)
    calls = []
    real = fe.analyze_pcap

    def spy(data, configs, **kwargs):
        calls.append((tuple(configs), kwargs))
        return real(data, configs, **kwargs)

    monkeypatch.setattr(fe, "analyze_pcap", spy)
    result = final(tmp_path, frozen_path)
    assert len(calls) == 3
    for configs, kwargs in calls:
        assert {c.algorithm_id: c for c in configs} == frozen.configs
        assert kwargs["dedup_interval_ns"] == 7 * SEC and kwargs["now"] == RUN_NOW and kwargs["commit"] == "testcommit"
    assert result.metadata["frozen_params"]["dedup_interval_ns"] == 7 * SEC


def test_each_pcap_is_read_once_and_hash_verified(tmp_path: Path, monkeypatch) -> None:
    frozen, _ = freeze(tmp_path)
    reads = []
    real = fe.read_pcap_bytes
    monkeypatch.setattr(fe, "read_pcap_bytes", lambda run: reads.append(run.run_id) or real(run))
    final(tmp_path, frozen)
    assert reads == ["test_t1", "test_t2", "test_t3"]


def test_labels_come_only_from_the_manifest(tmp_path: Path) -> None:
    """Đổi nhãn X1 trong manifest thành normal thì cảnh báo của SW trên X1 thành FP: nhãn không suy từ detector."""
    def relabel(runs):
        runs[0]["labels"][0] = h.label(*h.X1, "normal")
        runs[0]["scenario"] = {"kind": "normal", "ports": None, "rate_pps": None, "port_state": None}

    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen, manifest_with(tmp_path, relabel))
    c = result.evaluations[Algorithm.SW].confusion
    assert (c.tp, c.fp, c.tn, c.fn) == (0, 2, 2, 1)         # X1 FP, Y2 FP, Y1/Y3 TN, X2 (vẫn scan, SW không cảnh báo) FN


def test_alert_outside_label_window_is_not_counted_and_warned(tmp_path: Path) -> None:
    """Y3 có cửa sổ nhãn kết thúc lúc 1000 ms; cảnh báo TRW lúc 1300 ms nằm ngoài cửa sổ nên Y3 thành TN."""
    def narrow(runs):
        runs[2]["labels"][0] = h.label(*h.Y3, "normal", end_ms=1000)

    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen, manifest_with(tmp_path, narrow))
    unit = next(u for u in result.evaluations[Algorithm.TRW].units if u.pair == h.Y3)
    assert unit.outcome.value == "TN" and unit.alert_outside_window is True
    row = metric_index(result)[("all", "all", "TRW")]
    assert row["alerts_outside_window"] == "1" and confusion_of(row) == (1, 1, 2, 1)
    flags = {(u["algorithm"], u["src"]): u["alert_outside_window"] for u in read_csv(result.run_dir / "units.csv")}
    assert flags[("TRW", "10.0.3.3")] == "1"                       # cờ này cũng phải có trong units.csv
    assert [key for key, value in flags.items() if value == "1"] == [("TRW", "10.0.3.3")]
    warnings = result.metadata["label_window_warnings"]
    assert any("test_t3" in w and "10.0.3.3" in w for w in warnings)


# --------------------------------------------------------------------------
# Từ chối: sai tập, tệp khóa bị sửa, rò rỉ dữ liệu, sai thứ tự thời gian
# --------------------------------------------------------------------------
def test_refuses_dev_manifest_as_test_input(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    other_dev = h.write_dev_manifest(tmp_path / "other_dev")
    with pytest.raises(lm.ExperimentError, match="chỉ dùng manifest 'test'"):
        final(tmp_path, frozen, other_dev)
    assert not (tmp_path / "final").exists()


@pytest.mark.parametrize("name, change", [
    ("đổi ngưỡng SW", lambda d: d["params"]["SW"].update(threshold=1)),
    ("đổi frozen_at", lambda d: d.update(frozen_at="2020-01-01T00:00:00Z")),
    ("đổi dedup", lambda d: d.update(dedup_interval_ns=0)),
    ("xóa dev_run_ids", lambda d: d.update(dev_run_ids=["x"])),
    ("thêm trường", lambda d: d.update(extra=1)),
    ("sai mã băm tự thân", lambda d: d.update(content_sha256="0" * 64)),
])
def test_refuses_tampered_frozen_file(tmp_path: Path, name: str, change) -> None:
    frozen, _ = freeze(tmp_path)
    data = json.loads(frozen.read_text(encoding="utf-8"))
    change(data)
    frozen.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(lm.ExperimentError, match="không còn nguyên vẹn"):
        final(tmp_path, frozen)
    assert not (tmp_path / "final").exists()


def test_refuses_missing_frozen_file(tmp_path: Path) -> None:
    with pytest.raises(lm.ExperimentError, match="Không đọc được"):
        final(tmp_path, tmp_path / "khong_co" / "frozen_params.json")
    assert not (tmp_path / "final").exists()


def test_refuses_test_run_id_that_exists_in_dev(tmp_path: Path) -> None:
    def rename(runs):
        runs[0]["run_id"] = "dev_d1"

    frozen, _ = freeze(tmp_path)
    with pytest.raises(lm.ExperimentError, match=r"Rò rỉ dữ liệu.*run_id trùng: dev_d1"):
        final(tmp_path, frozen, manifest_with(tmp_path, rename))
    assert not (tmp_path / "final").exists()


def test_refuses_test_pcap_identical_to_a_dev_pcap(tmp_path: Path) -> None:
    def leak(runs):
        runs.append(h.run_entry(tmp_path / "lab", "test_leak", h.dev_pcaps()["d1"],
                                [h.label(*h.S1, "scan", scan_start_ms=0)], subdir="test_pcaps",
                                collected_at="2026-11-02T10:00:00Z"))

    frozen, _ = freeze(tmp_path)
    with pytest.raises(lm.ExperimentError, match=r"Rò rỉ dữ liệu.*PCAP \(sha256\) trùng: test_leak"):
        final(tmp_path, frozen, manifest_with(tmp_path, leak))
    assert not (tmp_path / "final").exists()


def test_refuses_when_test_manifest_is_the_frozen_dev_manifest(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")
    sha = lm.sha256_hex(test_manifest.read_bytes())
    mutate_and_resign(frozen, lambda d: d.update(manifest_sha256=sha))       # giả lập: khóa từ chính tệp này
    with pytest.raises(lm.ExperimentError, match="chính là manifest dev"):
        final(tmp_path, frozen, test_manifest)


def test_refuses_collected_before_frozen(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    manifest = manifest_with(tmp_path, lambda runs: None, collected_at="2026-11-01T11:59:59Z")   # 1 giây trước khóa
    with pytest.raises(lm.ExperimentError, match=r"khóa trước khi thu.*test_t1.*test_t3"):
        final(tmp_path, frozen, manifest)
    assert not (tmp_path / "final").exists()


def test_one_early_run_among_valid_ones_is_enough_to_refuse(tmp_path: Path) -> None:
    def early(runs):
        runs[1]["collected_at"] = "2026-10-30T00:00:00Z"

    frozen, _ = freeze(tmp_path)
    with pytest.raises(lm.ExperimentError, match=r"khóa trước khi thu.*test_t2") as info:
        final(tmp_path, frozen, manifest_with(tmp_path, early))
    assert "test_t1" not in str(info.value) and "test_t3" not in str(info.value)


def test_collected_exactly_at_frozen_time_is_accepted(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path, now=datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc))
    result = final(tmp_path, frozen)                          # collected_at = 2026-11-02T10:00:00Z = frozen_at
    protocol = result.metadata["freeze_before_collection"]
    assert protocol["frozen_at"] == protocol["earliest_collected_at"] == "2026-11-02T10:00:00Z"


def test_refuses_collection_time_in_the_future(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    manifest = manifest_with(tmp_path, lambda runs: None, collected_at="2026-11-03T12:00:01Z")  # sau RUN_NOW 1 giây
    with pytest.raises(lm.ExperimentError, match="tương lai"):
        final(tmp_path, frozen, manifest)
    assert not (tmp_path / "final").exists()


def test_collected_exactly_at_run_time_is_accepted(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    manifest = manifest_with(tmp_path, lambda runs: None, collected_at="2026-11-03T12:00:00Z")
    assert final(tmp_path, frozen, manifest).metadata["freeze_before_collection"]["latest_collected_at"] \
        == "2026-11-03T12:00:00Z"


def test_dev_manifest_cross_check_passes_and_is_recorded(tmp_path: Path) -> None:
    frozen, dev = freeze(tmp_path)
    result = final(tmp_path, frozen, dev_manifest_path=dev)
    assert result.metadata["dev_manifest_check"] == {"provided": True, "sha256_matches_frozen": True}
    no_dev = final(tmp_path, frozen, run_id="f2")
    assert no_dev.metadata["dev_manifest_check"] == {"provided": False, "sha256_matches_frozen": None}


def test_dev_manifest_changed_after_freezing_is_refused(tmp_path: Path) -> None:
    frozen, dev = freeze(tmp_path)
    dev.write_bytes(dev.read_bytes() + b"\n")                   # đổi một byte sau khi khóa
    with pytest.raises(lm.ExperimentError, match="Manifest dev đã thay đổi sau khi khóa"):
        final(tmp_path, frozen, dev_manifest_path=dev)
    assert not (tmp_path / "final").exists()


def test_dev_manifest_path_must_point_to_a_dev_manifest(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")
    with pytest.raises(lm.ExperimentError, match="cần manifest 'dev'"):
        final(tmp_path, frozen, test_manifest, dev_manifest_path=test_manifest)


def test_refuses_wrong_pcap_hash_and_corrupt_pcap(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    manifest = h.write_final_manifest(tmp_path / "lab")
    (tmp_path / "lab" / "test_pcaps" / "test_t2.pcap").write_bytes(b"da bi sua")
    with pytest.raises(lm.ExperimentError, match="sha256"):
        final(tmp_path, frozen, manifest)

    def corrupt(runs):
        runs[0] = h.run_entry(tmp_path / "c" / "lab", "test_t1", b"khong phai pcap", [h.label(*h.X1, "scan", scan_start_ms=0)],
                              subdir="test_pcaps", collected_at="2026-11-02T10:00:00Z")

    with pytest.raises(lm.ExperimentError, match=r"test_t1.*không đọc được"):
        final(tmp_path, frozen, manifest_with(tmp_path / "c", corrupt))
    assert not (tmp_path / "final").exists()


def test_refuses_public_origin_in_test_manifest(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)

    def public(runs):
        runs[0]["data_origin"] = "public"

    with pytest.raises(lm.ManifestError, match="public"):
        final(tmp_path, frozen, manifest_with(tmp_path, public))


# --------------------------------------------------------------------------
# claims_allowed
# --------------------------------------------------------------------------
def test_synthetic_test_data_forbids_claims(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path, origin="lab")                        # dev "lab" chỉ để thử đường đi của mã
    result = final(tmp_path, frozen)                                  # test tổng hợp
    assert result.metadata["claims_allowed"] is False
    assert len(result.metadata["claims_reasons"]) == 1
    assert result.metadata["claims_reasons"][0].startswith("Tập test: ") and "tổng hợp" in result.metadata["claims_note"]
    assert result.metadata["data_origin_counts"] == {"test": {"synthetic": 3}, "dev": {"lab": 2}}


def test_synthetic_dev_data_also_forbids_claims(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)                                      # dev tổng hợp
    manifest = h.write_final_manifest(tmp_path / "lab", origin="lab")
    result = final(tmp_path, frozen, manifest)
    assert result.metadata["claims_allowed"] is False
    assert [r.split(":")[0] for r in result.metadata["claims_reasons"]] == ["Tập dev dùng để khóa tham số"]


def test_both_synthetic_gives_two_reasons(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen)
    assert result.metadata["claims_allowed"] is False and len(result.metadata["claims_reasons"]) == 2
    assert "Tập test" in result.metadata["claims_note"] and "Tập dev" in result.metadata["claims_note"]


def test_lab_on_both_sides_allows_claims(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path, origin="lab")
    manifest = h.write_final_manifest(tmp_path / "lab", origin="lab")
    result = final(tmp_path, frozen, manifest)
    assert result.metadata["claims_allowed"] is True
    assert result.metadata["claims_note"] is None and result.metadata["claims_reasons"] == []


# --------------------------------------------------------------------------
# Ghi kết quả
# --------------------------------------------------------------------------
def test_output_files_are_exactly_the_three_expected(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen)
    assert result.run_dir == tmp_path / "final" / "f1"
    assert sorted(p.name for p in result.run_dir.iterdir()) == ["metadata.json", "metrics.csv", "units.csv"]
    assert sorted(p.name for p in (tmp_path / "final").iterdir()) == ["f1"]
    assert b"\r" not in (result.run_dir / "metadata.json").read_bytes()


def test_metrics_csv_header_has_no_pass_fail_columns(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen)
    with (result.run_dir / "metrics.csv").open(encoding="utf-8", newline="") as handle:
        header = next(csv.reader(handle))
    assert tuple(header) == fe.METRIC_COLUMNS
    assert not any(word in column for column in header for word in ("pass", "fail", "threshold", "verdict"))


def test_metrics_csv_row_count_is_groups_times_algorithms(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    result = final(tmp_path, frozen)
    # "all" + 3 cell + kind 2 + ports 3 + rate_pps 2 + port_state 3 = 14 phạm vi, mỗi phạm vi 3 thuật toán
    assert len(read_csv(result.run_dir / "metrics.csv")) == 14 * 3
    assert len(result.metric_rows) == 42


def test_does_not_overwrite_existing_result_directory(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    first = final(tmp_path, frozen, run_id="same")
    before = {p.name: p.read_bytes() for p in first.run_dir.iterdir()}
    with pytest.raises(lm.ExperimentError, match="không ghi đè"):
        final(tmp_path, frozen, run_id="same")
    assert {p.name: p.read_bytes() for p in first.run_dir.iterdir()} == before
    assert sorted(p.name for p in (tmp_path / "final").iterdir()) == ["same"]


@pytest.mark.parametrize("failing", ["write_csv", "json_text"])
def test_failure_midway_leaves_no_partial_directory(tmp_path: Path, monkeypatch, failing: str) -> None:
    frozen, _ = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")

    def boom(*args, **kwargs):
        raise OSError("đĩa đầy (giả lập)")

    monkeypatch.setattr(fe, failing, boom)
    with pytest.raises(OSError, match="đĩa đầy"):
        final(tmp_path, frozen, test_manifest)
    out = tmp_path / "final"
    assert not out.exists() or list(out.iterdir()) == []


def test_failure_after_two_files_are_written_still_cleans_up(tmp_path: Path, monkeypatch) -> None:
    frozen, _ = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")
    real = Path.write_bytes

    def flaky(self, *args, **kwargs):
        if self.name == "metadata.json":
            raise OSError("không ghi được metadata (giả lập)")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_bytes", flaky)
    with pytest.raises(OSError, match="metadata"):
        final(tmp_path, frozen, test_manifest)
    assert list((tmp_path / "final").iterdir()) == []         # metrics.csv và units.csv đã ghi cũng bị dọn


def test_run_does_not_modify_inputs(tmp_path: Path) -> None:
    frozen, dev = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")
    watched = [frozen, dev, test_manifest, *sorted((tmp_path / "lab" / "test_pcaps").iterdir())]
    before = {p: p.read_bytes() for p in watched}
    final(tmp_path, frozen, test_manifest, dev_manifest_path=dev)
    assert {p: p.read_bytes() for p in watched} == before


def test_run_id_defaults_to_utc_timestamp_and_is_validated(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    config = fe.FinalConfig(h.write_final_manifest(tmp_path / "lab"), frozen, tmp_path / "final", now=RUN_NOW,
                            commit="c")
    assert fe.run_final(config).run_dir.name == "20261103T120000Z"
    for bad in ("", "..", "a/b", "CON", ".tmp", 7):
        with pytest.raises((lm.ExperimentError, ConfigError)):
            fe.FinalConfig(tmp_path / "m.json", frozen, tmp_path / "o", run_id=bad)


def test_final_config_requires_timezone_aware_now(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="múi giờ"):
        fe.FinalConfig(tmp_path / "m.json", tmp_path / "f.json", tmp_path / "o", now=datetime(2026, 11, 3))
    config = fe.FinalConfig("m.json", "f.json", "o", dev_manifest_path="d.json", pcap_base_dir="p")
    assert all(isinstance(getattr(config, name), Path) for name in
               ("test_manifest_path", "frozen_params_path", "output_root", "dev_manifest_path", "pcap_base_dir"))


# --------------------------------------------------------------------------
# Metadata
# --------------------------------------------------------------------------
def test_metadata_contents(tmp_path: Path) -> None:
    frozen_path, dev = freeze(tmp_path)
    test_manifest = h.write_final_manifest(tmp_path / "lab")
    result = final(tmp_path, frozen_path, test_manifest, dev_manifest_path=dev)
    meta = json.loads((result.run_dir / "metadata.json").read_text(encoding="utf-8"))
    assert meta == json.loads(json.dumps(result.metadata))        # tệp ghi đúng như dữ liệu trả về
    frozen = ps.load_frozen(frozen_path)
    assert meta["final_schema_version"] == fe.FINAL_SCHEMA_VERSION == 1
    assert (meta["run_id"], meta["created_at"]) == ("f1", "2026-11-03T12:00:00Z")
    assert meta["test_manifest"]["sha256"] == lm.sha256_hex(test_manifest.read_bytes())
    assert meta["test_manifest"]["set_name"] == "test"
    assert meta["frozen_params"]["file_sha256"] == frozen.file_sha256 == lm.sha256_hex(frozen_path.read_bytes())
    assert meta["frozen_params"]["content_sha256"] == frozen.data["content_sha256"]
    assert meta["frozen_params"]["dev_manifest_sha256"] == lm.sha256_hex(dev.read_bytes())
    assert meta["frozen_params"]["frozen_at"] == "2026-11-01T12:00:00Z"
    assert meta["frozen_params"]["search_run_id"] == "s1" and meta["frozen_params"]["commit_when_frozen"] == "testcommit"
    assert set(meta["frozen_params"]["params"]) == {"SW", "CUSUM", "TRW"}
    assert meta["frozen_params"]["selection"]["SW"]["grid_position"] == 0
    assert [item["run_id"] for item in meta["inputs"]] == ["test_t1", "test_t2", "test_t3"]
    assert meta["inputs"][0]["sha256"] == lm.sha256_hex((tmp_path / "lab" / "test_pcaps" / "test_t1.pcap").read_bytes())
    assert meta["inputs"][0]["packet_count"] == 9 and meta["inputs"][0]["scenario"]["ports"] == 7
    assert meta["unit_counts"] == {"scan": 2, "normal": 3, "unknown": 1}
    assert meta["git"]["commit"] == "testcommit"
    assert meta["freeze_before_collection"]["satisfied"] is True
    assert meta["freeze_before_collection"]["rule"].startswith("mọi run test phải có collected_at >= frozen_at")
    assert meta["freeze_before_collection"]["earliest_collected_at"] == "2026-11-02T10:00:00Z"
    assert meta["freeze_before_collection"]["leak_check"]["dev_run_count"] == 2
    assert set(meta["environment"]) >= {"python", "platform"} or meta["environment"]
    assert len(meta["limitations"]) == len(fe.LIMITATIONS) >= 4
    assert meta["no_pass_fail_note"] == fe.NO_PASS_FAIL_NOTE and "N/A" in meta["na_note"]


def test_metadata_has_no_pass_fail_verdict(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    text = json.dumps(final(tmp_path, frozen).metadata, ensure_ascii=False)
    for key in ('"passed"', '"verdict"', '"threshold_met"', '"acceptable"'):
        assert key not in text


def test_git_commit_falls_back_to_real_source_commit_when_not_given(tmp_path: Path, monkeypatch) -> None:
    frozen, _ = freeze(tmp_path)
    monkeypatch.setattr(fe, "source_commit", lambda: {"commit": "abc123+dirty", "working_tree_dirty": True})
    config = fe.FinalConfig(h.write_final_manifest(tmp_path / "lab"), frozen, tmp_path / "final", run_id="f9",
                            now=RUN_NOW)
    assert fe.run_final(config).metadata["git"]["commit"] == "abc123+dirty"


def test_progress_messages_are_vietnamese(tmp_path: Path) -> None:
    frozen, _ = freeze(tmp_path)
    messages = []
    config = fe.FinalConfig(h.write_final_manifest(tmp_path / "lab"), frozen, tmp_path / "final", run_id="f1",
                            now=RUN_NOW, commit="c")
    fe.run_final(config, progress=messages.append)
    assert any("Phân tích run test_t1" in m for m in messages) and any("Tính metric" in m for m in messages)


# --------------------------------------------------------------------------
# main(): hằng số, không đụng repo, lỗi tiếng Việt
# --------------------------------------------------------------------------
PAST_FROZEN = datetime(2026, 10, 21, 0, 0, 0, tzinfo=timezone.utc)      # trước thời điểm thật khi viết test, sau dev (20/10)


def prepare_main(tmp_path: Path, monkeypatch, *, with_dev: bool = True):
    """Dựng dữ liệu dev đã khóa ở quá khứ + test thu ngày 22/10 để main() (dùng giờ thật) chạy được."""
    frozen, dev = freeze(tmp_path, now=PAST_FROZEN)
    labels = tmp_path / "labels"
    labels.mkdir()
    (labels / "frozen_params.json").write_bytes(frozen.read_bytes())    # chép NGUYÊN VẸN
    test_manifest = h.write_final_manifest(tmp_path / "lab", collected_at="2026-10-22T10:00:00Z")
    monkeypatch.setattr(fe, "DEFAULT_TEST_MANIFEST_PATH", test_manifest)
    monkeypatch.setattr(fe, "DEFAULT_FROZEN_PARAMS_PATH", labels / "frozen_params.json")
    monkeypatch.setattr(fe, "DEFAULT_DEV_MANIFEST_PATH", dev if with_dev else tmp_path / "khong_co_dev.json")
    monkeypatch.setattr(fe, "DEFAULT_PCAP_BASE_DIR", tmp_path / "lab")
    monkeypatch.setattr(fe, "DEFAULT_OUTPUT_ROOT", tmp_path / "results")


def snapshot(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")} if root.exists() else set()


def test_main_uses_module_constants_and_writes_only_where_they_point(tmp_path: Path, monkeypatch, capsys) -> None:
    prepare_main(tmp_path, monkeypatch)
    before = (snapshot(h.EXPERIMENTS_DIR), snapshot(h.EXPERIMENTS_DIR.parent / "data"))
    fe.main()
    assert (snapshot(h.EXPERIMENTS_DIR), snapshot(h.EXPERIMENTS_DIR.parent / "data")) == before
    runs = list((tmp_path / "results").iterdir())
    assert len(runs) == 1 and sorted(p.name for p in runs[0].iterdir()) == ["metadata.json", "metrics.csv", "units.csv"]
    meta = json.loads((runs[0] / "metadata.json").read_text(encoding="utf-8"))
    assert meta["dev_manifest_check"]["sha256_matches_frozen"] is True
    out = capsys.readouterr().out
    assert "SW" in out and "TRW" in out and "N/A" in out and "claims_allowed=false" in out
    assert "Đã ghi kết quả vào" in out


def test_main_without_dev_manifest_says_so_and_still_runs(tmp_path: Path, monkeypatch, capsys) -> None:
    prepare_main(tmp_path, monkeypatch, with_dev=False)
    fe.main()
    out = capsys.readouterr().out
    assert "Không thấy manifest dev" in out
    meta = json.loads(next((tmp_path / "results").iterdir()).joinpath("metadata.json").read_text(encoding="utf-8"))
    assert meta["dev_manifest_check"]["provided"] is False


def test_main_reports_missing_inputs_in_vietnamese_and_exits(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(fe, "DEFAULT_TEST_MANIFEST_PATH", tmp_path / "khong_co" / "test_manifest.json")
    monkeypatch.setattr(fe, "DEFAULT_FROZEN_PARAMS_PATH", tmp_path / "khong_co" / "frozen_params.json")
    monkeypatch.setattr(fe, "DEFAULT_DEV_MANIFEST_PATH", tmp_path / "khong_co" / "dev_manifest.json")
    monkeypatch.setattr(fe, "DEFAULT_OUTPUT_ROOT", tmp_path / "results")
    with pytest.raises(SystemExit) as info:
        fe.main()
    assert info.value.code == 1
    assert "LỖI: Không đọc được" in capsys.readouterr().out
    assert not (tmp_path / "results").exists()


def test_main_refuses_leak_with_vietnamese_message(tmp_path: Path, monkeypatch, capsys) -> None:
    prepare_main(tmp_path, monkeypatch)

    def rename(runs):
        runs[0]["run_id"] = "dev_d1"

    monkeypatch.setattr(fe, "DEFAULT_TEST_MANIFEST_PATH",
                        manifest_with(tmp_path, rename, collected_at="2026-10-22T10:00:00Z"))
    with pytest.raises(SystemExit) as info:
        fe.main()
    assert info.value.code == 1 and "LỖI: Rò rỉ dữ liệu" in capsys.readouterr().out
    assert not (tmp_path / "results").exists()


def test_main_survives_cp1252_stdout(tmp_path: Path, monkeypatch) -> None:
    prepare_main(tmp_path, monkeypatch)
    raw = io.BytesIO()
    fake = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stdout", fake)
    fe.main()
    fake.flush()
    assert "Đã ghi kết quả vào" in raw.getvalue().decode("utf-8")


def test_default_paths_point_inside_repo_and_import_creates_nothing(tmp_path: Path) -> None:
    """Năm đường dẫn mặc định nằm trong repo; import module KHÔNG tự tạo tệp/thư mục nào.

    Test không phụ thuộc việc ``data/labels/`` của repo thật đã có dữ liệu (``frozen_params.json``...) hay chưa: nó chép
    các tệp ``experiments/*.py`` sang một "repo giả" trong ``tmp_path`` (chưa có ``data/`` hay ``experiments/results/``),
    import bản sao đó trong một tiến trình con sạch (``python -I``) rồi khẳng định cây thư mục không có thêm gì.
    """
    repo = h.EXPERIMENTS_DIR.parent
    assert fe.DEFAULT_TEST_MANIFEST_PATH == repo / "data" / "labels" / "test_manifest.json"
    assert fe.DEFAULT_FROZEN_PARAMS_PATH == repo / "data" / "labels" / "frozen_params.json"
    assert fe.DEFAULT_DEV_MANIFEST_PATH == repo / "data" / "labels" / "dev_manifest.json"
    assert fe.DEFAULT_PCAP_BASE_DIR == repo / "data" / "raw" / "lab"
    assert fe.DEFAULT_OUTPUT_ROOT == repo / "experiments" / "results" / "final"

    fake_repo = tmp_path / "fake_repo"
    fake_experiments = fake_repo / "experiments"
    fake_experiments.mkdir(parents=True)
    for source in h.EXPERIMENTS_DIR.glob("*.py"):
        shutil.copy(source, fake_experiments / source.name)

    def tree() -> set[str]:
        return {str(path.relative_to(fake_repo)) for path in fake_repo.rglob("*")}

    before = tree()
    code = ("import sys; sys.dont_write_bytecode = True; "
            f"sys.path.insert(0, {str(fake_experiments)!r}); "
            "import final_experiment; "
            f"assert str(final_experiment.DEFAULT_OUTPUT_ROOT).startswith({str(fake_repo)!r}), final_experiment.DEFAULT_OUTPUT_ROOT; "
            f"assert str(final_experiment.DEFAULT_FROZEN_PARAMS_PATH).startswith({str(fake_repo)!r}); "
            f"assert str(final_experiment.DEFAULT_TEST_MANIFEST_PATH).startswith({str(fake_repo)!r})")
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr
    assert tree() == before                                    # không thư mục/tệp mới (data/, results/, __pycache__...)
    assert not (fake_repo / "data").exists() and not (fake_experiments / "results").exists()


def test_module_docstring_documents_protocol() -> None:
    doc = fe.__doc__
    for text in ("test", "content_sha256", "rò rỉ", "khóa trước khi thu", "claims_allowed", "N/A", "KHÔNG có ngưỡng",
                 "CHÉP NGUYÊN VẸN"):
        assert text in doc, text
