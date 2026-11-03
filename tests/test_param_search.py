"""Kiểm tra ``experiments/param_search.py`` (P14: tìm tham số trên tập dev và khóa).

Mọi PCAP là dữ liệu TỔNG HỢP dựng bằng byte trong test (xem ``_exp_helpers``), không phải PCAP lab thật. Kết quả
ghi vào ``tmp_path``. Kỳ vọng tính tay nằm trong comment; bộ dữ liệu dev gồm 4 cặp:
  * S1 quét nhanh 8 cổng trong 0,7 s; S2 quét chậm 6 cổng, 2 s một cổng (0..10 s);
  * N1 bình thường 3 cổng trong 0,8 s; N2 bình thường 5 cổng trong 0,8 s.
Điểm SW tối đa: S1 = 8; S2 = 6 (W=30 s) / 5 (W=10 s) / 3 (W=5 s); N1 = 3; N2 = 5.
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
from pcap_builder import ACK, RST, SYN, reply, syn
from portscan_lab.analysis import analyze_pcap
from portscan_lab.evaluate import Confusion
from portscan_lab.models import Algorithm, ConfigError, DetectorConfig
from portscan_lab.pcap import read_pcap

lm = h.load_experiment("lab_manifest")
ps = h.load_experiment("param_search")

NOW = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)
FIXED = datetime(2026, 1, 1, tzinfo=timezone.utc)
SEC = h.SECOND

# Các ứng viên SW (K, W) và ma trận nhầm lẫn tính tay trên bộ dev (TP, FP, TN, FN):
A, B, C = h.sw(3, 30), h.sw(5, 30), h.sw(6, 30)
D, E, F = h.sw(6, 10), h.sw(8, 30), h.sw(32, 30)
#   A K=3,W=30: S1 TP, S2 TP, N1 (3>=3) FP, N2 FP        -> (2,2,0,0): recall 1, FPR 2/2=1, prec 2/4, F1 4/6
#   B K=5,W=30: S1 TP, S2 TP, N1 không, N2 (5>=5) FP     -> (2,1,1,0): recall 1, FPR 1/2, prec 2/3, F1 4/5
#   C K=6,W=30: S1 TP, S2 TP (6>=6), N1/N2 không         -> (2,0,2,0): recall 1, FPR 0, prec 1, F1 1
#   D K=6,W=10: S1 TP, S2 FN (5<6), N1/N2 không          -> (1,0,2,1): recall 1/2, FPR 0, prec 1, F1 2/3
#   E K=8,W=30: S1 TP (8>=8), S2 FN (6<8)                -> (1,0,2,1): giống D
#   F K=32,W=30: không ai đạt                            -> (0,0,2,2): recall 0, FPR 0, prec N/A, F1 0
#   CUSUM h=4,kappa=1,bin 1 s: S1 TP (cổng thứ 5: 5-1=4), S2 FN (mỗi bin 1 cổng -> điểm 0), N1 không (3-1=2),
#        N2 FP (5-1=4)                                   -> (1,1,1,1): F1 1/2
#   TRW timeout 1 s: S1 FN và N1 TN (capture 805 ms ngắn hơn timeout nên CENSORED hết); S2 TP (4 lần TIMEOUT liên
#        tiếp, 4*ln4=5,55 >= ln99=4,60, cảnh báo lúc 6 s+1 s=7 s); N2 FP (4 lần TIMEOUT, cảnh báo lúc 605 ms+1 s)
#                                                         -> (1,1,1,1)
EXPECTED = {"A": (2, 2, 0, 0), "B": (2, 1, 1, 0), "C": (2, 0, 2, 0), "D": (1, 0, 2, 1), "E": (1, 0, 2, 1),
            "F": (0, 0, 2, 2)}


def run(tmp_path: Path, grid, *, run_id: str = "s1", manifest: Path | None = None, **kwargs):
    manifest = manifest or h.write_dev_manifest(tmp_path)
    config = ps.SearchConfig(manifest_path=manifest, output_root=tmp_path / "out", run_id=run_id, grid=grid,
                             now=kwargs.pop("now", NOW), commit=kwargs.pop("commit", "testcommit"), **kwargs)
    return ps.run_search(config)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


FULL = h.tiny_grid(A, B, C, D, E, F)   # chỉ số: A0 B1 C2 D3 E4 F5 CUSUM6 TRW7


# --------------------------------------------------------------------------
# Lưới mặc định
# --------------------------------------------------------------------------
def test_default_grid_has_12_9_16_candidates_with_exact_values() -> None:
    grid = ps.default_grid()
    by_algorithm = {a: [c for c in grid if c.algorithm_id is a] for a in Algorithm}
    assert [len(by_algorithm[a]) for a in (Algorithm.SW, Algorithm.CUSUM, Algorithm.TRW)] == [12, 9, 16]
    assert len(grid) == 37 and len(set(grid)) == 37
    # SW: K ngoài, W trong (K=4: W=5,10,30; K=8: ...)
    assert [(c.threshold, c.window_ns) for c in by_algorithm[Algorithm.SW]] == [
        (k, w * SEC) for k in (4, 8, 16, 32) for w in (5, 10, 30)]
    assert all(c.bin_width_ns is None and c.kappa is None for c in by_algorithm[Algorithm.SW])
    # CUSUM: bin 1 s, kappa ngoài, ngưỡng trong
    assert [(c.kappa, c.threshold, c.bin_width_ns) for c in by_algorithm[Algorithm.CUSUM]] == [
        (kappa, threshold, SEC) for kappa in (0.5, 1, 2) for threshold in (4, 8, 16)]
    # TRW: theta_normal, theta_scan, P_F, timeout (ngoài -> trong); P_D = 0,99
    expected_trw = [(tn, ts, 0.99, pf, t * SEC) for tn in (0.7, 0.8) for ts in (0.2, 0.3)
                    for pf in (0.01, 0.001) for t in (1, 3)]
    assert [(c.theta_normal, c.theta_scan, c.p_detect, c.p_false_alarm, c.response_timeout_ns)
            for c in by_algorithm[Algorithm.TRW]] == expected_trw
    # thứ tự toàn cục: SW rồi CUSUM rồi TRW
    assert [c.algorithm_id for c in grid] == [Algorithm.SW] * 12 + [Algorithm.CUSUM] * 9 + [Algorithm.TRW] * 16
    # SearchConfig lấy lưới mặc định này
    assert ps.SearchConfig(Path("m.json"), Path("o")).grid == grid


def test_default_grid_values_are_ints_in_ns() -> None:
    for config in ps.default_grid():
        for name in ("window_ns", "bin_width_ns", "response_timeout_ns"):
            value = getattr(config, name)
            assert value is None or (type(value) is int and value > 0)


def test_grid_sha256_changes_with_order_and_content() -> None:
    grid = ps.default_grid()
    assert ps.grid_sha256(grid) == ps.grid_sha256(tuple(grid))
    assert ps.grid_sha256(grid) != ps.grid_sha256((grid[1], grid[0], *grid[2:]))
    assert ps.grid_sha256(grid) != ps.grid_sha256(grid[:-1])
    assert len(ps.grid_sha256(grid)) == 64


def test_describe_config_is_readable() -> None:
    assert ps.describe_config(h.sw(8, 10)) == "K=8; W=10s"
    assert ps.describe_config(h.cusum_fixed()) == "bin=1s; kappa=1; h=4"
    assert ps.describe_config(h.trw_fixed()) == ("theta_normal=0.8; theta_scan=0.2; P_D=0.99; P_F=0.01; timeout=1s")
    assert ps.describe_config(DetectorConfig(Algorithm.SW, threshold=1, window_ns=500_000_000)) == "K=1; W=0.5s"


def test_config_round_trip_and_rejections() -> None:
    for config in ps.default_grid():
        assert ps.config_from_dict(config.to_dict()) == config
    good = h.sw(4, 5).to_dict()
    bad_cases = [
        ("không phải dict", [1]),
        ("khóa lạ", {**good, "bogus": 1}),
        ("thuật toán lạ", {**good, "algorithm_id": "XYZ"}),
        ("thiếu tham số", {**good, "window_ns": None}),
        ("tham số của thuật toán khác", {**good, "kappa": 1}),
        ("bool", {**good, "threshold": True}),
        ("chuỗi", {**good, "threshold": "4"}),
        ("version không phải chuỗi", {**good, "version": 1}),
    ]
    for name, data in bad_cases:
        with pytest.raises(lm.ExperimentError):
            ps.config_from_dict(data)


# --------------------------------------------------------------------------
# Chọn ứng viên (hàm thuần trên Confusion; không cần PCAP)
# --------------------------------------------------------------------------
def conf(tp: int, fp: int, tn: int, fn: int) -> Confusion:
    return Confusion(tp, fp, tn, fn)


def test_f1_and_fpr_fractions_by_hand() -> None:
    assert ps.f1_fraction(conf(2, 2, 0, 0)) == pytest.approx(4 / 6) and ps.fpr_fraction(conf(2, 2, 0, 0)) == 1
    assert ps.f1_fraction(conf(1, 0, 2, 1)).__class__.__name__ == "Fraction"   # phân số chính xác, không phải float
    assert ps.f1_fraction(conf(0, 0, 5, 0)) is None and ps.f1_fraction(conf(0, 0, 0, 0)) is None
    assert ps.f1_fraction(conf(0, 1, 0, 0)) == 0           # F1 = 0, hợp lệ (khác None)
    assert ps.fpr_fraction(conf(3, 0, 0, 1)) is None and ps.fpr_fraction(conf(0, 1, 0, 0)) == 1
    assert ps.f1_fraction(conf(3, 1, 9, 2)) == pytest.approx(6 / 9)


def test_select_best_prefers_max_f1() -> None:
    # F1: 4/6, 4/5, 1, 2/3  -> vị trí 2
    pick = ps.select_best([conf(2, 2, 0, 0), conf(2, 1, 1, 0), conf(2, 0, 2, 0), conf(1, 0, 2, 1)])
    assert pick["position"] == 2 and pick["tie_break_step"] == "f1" and pick["tied_on_f1"] == 1
    assert pick["f1"] == 1.0 and pick["fpr"] == 0.0 and "F1 lớn nhất" in pick["reason"]


def test_select_best_max_f1_even_if_fpr_is_worse() -> None:
    # F1 0,8 với FPR 0,5 thắng F1 2/3 với FPR 0: F1 là tiêu chí chính
    assert ps.select_best([conf(1, 0, 2, 1), conf(2, 1, 1, 0)])["position"] == 1


def test_select_best_tie_on_f1_picks_lower_fpr() -> None:
    # F1 cùng 2/3: ứng viên 0 có FPR 1, ứng viên 1 có FPR 0 -> chọn 1
    pick = ps.select_best([conf(2, 2, 0, 0), conf(1, 0, 2, 1)])
    assert pick["position"] == 1 and pick["tie_break_step"] == "fpr"
    assert pick["tied_on_f1"] == 2 and pick["tied_on_f1_and_fpr"] == 1
    assert "FPR nhỏ nhất" in pick["reason"] and "2 ứng viên cùng F1" in pick["reason"]
    # đổi thứ tự thì vẫn chọn ứng viên FPR nhỏ (không phụ thuộc thứ tự lưới)
    assert ps.select_best([conf(1, 0, 2, 1), conf(2, 2, 0, 0)])["position"] == 0


def test_select_best_tie_on_f1_and_fpr_uses_grid_order() -> None:
    same = conf(1, 0, 2, 1)
    pick = ps.select_best([conf(2, 2, 0, 0), same, same, same])
    assert pick["position"] == 1 and pick["tie_break_step"] == "grid_order"
    assert pick["tied_on_f1"] == 4 and pick["tied_on_f1_and_fpr"] == 3 and "đứng trước trong lưới" in pick["reason"]
    assert ps.select_best([same, same])["position"] == 0


def test_select_best_compares_equal_ratios_exactly() -> None:
    # F1 = 2/4 và 4/8 bằng nhau về toán học; FPR 1/2 và 1/4 -> thắng bởi FPR
    first, second = conf(1, 1, 1, 1), conf(2, 2, 6, 2)
    assert ps.f1_fraction(first) == ps.f1_fraction(second)
    assert ps.select_best([first, second])["position"] == 1


def test_select_best_f1_none_ranks_after_any_valid_f1() -> None:
    no_f1 = conf(0, 0, 2, 0)          # mẫu số F1 = 0 nhưng FPR = 0 (rất đẹp)
    zero_f1 = conf(0, 1, 0, 0)        # F1 = 0 hợp lệ, FPR = 1 (xấu)
    pick = ps.select_best([no_f1, zero_f1])
    assert pick["position"] == 1 and pick["f1"] == 0.0 and pick["tie_break_step"] == "f1"
    assert ps.select_best([zero_f1, no_f1])["position"] == 0


def test_select_best_all_f1_none_takes_first_in_grid() -> None:
    pick = ps.select_best([conf(0, 0, 2, 0), conf(0, 0, 5, 0), conf(0, 0, 0, 0)])
    assert pick["position"] == 0 and pick["f1"] is None and pick["tie_break_step"] == "grid_order_no_f1"
    assert pick["tied_on_f1"] == 3 and "N/A" in pick["reason"]


def test_select_best_fpr_none_is_worst_on_tie() -> None:
    # Cả hai có F1 = 2/3; ứng viên 0 có FPR N/A (fp+tn=0), ứng viên 1 có FPR = 2/3 -> chọn 1 dù FPR "có số"
    no_fpr, with_fpr = conf(1, 0, 0, 1), conf(2, 2, 1, 0)
    assert ps.f1_fraction(no_fpr) == ps.f1_fraction(with_fpr) == pytest.approx(2 / 3)
    pick = ps.select_best([no_fpr, with_fpr])
    assert pick["position"] == 1 and pick["tie_break_step"] == "fpr" and pick["fpr"] == pytest.approx(2 / 3)
    # cả hai FPR N/A: hòa -> thứ tự lưới
    assert ps.select_best([no_fpr, no_fpr])["tie_break_step"] == "grid_order"


def test_select_best_rejects_empty() -> None:
    with pytest.raises(lm.ExperimentError, match="Không có ứng viên"):
        ps.select_best([])


# --------------------------------------------------------------------------
# Chạy tìm kiếm: kỳ vọng tính tay
# --------------------------------------------------------------------------
def test_grid_results_match_hand_calculation(tmp_path: Path) -> None:
    result = run(tmp_path, FULL)
    rows = {int(r["candidate_index"]): r for r in read_csv(result.run_dir / "grid_results.csv")}
    assert len(rows) == 8
    for index, name in enumerate("ABCDEF"):
        tp, fp, tn, fn = EXPECTED[name]
        row = rows[index]
        assert (int(row["tp"]), int(row["fp"]), int(row["tn"]), int(row["fn"])) == (tp, fp, tn, fn), name
        assert row["algorithm"] == "SW"
    cusum, trw = rows[6], rows[7]
    assert (cusum["algorithm"], cusum["tp"], cusum["fp"], cusum["tn"], cusum["fn"]) == ("CUSUM", "1", "1", "1", "1")
    assert (trw["algorithm"], trw["tp"], trw["fp"], trw["tn"], trw["fn"]) == ("TRW", "1", "1", "1", "1")
    # chỉ số của A, B, C, D (cột recall/fpr/precision/f1)
    metrics = lambda i: tuple(float(rows[i][k]) for k in ("recall", "fpr", "precision", "f1"))
    assert metrics(0) == pytest.approx((1, 1, 0.5, 4 / 6))
    assert metrics(1) == pytest.approx((1, 0.5, 2 / 3, 0.8))
    assert metrics(2) == pytest.approx((1, 0, 1, 1))
    assert metrics(3) == pytest.approx((0.5, 0, 1, 2 / 3))
    assert metrics(6) == pytest.approx((0.5, 0.5, 0.5, 0.5))
    # F: precision N/A (tp+fp = 0), F1 = 0/(0+0+2) = 0, độ trễ N/A
    assert rows[5]["precision"] == "N/A" and float(rows[5]["f1"]) == 0 and float(rows[5]["recall"]) == 0
    assert rows[5]["latency_median_ns"] == "N/A" and rows[5]["latency_min_ns"] == "N/A"
    assert rows[5]["latency_detected"] == "0" and rows[5]["missed"] == "2"
    # tham số dễ đọc và tham số ns
    assert rows[2]["params"] == "K=6; W=30s" and rows[2]["threshold"] == "6" and rows[2]["window_ns"] == str(30 * SEC)
    assert rows[2]["kappa"] == "" and rows[2]["response_timeout_ns"] == ""
    assert rows[6]["bin_width_ns"] == str(SEC) and rows[6]["kappa"] == "1" and rows[7]["theta_normal"] == "0.8"
    # không có chẩn đoán lạ trên bộ này
    for row in rows.values():
        assert (row["alerts_outside_window"], row["no_detector_result"], row["excluded_unknown"],
                row["unlabeled_pairs"], row["unlabeled_alerted_pairs"]) == ("0",) * 5


def test_latencies_match_hand_calculation(tmp_path: Path) -> None:
    rows = {int(r["candidate_index"]): r for r in read_csv(run(tmp_path, FULL).run_dir / "grid_results.csv")}
    ms = 1_000_000
    # C (K=6): S1 cảnh báo ở SYN thứ 6 (500 ms), S2 ở SYN thứ 6 (10 000 ms); scan_start = 0 -> trễ 500 / 10 000 ms
    assert (rows[2]["latency_min_ns"], rows[2]["latency_max_ns"]) == (str(500 * ms), str(10_000 * ms))
    assert float(rows[2]["latency_median_ns"]) == 5250 * ms and rows[2]["latency_detected"] == "2"
    # A (K=3): 200 ms và 4000 ms -> median 2100 ms;  B (K=5): 400 ms và 8000 ms -> 4200 ms
    assert float(rows[0]["latency_median_ns"]) == 2100 * ms and float(rows[1]["latency_median_ns"]) == 4200 * ms
    # D: chỉ S1 phát hiện (500 ms), 1 FN;  E: S1 ở SYN thứ 8 (700 ms)
    assert (float(rows[3]["latency_median_ns"]), rows[3]["latency_detected"], rows[3]["missed"]) == (500 * ms, "1", "1")
    assert float(rows[4]["latency_median_ns"]) == 700 * ms
    # CUSUM: S1 ở SYN thứ 5 (400 ms); TRW: S2 ở 6 s + timeout 1 s = 7000 ms
    assert float(rows[6]["latency_median_ns"]) == 400 * ms and float(rows[7]["latency_median_ns"]) == 7000 * ms


def test_selects_max_f1_candidate_and_freezes_it(tmp_path: Path) -> None:
    result = run(tmp_path, FULL)
    frozen = json.loads((result.run_dir / "frozen_params.json").read_text(encoding="utf-8"))
    assert frozen["params"]["SW"] == C.to_dict()                       # C có F1 = 1 (lớn nhất)
    assert frozen["params"]["CUSUM"] == h.cusum_fixed().to_dict() and frozen["params"]["TRW"] == h.trw_fixed().to_dict()
    info = frozen["selection"]["SW"]
    assert (info["candidate_index"], info["grid_position"], info["candidates_in_algorithm"]) == (2, 2, 6)
    assert (info["tp"], info["fp"], info["tn"], info["fn"]) == (2, 0, 2, 0)
    assert info["f1"] == 1.0 and info["fpr"] == 0.0 and info["tie_break_step"] == "f1" and info["tied_on_f1"] == 1
    assert "F1 lớn nhất" in info["reason"]
    rows = read_csv(result.run_dir / "grid_results.csv")
    assert [r["candidate_index"] for r in rows if r["selected"] == "1"] == ["2", "6", "7"]
    assert [c.index for c in result.candidates if c.selected] == [2, 6, 7]


def test_tie_on_f1_selects_lower_fpr_end_to_end(tmp_path: Path) -> None:
    # A: F1 2/3, FPR 1; D: F1 2/3, FPR 0 -> chọn D dù A đứng trước
    frozen = run(tmp_path, h.tiny_grid(A, D)).frozen
    assert frozen["params"]["SW"] == D.to_dict()
    assert frozen["selection"]["SW"]["tie_break_step"] == "fpr" and frozen["selection"]["SW"]["tied_on_f1"] == 2


@pytest.mark.parametrize("first, second", [(D, E), (E, D)])
def test_tie_on_f1_and_fpr_selects_earlier_in_grid(tmp_path: Path, first, second) -> None:
    # D và E cùng (1,0,2,1): thắng là ứng viên đứng TRƯỚC trong lưới
    frozen = run(tmp_path, h.tiny_grid(A, first, second)).frozen
    assert frozen["params"]["SW"] == first.to_dict()
    info = frozen["selection"]["SW"]
    assert info["tie_break_step"] == "grid_order" and info["tied_on_f1"] == 3 and info["tied_on_f1_and_fpr"] == 2
    assert info["grid_position"] == 1 and info["candidate_index"] == 1


def test_frozen_file_has_every_field_and_valid_self_hash(tmp_path: Path) -> None:
    result = run(tmp_path, FULL, run_id="s9")
    path = result.run_dir / "frozen_params.json"
    frozen = json.loads(path.read_text(encoding="utf-8"))
    manifest_path = tmp_path / "dev_manifest.json"
    assert set(frozen) == set(ps._FROZEN_KEYS)
    assert frozen["schema"] == "portscan-frozen-params-1" and frozen["set_name"] == "dev"
    assert frozen["search_run_id"] == "s9" and frozen["frozen_at"] == "2026-11-01T12:00:00Z"
    assert frozen["manifest_sha256"] == lm.sha256_hex(manifest_path.read_bytes())
    assert frozen["grid_sha256"] == ps.grid_sha256(FULL) and frozen["grid_size"] == 8
    assert frozen["dedup_interval_ns"] == 2 * SEC and frozen["commit"] == "testcommit"
    assert frozen["data_origin_counts"] == {"synthetic": 2}
    assert frozen["claims_allowed"] is False and "tổng hợp" in frozen["claims_note"]
    assert frozen["dev_run_ids"] == ["dev_d1", "dev_d2"]
    assert frozen["dev_pcap_sha256"] == [lm.sha256_hex(h.dev_pcaps()["d1"]), lm.sha256_hex(h.dev_pcaps()["d2"])]
    assert set(frozen["params"]) == {"SW", "CUSUM", "TRW"}
    assert frozen["content_sha256"] == lm.sha256_hex(lm.canonical_json(
        {k: v for k, v in frozen.items() if k != "content_sha256"}))
    loaded = ps.load_frozen(path)
    assert loaded.configs == {Algorithm.SW: C, Algorithm.CUSUM: h.cusum_fixed(), Algorithm.TRW: h.trw_fixed()}
    assert loaded.frozen_at == NOW and loaded.dedup_interval_ns == 2 * SEC and loaded.search_run_id == "s9"
    assert loaded.file_sha256 == lm.sha256_hex(path.read_bytes())
    assert loaded.dev_run_ids == ("dev_d1", "dev_d2") and loaded.claims_allowed is False
    assert loaded.manifest_sha256 == frozen["manifest_sha256"] and loaded.commit == "testcommit"
    assert loaded.grid_sha256 == frozen["grid_sha256"]


def test_frozen_dedup_interval_and_non_default_value_are_recorded(tmp_path: Path) -> None:
    result = run(tmp_path, FULL, dedup_interval_ns=SEC)
    assert result.frozen["dedup_interval_ns"] == SEC and result.metadata["dedup_interval_ns"] == SEC
    assert ps.load_frozen(result.run_dir / "frozen_params.json").dedup_interval_ns == SEC


def test_metadata_contents(tmp_path: Path) -> None:
    result = run(tmp_path, FULL, run_id="s7")
    meta = json.loads((result.run_dir / "metadata.json").read_text(encoding="utf-8"))
    assert meta == json.loads(json.dumps(result.metadata))
    assert meta["run_id"] == "s7" and meta["created_at"] == "2026-11-01T12:00:00Z" and meta["set_name"] == "dev"
    assert meta["manifest"]["sha256"] == result.frozen["manifest_sha256"] and meta["manifest"]["label_source"]
    assert meta["data_origin_counts"] == {"synthetic": 2} and meta["claims_allowed"] is False
    assert meta["unit_counts"] == {"normal": 2, "scan": 2, "unknown": 0}
    assert meta["grid"] == {"size": 8, "sha256": ps.grid_sha256(FULL),
                            "per_algorithm": {"SW": 6, "CUSUM": 1, "TRW": 1}, "max_trw_timeout_ns": SEC}
    assert [i["run_id"] for i in meta["inputs"]] == ["dev_d1", "dev_d2"]
    assert meta["inputs"][0]["scenario"] == {"kind": "scan", "ports": 8, "rate_pps": 10, "port_state": "closed"}
    assert meta["inputs"][0]["data_origin"] == "synthetic" and meta["inputs"][0]["packet_count"] == 11
    assert meta["frozen_params_file_sha256"] == lm.sha256_hex((result.run_dir / "frozen_params.json").read_bytes())
    assert b"\r" not in (result.run_dir / "frozen_params.json").read_bytes()      # xuống dòng LF trên mọi hệ điều hành
    assert meta["git"]["commit"] == "testcommit" and meta["environment"]["python_version"].startswith("3.12")
    text = " ".join(meta["limitations"])
    assert "ĐẦU TIÊN" in text and "minh họa" in text and "CHƯA" in text
    assert "chữ ký số" in text and "frozen_at" in text and "MỘT lần" in text and "gần trùng" in text
    assert "F1" in meta["selection_rule"] and meta["label_window_warnings"] == []
    assert "N/A" in meta["na_note"]


def test_synthetic_sets_claims_false_but_lab_origin_allows_claims(tmp_path: Path) -> None:
    synthetic = run(tmp_path, FULL, run_id="syn")
    assert synthetic.frozen["claims_allowed"] is False and synthetic.metadata["claims_allowed"] is False
    assert "không phải PCAP lab thật" in synthetic.metadata["claims_note"]
    # Cờ "lab" chỉ để thử logic claims (dữ liệu thực ra vẫn là byte tổng hợp trong test).
    lab_dir = tmp_path / "labcase"
    lab = run(lab_dir, FULL, run_id="lab", manifest=h.write_manifest(
        lab_dir / "m.json", h.manifest_doc("dev", h.dev_runs(lab_dir, origin="lab"))))
    assert lab.frozen["claims_allowed"] is True and lab.frozen["claims_note"] is None
    assert lab.frozen["data_origin_counts"] == {"lab": 2}
    mixed_dir = tmp_path / "mixed"
    runs = h.dev_runs(mixed_dir, origin="lab")
    runs[1]["data_origin"] = "synthetic"
    mixed = run(mixed_dir, FULL, run_id="mix", manifest=h.write_manifest(
        mixed_dir / "m.json", h.manifest_doc("dev", runs)))
    assert mixed.frozen["claims_allowed"] is False and mixed.frozen["data_origin_counts"] == {"lab": 1, "synthetic": 1}


def test_label_window_warnings_are_reported(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    runs[0]["labels"][0]["end_ns"] = h.ns(800)    # S1: SYN cuối 700 ms, nhưng cửa sổ đóng ở 800 ms < min(700+1000, 805)
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    result = run(tmp_path, FULL, manifest=manifest)
    warnings = result.metadata["label_window_warnings"]
    assert len(warnings) == 1 and "dev_d1" in warnings[0] and "10.0.0.1" in warnings[0]
    assert "cảnh báo muộn nhất có thể" in warnings[0]
    # Cảnh báo không phải lỗi: kết quả vẫn được ghi
    assert (result.run_dir / "frozen_params.json").is_file()


def test_label_window_warning_uses_the_largest_trw_timeout_of_the_grid(tmp_path: Path) -> None:
    """S1 có SYN cuối lúc 700 ms; capture kéo dài tới 20 s. Nhãn S1 kết thúc lúc 2500 ms.
    Timeout lớn nhất 3 s -> cảnh báo muộn nhất 3700 ms >= 2500: PHẢI cảnh báo. Chỉ lưới có timeout 1 s (muộn nhất 1700 ms) thì không."""
    pcap = h.pcap_of(h.syns(*h.S1, list(range(1, 9)), [0, 100, 200, 300, 400, 500, 600, 700]),
                     h.syns(*h.N1, [80], [20_000]))
    runs = [h.run_entry(tmp_path, "dev_w", pcap,
                        [h.label(*h.S1, "scan", end_ms=2500, scan_start_ms=0), h.label(*h.N1, "normal")],
                        scenario={"kind": "scan", "ports": 8, "rate_pps": 10, "port_state": "closed"})]
    manifest = h.write_manifest(tmp_path / "w_manifest.json", h.manifest_doc("dev", runs))
    trw_3s = DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99, p_false_alarm=0.01,
                            response_timeout_ns=3 * SEC)
    mixed = run(tmp_path, h.tiny_grid(C) + (trw_3s,), run_id="w_mixed", manifest=manifest)
    assert mixed.metadata["grid"]["max_trw_timeout_ns"] == 3 * SEC
    warnings = mixed.metadata["label_window_warnings"]
    assert len(warnings) == 1 and "dev_w" in warnings[0] and "10.0.0.1" in warnings[0]
    small_only = run(tmp_path, h.tiny_grid(C), run_id="w_small", manifest=manifest)
    assert small_only.metadata["label_window_warnings"] == []


def test_unknown_labels_are_excluded_and_counted(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    runs[0]["labels"].append(h.label("10.0.7.7", "10.0.9.1", "unknown", evidence=[]))   # không có SYN
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    result = run(tmp_path, FULL, manifest=manifest)
    rows = {int(r["candidate_index"]): r for r in read_csv(result.run_dir / "grid_results.csv")}
    assert all(r["excluded_unknown"] == "1" for r in rows.values())
    assert (rows[2]["tp"], rows[2]["fp"], rows[2]["tn"], rows[2]["fn"]) == ("2", "0", "2", "0")   # không đổi
    assert result.metadata["unit_counts"]["unknown"] == 1


def test_csv_header_and_row_count(tmp_path: Path) -> None:
    result = run(tmp_path, FULL)
    text = (result.run_dir / "grid_results.csv").read_text(encoding="utf-8")
    assert text.splitlines()[0].split(",") == list(ps.GRID_COLUMNS)
    assert len(text.splitlines()) == 1 + 8 and "\r" not in text
    assert [r["candidate_index"] for r in result.grid_rows] == list(range(8))


# --------------------------------------------------------------------------
# Đường nhanh == analyze_pcap
# --------------------------------------------------------------------------
def fast_path_pcap() -> bytes:
    """PCAP tổng hợp làm hai timeout TRW (1 s / 3 s) cho kết quả KHÁC nhau, có SYN gửi lại và gói cuối muộn.

    Cặp P1 quét 10 cổng, 300 ms một cổng; cổng chẵn có SYN-ACK sau 2 s (SUCCESS nếu timeout 3 s, TIMEOUT nếu 1 s),
    cổng k%3==1 có RST-ACK sau 50 ms, còn lại không phản hồi. Cặp P4 gửi SYN cổng 80 lúc 0 s và gửi lại ĐÚNG gói đó
    lúc 1,5 s (dedup 1 s giữ lại, dedup 2 s loại), rồi ba cổng khác lúc 1,6/1,7/1,8 s (SW K=4, W=1,8 s phân biệt).
    Gói SYN cuối của cặp P3 lúc 30 s để mọi hạn timeout nằm trong capture.
    """
    p1 = ("10.0.0.1", "10.0.9.1")
    records = []
    for k in range(10):
        t, sport, port, seq = 300 * k, 40000 + k, 1 + k, 1000 + k
        records.append(h.rec(t, syn(*p1, sport, port, seq)))
        if k % 2 == 0:
            records.append(h.rec(t + 2000, reply(SYN | ACK, *p1, sport, port, seq)))
        elif k % 3 == 1:
            records.append(h.rec(t + 50, reply(RST | ACK, *p1, sport, port, seq)))
    p2 = ("10.0.1.1", "10.0.9.2")
    for k in range(3):
        records.append(h.rec(100 * k, syn(*p2, 41000 + k, 80 + k, 2000 + k)))
        records.append(h.rec(100 * k + 10, reply(SYN | ACK, *p2, 41000 + k, 80 + k, 2000 + k)))
    p4 = ("10.0.4.1", "10.0.9.4")
    first = syn(*p4, 42000, 80, 3000)
    records += [h.rec(0, first), h.rec(1500, first)]
    records += [h.rec(1600 + 100 * j, syn(*p4, 42001 + j, 90 + j, 3001 + j)) for j in range(3)]
    records.append(h.rec(30_000, syn("10.0.3.1", "10.0.9.3", 43000, 80, 4000)))
    return h.pcap_of(records)


def reference(data: bytes, config: DetectorConfig, dedup_ns: int):
    return analyze_pcap(data, [config], dedup_interval_ns=dedup_ns, now=FIXED, commit="ref").results[config.algorithm_id]


@pytest.mark.parametrize("dedup_ns", [2 * SEC, SEC])
def test_fast_path_equals_analyze_pcap_for_every_default_candidate(dedup_ns: int) -> None:
    data = fast_path_pcap()
    grid = (*ps.default_grid(), h.sw(4, 1), DetectorConfig(Algorithm.SW, threshold=4, window_ns=ps.seconds_to_ns(1.8)),
            DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99, p_false_alarm=0.01,
                           response_timeout_ns=ps.seconds_to_ns(2.5)))
    fast = ps.run_candidates_on_pcap(read_pcap(data), grid, dedup_ns)
    assert len(fast) == len(grid)
    for config, result in zip(grid, fast):
        assert result == reference(data, config, dedup_ns), ps.describe_config(config)


def test_fast_path_test_pcap_really_distinguishes_timeouts_and_dedup() -> None:
    """Bảo đảm PCAP của test không "tầm thường": hai timeout cho kết quả TRW khác nhau, dedup đổi kết quả SW."""
    data = fast_path_pcap()
    base = dict(theta_normal=0.8, theta_scan=0.2, p_detect=0.99, p_false_alarm=0.01)
    grid = (DetectorConfig(Algorithm.TRW, response_timeout_ns=SEC, **base),
            DetectorConfig(Algorithm.TRW, response_timeout_ns=3 * SEC, **base))
    one, three = ps.run_candidates_on_pcap(read_pcap(data), grid, 2 * SEC)
    assert one != three
    sw_dedup = DetectorConfig(Algorithm.SW, threshold=4, window_ns=ps.seconds_to_ns(1.8))
    kept, = ps.run_candidates_on_pcap(read_pcap(data), (sw_dedup,), SEC)           # SYN gửi lại được giữ
    dropped, = ps.run_candidates_on_pcap(read_pcap(data), (sw_dedup,), 2 * SEC)    # SYN gửi lại bị loại
    p4 = ("10.0.4.1", "10.0.9.4")
    alerted = lambda results: [r.first_alert is not None for r in results if r.pair == p4]
    assert alerted(kept) == [True] and alerted(dropped) == [False]


def test_fast_path_runs_each_detector_per_candidate_and_normalizes_once_per_timeout(monkeypatch) -> None:
    calls = []
    real = ps.normalize_events

    def spy(*args, **kwargs):
        calls.append(kwargs["response_timeout_ns"])
        return real(*args, **kwargs)

    monkeypatch.setattr(ps, "normalize_events", spy)
    grid = ps.default_grid()
    ps.run_candidates_on_pcap(read_pcap(fast_path_pcap()), grid, 2 * SEC)
    assert sorted(calls) == [SEC, 3 * SEC]            # 2 timeout khác nhau trong lưới thật -> đúng 2 lần chuẩn hóa
    calls.clear()
    ps.run_candidates_on_pcap(read_pcap(fast_path_pcap()), (A, C), 2 * SEC)    # không có TRW -> timeout mặc định
    assert calls == [5 * SEC]


def test_search_reads_each_pcap_once(tmp_path: Path, monkeypatch) -> None:
    calls = []
    real = ps.read_pcap
    monkeypatch.setattr(ps, "read_pcap", lambda data: calls.append(len(data)) or real(data))
    run(tmp_path, FULL)
    assert len(calls) == 2                             # 2 run dev, mỗi PCAP đúng một lần dù có 8 ứng viên


def test_search_uses_core_detectors_not_a_copy(tmp_path: Path, monkeypatch) -> None:
    names = []
    for name in ("detect_sw", "detect_cusum", "detect_trw"):
        real = getattr(ps, name)
        monkeypatch.setattr(ps, name, (lambda real, name: lambda *a, **k: names.append(name) or real(*a, **k))(real, name))
    run(tmp_path, FULL)
    assert names.count("detect_sw") == 12 and names.count("detect_cusum") == 2 and names.count("detect_trw") == 2


# --------------------------------------------------------------------------
# Từ chối đầu vào sai
# --------------------------------------------------------------------------
def test_refuses_test_manifest(tmp_path: Path) -> None:
    manifest = h.write_final_manifest(tmp_path)
    with pytest.raises(lm.ExperimentError, match="Chỉ được tìm tham số trên manifest 'dev'") as info:
        run(tmp_path, FULL, manifest=manifest)
    assert "test" in str(info.value) and "tune" in str(info.value)
    assert not (tmp_path / "out").exists()


def test_refuses_missing_normal_units(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    for item in runs:
        item["labels"] = [item["labels"][0]]                   # chỉ còn nhãn scan
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ExperimentError, match=r"scan=2, normal=0"):
        run(tmp_path, FULL, manifest=manifest)
    assert not (tmp_path / "out").exists()


def test_unknown_only_normals_do_not_count(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    for item in runs:
        item["labels"][1]["label"] = "unknown"
        item["labels"][1]["evidence"] = []
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ExperimentError, match=r"normal=0"):
        run(tmp_path, FULL, manifest=manifest)


def test_refuses_missing_scan_units(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    for item in runs:
        item["labels"] = [item["labels"][1]]                   # chỉ còn nhãn normal
        item["scenario"]["kind"] = "normal"
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ExperimentError, match=r"scan=0, normal=2"):
        run(tmp_path, FULL, manifest=manifest)


def test_refuses_public_origin_and_missing_manifest(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    runs[0]["data_origin"] = "public"
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ManifestError, match="công khai"):
        run(tmp_path, FULL, manifest=manifest)
    with pytest.raises(lm.ManifestError, match="Không đọc được manifest"):
        run(tmp_path, FULL, manifest=tmp_path / "khong_co.json")


def test_refuses_collection_time_in_the_future(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path, collected_at="2026-11-01T12:00:01Z")        # sau NOW một giây
    manifest = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ExperimentError, match="tương lai") as info:
        run(tmp_path, FULL, manifest=manifest)
    assert "dev_d1" in str(info.value) and "dev_d2" in str(info.value)
    runs = h.dev_runs(tmp_path, collected_at="2026-11-01T12:00:00Z")        # đúng bằng NOW thì được
    manifest = h.write_manifest(tmp_path / "m2.json", h.manifest_doc("dev", runs))
    assert run(tmp_path, FULL, manifest=manifest).run_dir.is_dir()


def test_refuses_pcap_with_wrong_sha_and_corrupt_pcap(tmp_path: Path) -> None:
    manifest = h.write_dev_manifest(tmp_path)
    (tmp_path / "pcaps" / "dev_d1.pcap").write_bytes(b"khac")
    with pytest.raises(lm.ManifestError, match="sha256"):
        run(tmp_path, FULL, manifest=manifest)
    # PCAP hỏng nhưng sha256 khớp -> báo lỗi tiếng Việt có tên run, không để thư mục kết quả
    other = tmp_path / "other"
    runs = h.dev_runs(other)
    garbage = b"khong phai pcap"
    (other / "pcaps" / "dev_d2.pcap").write_bytes(garbage)
    runs[1]["sha256"] = lm.sha256_hex(garbage)
    manifest = h.write_manifest(other / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ExperimentError, match="Run 'dev_d2': PCAP không đọc được"):
        run(other, FULL, manifest=manifest)
    assert not (other / "out").exists()


@pytest.mark.parametrize("bad", ["", ".", "..", "a/b", "a b", "CON", ".tmp", "x" * 81, 7])
def test_invalid_run_id_is_rejected(tmp_path: Path, bad) -> None:
    with pytest.raises(lm.ExperimentError):
        ps.SearchConfig(tmp_path / "m.json", tmp_path / "out", run_id=bad)


def test_run_id_defaults_to_utc_timestamp(tmp_path: Path) -> None:
    config = ps.SearchConfig(h.write_dev_manifest(tmp_path), tmp_path / "out", grid=FULL, now=NOW, commit="c")
    assert ps.run_search(config).run_dir.name == "20261101T120000Z"


def test_search_config_validation(tmp_path: Path) -> None:
    base = dict(manifest_path=tmp_path / "m.json", output_root=tmp_path / "o")
    with pytest.raises(ConfigError, match="không rỗng"):
        ps.SearchConfig(grid=(), **base)
    with pytest.raises(ConfigError, match="không rỗng"):
        ps.SearchConfig(grid=("x",), **base)
    with pytest.raises(ConfigError, match="đang thiếu: CUSUM, TRW"):
        ps.SearchConfig(grid=(A, B), **base)
    with pytest.raises(ConfigError, match="bị trùng"):
        ps.SearchConfig(grid=(A, A, h.cusum_fixed(), h.trw_fixed()), **base)
    for bad in (-1, True, 1.5):
        with pytest.raises(ConfigError, match="dedup_interval_ns"):
            ps.SearchConfig(dedup_interval_ns=bad, **base)
    ps.SearchConfig(dedup_interval_ns=0, **base)                       # 0 hợp lệ (không loại SYN lặp)
    with pytest.raises(ConfigError, match="múi giờ"):
        ps.SearchConfig(now=datetime(2026, 11, 1), **base)
    config = ps.SearchConfig(grid=[A, h.cusum_fixed(), h.trw_fixed()], **{k: str(v) for k, v in base.items()})
    assert isinstance(config.grid, tuple) and isinstance(config.manifest_path, Path)


# --------------------------------------------------------------------------
# Ghi kết quả: không ghi đè, không dở dang
# --------------------------------------------------------------------------
def test_does_not_overwrite_existing_run_directory(tmp_path: Path) -> None:
    first = run(tmp_path, FULL, run_id="same")
    before = {p.name: p.read_bytes() for p in first.run_dir.iterdir()}
    with pytest.raises(lm.ExperimentError, match="không ghi đè"):
        run(tmp_path, h.tiny_grid(A), run_id="same")
    assert {p.name: p.read_bytes() for p in first.run_dir.iterdir()} == before
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["same"]


def test_output_files_are_exactly_the_three_expected(tmp_path: Path) -> None:
    result = run(tmp_path, FULL)
    assert sorted(p.name for p in result.run_dir.iterdir()) == ["frozen_params.json", "grid_results.csv", "metadata.json"]
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["s1"]


@pytest.mark.parametrize("failing", ["write_csv", "json_text"])
def test_failure_midway_leaves_no_partial_directory(tmp_path: Path, monkeypatch, failing: str) -> None:
    manifest = h.write_dev_manifest(tmp_path)

    def boom(*args, **kwargs):
        raise OSError("đĩa đầy (giả lập)")

    monkeypatch.setattr(ps, failing, boom)
    with pytest.raises(OSError, match="đĩa đầy"):
        run(tmp_path, FULL, manifest=manifest)
    out = tmp_path / "out"
    assert not out.exists() or list(out.iterdir()) == []                # không có thư mục kết quả, không có thư mục tạm


def test_failure_after_first_file_is_written_still_cleans_up(tmp_path: Path, monkeypatch) -> None:
    manifest = h.write_dev_manifest(tmp_path)
    real = Path.write_bytes

    def flaky(self, *args, **kwargs):
        if self.name == "metadata.json":
            raise OSError("không ghi được metadata (giả lập)")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_bytes", flaky)
    with pytest.raises(OSError, match="metadata"):
        run(tmp_path, FULL, manifest=manifest)
    assert list((tmp_path / "out").iterdir()) == []         # frozen_params.json và grid_results.csv đã ghi cũng bị dọn


# --------------------------------------------------------------------------
# load_frozen: nguyên vẹn, sửa tay bị phát hiện
# --------------------------------------------------------------------------
def frozen_path(tmp_path: Path) -> Path:
    return run(tmp_path, FULL).run_dir / "frozen_params.json"


def resign(data: dict) -> str:
    """Giả lập người cố ý sửa rồi tính lại mã băm (để thử các kiểm tra cấu trúc phía sau mã băm)."""
    body = {k: v for k, v in data.items() if k != "content_sha256"}
    return json.dumps({**body, "content_sha256": lm.sha256_hex(lm.canonical_json(body))}, ensure_ascii=False, indent=2)


def test_reformatting_frozen_file_still_loads(tmp_path: Path) -> None:
    path = frozen_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps(dict(reversed(list(data.items()))), ensure_ascii=False, separators=(",", ":")),
                    encoding="utf-8")                                     # đảo thứ tự khóa, bỏ khoảng trắng
    assert ps.load_frozen(path).configs[Algorithm.SW] == C


def edit(*keys, value):
    def apply(data):
        target = data
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
    return apply


TAMPERS = {
    "đổi ngưỡng SW": edit("params", "SW", "threshold", value=1),
    "đổi cửa sổ SW": edit("params", "SW", "window_ns", value=1),
    "đổi frozen_at": edit("frozen_at", value="2020-01-01T00:00:00Z"),
    "đổi dedup": edit("dedup_interval_ns", value=0),
    "đổi claims_allowed": edit("claims_allowed", value=True),
    "đổi manifest_sha256": edit("manifest_sha256", value="0" * 64),
    "đổi dev_run_ids": edit("dev_run_ids", value=["x"]),
    "đổi dev_pcap_sha256": edit("dev_pcap_sha256", value=["0" * 64]),
    "đổi lý do chọn": edit("selection", "SW", "reason", value="sửa tay"),
    "đổi content_sha256": edit("content_sha256", value="0" * 64),
    "thêm trường": edit("extra", value=1),
}


@pytest.mark.parametrize("name", list(TAMPERS))
def test_tampered_frozen_file_is_detected(tmp_path: Path, name: str) -> None:
    path = frozen_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    TAMPERS[name](data)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(lm.ExperimentError, match="không còn nguyên vẹn"):
        ps.load_frozen(path)


def test_deleted_field_and_missing_hash_are_detected(tmp_path: Path) -> None:
    path = frozen_path(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["frozen_at"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(lm.ExperimentError, match="không còn nguyên vẹn"):
        ps.load_frozen(path)
    path2 = run(tmp_path / "second", FULL).run_dir / "frozen_params.json"
    data = json.loads(path2.read_text(encoding="utf-8"))
    del data["content_sha256"]
    path2.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(lm.ExperimentError, match="thiếu content_sha256"):
        ps.load_frozen(path2)


def mutate_and_resign(path: Path, change) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(resign(data), encoding="utf-8")


STRUCTURE_ERRORS = {
    "thiếu trường": (lambda d: d.pop("frozen_at"), "thiếu: frozen_at"),
    "trường lạ": (lambda d: d.update(extra=1), "khóa lạ: extra"),
    "schema sai": (lambda d: d.update(schema="x"), "schema"),
    "set_name test": (lambda d: d.update(set_name="test"), "'dev'"),
    "frozen_at sai": (lambda d: d.update(frozen_at="2026-11-01 12:00:00"), "frozen_at"),
    "dedup âm": (lambda d: d.update(dedup_interval_ns=-1), "dedup_interval_ns"),
    "dedup bool": (lambda d: d.update(dedup_interval_ns=True), "dedup_interval_ns"),
    "claims không phải bool": (lambda d: d.update(claims_allowed="yes"), "claims_allowed"),
    "dev_run_ids rỗng": (lambda d: d.update(dev_run_ids=[]), "dev_run_ids"),
    "dev_pcap_sha256 sai": (lambda d: d.update(dev_pcap_sha256=["abc"]), "dev_pcap_sha256"),
    "params thiếu TRW": (lambda d: d["params"].pop("TRW"), "ba thuật toán"),
    "params sai thuật toán": (lambda d: d["params"].update(SW=d["params"]["CUSUM"]), "thuật toán khác"),
    "params SW hỏng": (lambda d: d["params"]["SW"].update(window_ns=None), "không hợp lệ"),
    "data_origin_counts sai kiểu": (lambda d: d.update(data_origin_counts=[]), "data_origin_counts"),
    "cờ claims true nhưng toàn synthetic (làm giả)": (lambda d: d.update(claims_allowed=True), "mâu thuẫn"),
    "counts đổi thành lab nhưng cờ vẫn false": (lambda d: d.update(data_origin_counts={"lab": 2}), "mâu thuẫn"),
    "counts rỗng nhưng cờ true": (lambda d: d.update(data_origin_counts={}, claims_allowed=True), "mâu thuẫn"),
    "nguồn dữ liệu lạ": (lambda d: d.update(data_origin_counts={"synthetic": 2, "public": 1}), "nguồn dữ liệu lạ: public"),
    "nguồn dữ liệu rỗng": (lambda d: d.update(data_origin_counts={"": 1}), "nguồn dữ liệu lạ"),
    "số run âm": (lambda d: d.update(data_origin_counts={"synthetic": -1}), "số nguyên >= 0"),
    "số run là bool": (lambda d: d.update(data_origin_counts={"synthetic": True}), "số nguyên >= 0"),
    "số run là float": (lambda d: d.update(data_origin_counts={"synthetic": 2.0}), "số nguyên >= 0"),
}


@pytest.mark.parametrize("name", list(STRUCTURE_ERRORS))
def test_structure_checks_apply_even_when_hash_is_recomputed(tmp_path: Path, name: str) -> None:
    path = frozen_path(tmp_path)
    change, expected = STRUCTURE_ERRORS[name]
    mutate_and_resign(path, change)
    with pytest.raises(lm.ExperimentError, match=expected):
        ps.load_frozen(path)


def test_forged_claims_flag_on_lab_file_is_also_rejected(tmp_path: Path) -> None:
    """Cờ bị làm giả theo chiều ngược lại (lab nhưng cờ false) cũng mâu thuẫn với phép tính lại."""
    path = run(tmp_path, FULL, run_id="labfrozen", manifest=h.write_dev_manifest(tmp_path / "lab_dev", origin="lab")
               ).run_dir / "frozen_params.json"
    assert ps.load_frozen(path).claims_allowed is True
    mutate_and_resign(path, lambda d: d.update(claims_allowed=False))
    with pytest.raises(lm.ExperimentError, match="mâu thuẫn"):
        ps.load_frozen(path)


def test_claims_flag_and_note_come_from_recomputation_not_stored_text(tmp_path: Path) -> None:
    path = frozen_path(tmp_path)                                  # dev tổng hợp: cờ false
    mutate_and_resign(path, lambda d: d.update(claims_note="mọi thứ ổn, được kết luận"))
    loaded = ps.load_frozen(path)
    assert loaded.claims_allowed is False
    assert "không phải PCAP lab thật" in loaded.claims_note and "mọi thứ ổn" not in loaded.claims_note


def test_frozen_file_problems(tmp_path: Path, monkeypatch) -> None:
    with pytest.raises(lm.ExperimentError, match="Không đọc được"):
        ps.load_frozen(tmp_path / "khong_co.json")
    for name, content in {"a.json": "{xấu", "b.json": "[]", "c.json": '{"a":1,"a":2}'}.items():
        bad = tmp_path / name
        bad.write_text(content, encoding="utf-8")
        with pytest.raises(lm.ExperimentError):
            ps.load_frozen(bad)
    latin = tmp_path / "latin.json"
    latin.write_bytes(b"\xff\xfe")
    with pytest.raises(lm.ExperimentError, match="UTF-8"):
        ps.load_frozen(latin)
    good = frozen_path(tmp_path)
    monkeypatch.setattr(ps, "MAX_FROZEN_BYTES", good.stat().st_size - 1)
    with pytest.raises(lm.ExperimentError, match="lớn hơn giới hạn"):
        ps.load_frozen(good)


# --------------------------------------------------------------------------
# main(): không đụng repo, lỗi thì thoát với thông báo tiếng Việt
# --------------------------------------------------------------------------
def snapshot(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")} if root.exists() else set()


def test_main_uses_module_constants_and_writes_only_where_they_point(tmp_path: Path, monkeypatch, capsys) -> None:
    manifest = h.write_dev_manifest(tmp_path / "labels")
    # PCAP nằm trong tmp_path/labels/pcaps; đặt base_dir riêng để thử hằng số DEFAULT_PCAP_BASE_DIR
    monkeypatch.setattr(ps, "DEFAULT_MANIFEST_PATH", manifest)
    monkeypatch.setattr(ps, "DEFAULT_PCAP_BASE_DIR", tmp_path / "labels")
    monkeypatch.setattr(ps, "DEFAULT_OUTPUT_ROOT", tmp_path / "results")
    before = (snapshot(h.EXPERIMENTS_DIR), snapshot(h.EXPERIMENTS_DIR.parent / "data"))
    ps.main()
    assert (snapshot(h.EXPERIMENTS_DIR), snapshot(h.EXPERIMENTS_DIR.parent / "data")) == before
    runs = list((tmp_path / "results").iterdir())
    assert len(runs) == 1 and (runs[0] / "frozen_params.json").is_file()
    frozen = ps.load_frozen(runs[0] / "frozen_params.json")
    assert set(frozen.configs) == set(Algorithm) and frozen.data["grid_size"] == 37
    out = capsys.readouterr().out
    assert "SW: ứng viên" in out and "claims_allowed=false" in out and "Đã khóa tham số tại" in out


def test_main_reports_missing_manifest_in_vietnamese_and_exits(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(ps, "DEFAULT_MANIFEST_PATH", tmp_path / "khong_co" / "dev_manifest.json")
    monkeypatch.setattr(ps, "DEFAULT_PCAP_BASE_DIR", tmp_path / "khong_co")
    monkeypatch.setattr(ps, "DEFAULT_OUTPUT_ROOT", tmp_path / "results")
    with pytest.raises(SystemExit) as info:
        ps.main()
    assert info.value.code == 1
    assert "LỖI: Không đọc được manifest" in capsys.readouterr().out
    assert not (tmp_path / "results").exists()


def test_main_survives_cp1252_stdout(tmp_path: Path, monkeypatch) -> None:
    manifest = h.write_dev_manifest(tmp_path / "labels")
    monkeypatch.setattr(ps, "DEFAULT_MANIFEST_PATH", manifest)
    monkeypatch.setattr(ps, "DEFAULT_PCAP_BASE_DIR", tmp_path / "labels")
    monkeypatch.setattr(ps, "DEFAULT_OUTPUT_ROOT", tmp_path / "results")
    raw = io.BytesIO()
    fake = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stdout", fake)
    ps.main()
    fake.flush()
    assert "Đã khóa tham số tại" in raw.getvalue().decode("utf-8")


def test_default_paths_point_inside_repo_and_import_creates_nothing(tmp_path: Path) -> None:
    """Ba đường dẫn mặc định nằm trong repo; import module KHÔNG tự tạo tệp/thư mục nào.

    Test không phụ thuộc việc ``data/labels/`` của repo thật có dữ liệu hay không: nó chép các tệp ``experiments/*.py``
    sang một "repo giả" trong ``tmp_path`` (chưa có ``data/`` hay ``experiments/results/``), import bản sao đó trong một
    tiến trình con sạch (``python -I``) rồi khẳng định cây thư mục không có thêm gì. Phép so trước/sau chạy trên bản
    sao nên lần import có sẵn trong tiến trình pytest không làm sai kết quả.
    """
    repo = h.EXPERIMENTS_DIR.parent
    assert ps.DEFAULT_MANIFEST_PATH == repo / "data" / "labels" / "dev_manifest.json"
    assert ps.DEFAULT_PCAP_BASE_DIR == repo / "data" / "raw" / "lab"
    assert ps.DEFAULT_OUTPUT_ROOT == repo / "experiments" / "results" / "param_search"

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
            "import param_search; "
            f"assert str(param_search.DEFAULT_OUTPUT_ROOT).startswith({str(fake_repo)!r}), param_search.DEFAULT_OUTPUT_ROOT; "
            f"assert str(param_search.DEFAULT_MANIFEST_PATH).startswith({str(fake_repo)!r})")
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr
    assert tree() == before                                    # không thư mục/tệp mới (data/, results/, __pycache__...)
    assert not (fake_repo / "data").exists() and not (fake_experiments / "results").exists()


def test_module_docstring_documents_grid_and_freeze() -> None:
    doc = ps.__doc__
    for text in ("12 ứng viên", "9 ứng viên", "16 ứng viên", "content_sha256", "KHÓA", "chữ ký"):
        assert text in doc
    assert ps.TRW_P_DETECT == 0.99
