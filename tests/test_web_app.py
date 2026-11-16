"""Kiểm tra giao diện web: phần thuần Python và (khi có extra ``web``) trang Streamlit bằng ``AppTest``.

Dữ liệu là PCAP TỔNG HỢP dựng bằng ``pcap_builder`` (không phải PCAP lab hay PCAP công khai).
Các test hàm thuần chạy chỉ với ``--dev``; test dùng Streamlit bị bỏ qua nếu thiếu streamlit.
Không test nào ghi vào ``experiments/results`` hay ``data/``.

PCAP mẫu (``scan_and_normal_pcap``), mốc thời gian là giây từ epoch, 24 gói, mỗi khung 54 byte:
* máy quét 192.0.2.10 -> 198.51.100.20: SYN thứ i (i = 0..9) tới cổng 1000+i lúc 100 + 0,5*i s
  (gói số 2i), phản hồi lúc +0,1 s (gói số 2i+1); cổng 1000 mở (SYN-ACK), 9 cổng còn lại đóng (RST-ACK);
* máy bình thường 192.0.2.77 -> 198.51.100.20: SYN cổng 80 lúc 110,0 s (gói 20, phản hồi gói 21),
  SYN cổng 443 lúc 110,5 s (gói 22, phản hồi gói 23), cả hai đều SYN-ACK.
"""

import csv
import importlib.util
import json
import math
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

import portscan_lab.web_app as web
from pcap_builder import ACK, RST, SYN, make_pcap, reply, syn
from portscan_lab.analysis import analyze_pcap
from portscan_lab.export import export_csv, export_json
from portscan_lab.models import Alert, Algorithm, ConfigError, DetectorConfig, PairResult, TrialOutcome
from portscan_lab.pcap import DEFAULT_MAX_BYTES

NOW = datetime(2026, 10, 25, 12, 0, 0, tzinfo=timezone.utc)
SCANNER, NORMAL, TARGET = "192.0.2.10", "192.0.2.77", "198.51.100.20"
SW_CFG = DetectorConfig(Algorithm.SW, threshold=3, window_ns=10_000_000_000)
CUSUM_CFG = DetectorConfig(Algorithm.CUSUM, threshold=3, bin_width_ns=1_000_000_000, kappa=1)
TRW_CFG = DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99,
                         p_false_alarm=0.01, response_timeout_ns=3_000_000_000)
ALL_CFGS = (CUSUM_CFG, SW_CFG, TRW_CFG)


def scan_and_normal_pcap() -> bytes:
    """PCAP mẫu mô tả ở docstring đầu tệp."""
    records = []
    for i in range(10):
        sec, usec = 100 + i // 2, (i % 2) * 500_000
        port, flags = 1000 + i, (SYN | ACK if i == 0 else RST | ACK)
        records.append((sec, usec, syn(SCANNER, TARGET, 40000 + i, port, 10 * i)))
        records.append((sec, usec + 100_000, reply(flags, SCANNER, TARGET, 40000 + i, port, 10 * i)))
    for sec, usec, port in ((110, 0, 80), (110, 500_000, 443)):
        records.append((sec, usec, syn(NORMAL, TARGET, 41000 + port, port, 7)))
        records.append((sec, usec + 100_000, reply(SYN | ACK, NORMAL, TARGET, 41000 + port, port, 7)))
    return make_pcap(records)


def stored_for(configs=ALL_CFGS) -> web.StoredResult:
    """Chạy giao diện-lõi trên PCAP mẫu với giờ và commit cố định (kết quả xác định)."""
    return web.compute_result(scan_and_normal_pcap(), configs, now=NOW, commit="c")


# --------------------------------------------------------------------------
# build_configs: giây -> ns, thuật toán bật, kiểm tra miền giá trị
# --------------------------------------------------------------------------
def test_default_form_equals_literal_defaults_with_int_types() -> None:
    configs = web.build_configs(web.default_form_values())

    # Thứ tự theo tên thuật toán: CUSUM, SW, TRW; 8.0 của widget được đưa về 8 để JSON gọn.
    assert configs == (
        DetectorConfig(Algorithm.CUSUM, threshold=8, bin_width_ns=1_000_000_000, kappa=1),
        DetectorConfig(Algorithm.SW, threshold=8, window_ns=10_000_000_000),
        DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99,
                       p_false_alarm=0.01, response_timeout_ns=3_000_000_000),
    )
    assert type(configs[0].threshold) is int and type(configs[0].kappa) is int
    assert type(configs[1].threshold) is int and type(configs[1].window_ns) is int


@pytest.mark.parametrize("seconds, expected_ns", [
    (10, 10_000_000_000), (10.0, 10_000_000_000), (0.5, 500_000_000),
    (0.1, 100_000_000),      # 0.1 * 1e9 = 100000000.00000001 trong float; round -> 100_000_000
    (1.1, 1_100_000_000),    # 1.1 * 1e9 = 1100000000.0000002; round -> 1_100_000_000
    (1e-9, 1),
    # Ba giá trị mà ``int(giây * 1e9)`` sẽ cắt hụt 1 ns (2_009_999_999, 8_199_999_999, 1_000_999_999);
    # chỉ ``round`` mới ra đúng số nguyên nanosecond.
    (2.01, 2_010_000_000), (8.2, 8_200_000_000), (1.001, 1_001_000_000),
])
def test_seconds_become_exact_integer_ns(seconds, expected_ns) -> None:
    configs = web.build_configs({"cusum_on": False, "trw_on": False, "sw_window_s": seconds})

    assert configs[0].window_ns == expected_ns and type(configs[0].window_ns) is int


def test_only_enabled_algorithms_are_built() -> None:
    only_trw = web.build_configs({"sw_on": False, "cusum_on": False, "trw_timeout_s": 0.5})
    sw_cusum = web.build_configs({"trw_on": False})

    assert [c.algorithm_id for c in only_trw] == [Algorithm.TRW]
    assert only_trw[0].response_timeout_ns == 500_000_000
    assert [c.algorithm_id for c in sw_cusum] == [Algorithm.CUSUM, Algorithm.SW]


def test_no_algorithm_enabled_gives_vietnamese_error() -> None:
    with pytest.raises(ConfigError, match="Hãy bật ít nhất một thuật toán"):
        web.build_configs({"sw_on": False, "cusum_on": False, "trw_on": False})


@pytest.mark.parametrize("change, message", [
    ({"sw_threshold": 0}, "Ngưỡng K của SW phải lớn hơn 0"),
    ({"sw_threshold": 2.5}, "Ngưỡng K của SW phải là số nguyên"),
    ({"sw_threshold": math.nan}, "Ngưỡng K của SW phải là một số hợp lệ"),
    ({"sw_threshold": True}, "Ngưỡng K của SW phải là một số hợp lệ"),
    ({"sw_window_s": 0}, "Cửa sổ W của SW phải lớn hơn 0"),
    ({"sw_window_s": -1.0}, "Cửa sổ W của SW phải lớn hơn 0"),
    ({"sw_window_s": math.inf}, "Cửa sổ W của SW phải là một số hợp lệ"),
    ({"sw_window_s": 1e-10}, "quá nhỏ"),    # 1e-10 s = 0,1 ns -> làm tròn thành 0 ns
    ({"cusum_threshold": 0}, "Ngưỡng của CUSUM phải lớn hơn 0"),
    ({"cusum_bin_s": 0}, "Độ rộng bin của CUSUM phải lớn hơn 0"),
    ({"cusum_kappa": -0.5}, "κ của CUSUM phải không nhỏ hơn 0"),
    ({"trw_theta_scan": 0}, "θ quét của TRW phải lớn hơn 0"),
    ({"trw_theta_normal": 1}, "TRW cần 0 < θ quét < θ bình thường < 1"),
    ({"trw_theta_scan": 0.9}, "TRW cần 0 < θ quét < θ bình thường < 1"),
    ({"trw_p_false_alarm": 0}, "P_F của TRW phải lớn hơn 0"),
    ({"trw_p_detect": 1}, "TRW cần 0 < P_F < P_D < 1"),
    ({"trw_p_false_alarm": 0.5, "trw_p_detect": 0.5}, "TRW cần 0 < P_F < P_D < 1"),
    ({"trw_timeout_s": 0}, r"Thời gian chờ \(timeout\) của TRW phải lớn hơn 0"),
])
def test_invalid_parameters_give_vietnamese_config_error(change, message) -> None:
    with pytest.raises(ConfigError, match=message):
        web.build_configs({**web.default_form_values(), **change})


def test_disabled_algorithm_parameters_are_not_checked() -> None:
    # TRW tắt thì giá trị TRW sai không gây lỗi.
    configs = web.build_configs({"trw_on": False, "trw_theta_scan": 5})

    assert [c.algorithm_id for c in configs] == [Algorithm.CUSUM, Algorithm.SW]


# --------------------------------------------------------------------------
# run_analysis / compute_result: số liệu khớp lõi, tải xuống đúng chuỗi lõi
# --------------------------------------------------------------------------
def test_results_match_direct_core_call() -> None:
    stored = stored_for()
    direct = analyze_pcap(scan_and_normal_pcap(), ALL_CFGS, now=NOW, commit="c")

    assert stored.error is None
    assert export_json(stored.run) == export_json(direct)
    assert export_csv(stored.run) == export_csv(direct)
    for algorithm in Algorithm:   # số cặp và số cặp có cảnh báo của bảng khớp kết quả lõi
        table = web.pair_table(direct.results[algorithm], direct.summary.start_ns)
        assert table.total == len(direct.results[algorithm]) == 2
        assert table.alerted == sum(r.first_alert is not None for r in direct.results[algorithm]) == 1


def test_downloads_are_exactly_core_strings() -> None:
    stored = stored_for()
    json_name, json_text, csv_name, csv_text = stored.downloads
    sha = stored.run.metadata.input_sha256

    assert json_text == export_json(stored.run) and csv_text == export_csv(stored.run)
    assert (json_name, csv_name) == (f"portscan_{sha[:12]}.json", f"portscan_{sha[:12]}.csv")
    assert json.loads(json_text)["metadata"]["input_sha256"] == sha


def test_download_specs_wire_core_strings_to_the_right_buttons() -> None:
    stored = stored_for()
    json_spec, csv_spec = web.download_specs(stored.downloads)
    sha = stored.run.metadata.input_sha256[:12]

    # Nút JSON mang đúng chuỗi export_json (không bị hoán với CSV), kiểu MIME và đuôi tệp tương ứng.
    assert (json_spec["label"], json_spec["mime"], json_spec["file_name"]) == (
        "Tải kết quả JSON", "application/json", f"portscan_{sha}.json")
    assert (csv_spec["label"], csv_spec["mime"], csv_spec["file_name"]) == (
        "Tải kết quả CSV", "text/csv", f"portscan_{sha}.csv")
    assert json_spec["data"] == export_json(stored.run) and csv_spec["data"] == export_csv(stored.run)
    assert json_spec["key"] != csv_spec["key"]


# --------------------------------------------------------------------------
# Bảng cặp: tính tay trên PCAP mẫu
# --------------------------------------------------------------------------
def pair_rows(algorithm: Algorithm) -> list[dict]:
    run = stored_for().run
    return web.pair_table(run.results[algorithm], run.summary.start_ns).rows


def test_sw_pair_table_hand_computed() -> None:
    scanner, normal = pair_rows(Algorithm.SW)

    # Máy quét: cổng khác nhau thứ 3 (i=2) lúc 101,0 s = 1,0 s sau gói đầu (100,0 s), SYN là gói số 4.
    # Cửa sổ 10 s chứa cả 10 SYN (trải trong 4,5 s) -> điểm cao nhất 10. Máy bình thường chỉ 2 cổng.
    assert (scanner[web.COL_SRC], scanner[web.COL_DST], scanner[web.COL_MAX]) == (SCANNER, TARGET, 10)
    assert scanner[web.COL_ALERT] == "Có"
    assert scanner[web.COL_REL] == "1.000000000"
    assert scanner[web.COL_UTC] == "1970-01-01T00:01:41.000000000Z"
    assert (scanner[web.COL_SCORE], scanner[web.COL_THRESHOLD], scanner[web.COL_EVIDENCE]) == (3, 3, 4)
    assert (normal[web.COL_SRC], normal[web.COL_MAX], normal[web.COL_ALERT]) == (NORMAL, 2, "Không")
    assert normal[web.COL_REL] is None and normal[web.COL_UTC] is None and normal[web.COL_EVIDENCE] is None


def test_cusum_pair_table_hand_computed() -> None:
    scanner, normal = pair_rows(Algorithm.CUSUM)

    # Mỗi bin 1 s có 2 cổng mới, kappa = 1: S sau từng bin là 1, 2, 3, 4, 5. Cảnh báo (S >= 3) khi
    # i=5 (bin 2: S trước = 2, x = 2 -> 2 + 2 - 1 = 3) lúc 102,5 s -> 2,5 s sau gói đầu, gói số 10.
    assert scanner[web.COL_MAX] == 5
    assert scanner[web.COL_REL] == "2.500000000"
    assert (scanner[web.COL_SCORE], scanner[web.COL_THRESHOLD], scanner[web.COL_EVIDENCE]) == (3, 3, 10)
    # Máy bình thường: một bin có x = 1 rồi 2 -> điểm 0 rồi 1; không cảnh báo.
    assert (normal[web.COL_MAX], normal[web.COL_ALERT]) == (1, "Không")


def test_trw_pair_table_hand_computed() -> None:
    scanner, normal = pair_rows(Algorithm.TRW)
    step = math.log(0.8 / 0.2)   # mỗi cổng đóng cộng log 4 = 1,3863; cổng mở trừ đúng bấy nhiêu

    # Điểm L: -1,39 (cổng 1000 mở), rồi 0; 1,39; 2,77; 4,16; 5,55 (cổng 1005) >= log(99) = 4,595
    # -> cảnh báo ở phản hồi của cổng 1005 lúc 102,6 s (2,6 s sau gói đầu), gói phản hồi số 11.
    assert scanner[web.COL_REL] == "2.600000000"
    assert scanner[web.COL_EVIDENCE] == 11
    assert scanner[web.COL_SCORE] == pytest.approx(4 * step)
    assert scanner[web.COL_THRESHOLD] == pytest.approx(math.log(99))
    assert scanner[web.COL_MAX] == pytest.approx(8 * step)    # đến cổng 1009: 8 lần log 4
    assert (normal[web.COL_MAX], normal[web.COL_ALERT]) == (0.0, "Không")   # L chỉ đi xuống


def test_pairs_with_alert_come_first_then_score_then_pair() -> None:
    alert = Alert("a", ("9.9.9.9", "z"), 5, 3, 3, 0, Algorithm.SW)

    def result(src: str, max_score, with_alert: bool) -> PairResult:
        return PairResult((src, "d"), alert if with_alert else None, max_score, Algorithm.SW)

    results = (result("5", 100, False), result("3", 4, True), result("2", 4, False), result("1", 4, False),
               result("4", 9, True), result("0", 4, False))
    rows = web.pair_table(results, start_ns=0).rows

    # Có cảnh báo trước (điểm 9 rồi 4); không cảnh báo: điểm 100 trước, rồi 3 cặp hòa điểm 4 theo nguồn.
    assert [row[web.COL_SRC] for row in rows] == ["4", "3", "5", "0", "1", "2"]


def test_pair_table_truncation_keeps_full_totals() -> None:
    alert = Alert("a", ("x", "d"), 5, 3, 3, 0, Algorithm.SW)
    results = tuple(PairResult((f"{i:03d}", "d"), alert if i % 2 else None, i, Algorithm.SW) for i in range(7))

    table = web.pair_table(results, start_ns=0, limit=3)

    # 7 cặp, i lẻ (1, 3, 5) có cảnh báo -> 3 cặp; chỉ 3 dòng đầu: điểm 5, 3, 1.
    assert (len(table.rows), table.total, table.alerted) == (3, 7, 3)
    assert [row[web.COL_MAX] for row in table.rows] == [5, 3, 1]
    assert web.truncation_note(table, limit=3) == "Đang hiển thị 3/7 cặp; tải JSON/CSV để xem đầy đủ."
    assert web.truncation_note(web.pair_table(results, 0, limit=7), limit=7) is None


def test_pair_table_alerted_counts_pairs_beyond_the_row_limit() -> None:
    alert = Alert("a", ("x", "d"), 5, 3, 3, 0, Algorithm.SW)
    results = tuple(PairResult((f"{i:03d}", "d"), alert if i < 5 else None, i, Algorithm.SW) for i in range(8))

    table = web.pair_table(results, start_ns=0, limit=3)

    # 5 cặp có cảnh báo nhưng chỉ hiện 3 dòng: số cặp có cảnh báo vẫn đếm ĐỦ 5, tổng 8.
    assert (len(table.rows), table.total, table.alerted) == (3, 8, 5)
    assert all(row[web.COL_ALERT] == "Có" for row in table.rows)


def test_integer_columns_detects_int_and_none_only_columns() -> None:
    # SW: điểm/ngưỡng/bằng chứng đều là số nguyên (lẫn None) -> cả ba cột cần ép Int64.
    sw_rows = pair_rows(Algorithm.SW)
    assert web.integer_columns(sw_rows) == [web.COL_SCORE, web.COL_THRESHOLD, web.COL_EVIDENCE]
    # TRW: điểm và ngưỡng là số thực (log), chỉ bằng chứng là số nguyên.
    assert web.integer_columns(pair_rows(Algorithm.TRW)) == [web.COL_EVIDENCE]
    # CUSUM (ngưỡng 3 trong cấu hình mẫu) cũng có cảnh báo với số nguyên.
    assert web.integer_columns(pair_rows(Algorithm.CUSUM)) == [web.COL_SCORE, web.COL_THRESHOLD, web.COL_EVIDENCE]


def test_integer_columns_ignores_all_none_bool_and_floats() -> None:
    base = {web.COL_SCORE: None, web.COL_THRESHOLD: None, web.COL_EVIDENCE: None}
    assert web.integer_columns([base]) == []                                           # toàn None
    assert web.integer_columns([{**base, web.COL_EVIDENCE: True}]) == []               # bool không phải số nguyên
    assert web.integer_columns([{**base, web.COL_SCORE: 3}, {**base, web.COL_SCORE: 2.5}]) == []   # lẫn số thực
    assert web.integer_columns([{**base, web.COL_SCORE: 3}, base]) == [web.COL_SCORE]


def test_display_frame_shows_integers_without_decimal_point() -> None:
    pytest.importorskip("pandas")
    run = stored_for().run
    rows = web.pair_table(run.results[Algorithm.SW], run.summary.start_ns).rows
    frame = web.display_frame(rows)

    # Hàng 0 có cảnh báo (bằng chứng 4), hàng 1 không: cột vẫn là Int64 nên không thành 4.0.
    assert str(frame[web.COL_EVIDENCE].dtype) == "Int64"
    assert frame[web.COL_EVIDENCE].tolist()[0] == 4 and frame[web.COL_EVIDENCE].isna().tolist() == [False, True]
    assert str(frame[web.COL_SCORE].dtype) == "Int64" and str(frame[web.COL_THRESHOLD].dtype) == "Int64"
    assert str(frame[web.COL_MAX].dtype) == "int64"
    # Dữ liệu thuần của pair_table không bị đổi: vẫn là int và None.
    assert rows[0][web.COL_EVIDENCE] == 4 and type(rows[0][web.COL_EVIDENCE]) is int and rows[1][web.COL_EVIDENCE] is None
    # TRW: điểm là số thực nên giữ float64, chỉ bằng chứng thành Int64.
    trw = web.pair_table(run.results[Algorithm.TRW], run.summary.start_ns).rows
    trw_frame = web.display_frame(trw)
    assert str(trw_frame[web.COL_EVIDENCE].dtype) == "Int64" and str(trw_frame[web.COL_SCORE].dtype) == "float64"


def test_file_and_normalization_statistics() -> None:
    run = stored_for().run
    stats = {row["Chỉ số"]: row["Giá trị"] for row in web.file_stat_rows(run)}
    norm = {row["Chỉ số"]: row["Giá trị"] for row in web.normalization_rows(run)}

    # 24 gói x 54 byte = 1296; từ 100,0 s đến 110,6 s = 10,6 s.
    assert stats["Trạng thái đọc"] == "Bình thường"
    assert (stats["Số gói"], stats["Số byte (phần đã bắt)"]) == ("24", "1296")
    assert stats["Gói đầu tiên (UTC)"] == "1970-01-01T00:01:40.000000000Z"
    assert stats["Thời lượng lưu lượng đã bắt (giây)"] == "10.600000000"
    assert (stats["Giao thức: ethernet"], stats["Giao thức: ipv4"], stats["Giao thức: tcp"]) == ("24",) * 3
    # 12 SYN (10 + 2), không lặp; cổng 1000 + 2 cổng bình thường mở = 3 SUCCESS, 9 cổng đóng = 9 FAILURE.
    assert norm["Số lượt thử (attempt) từ SYN, sau khi loại lặp"] == "12"
    assert (norm["SYN lặp bị loại"], norm["Phản hồi không ghép được với SYN nào"]) == ("0", "0")
    # Nhãn hiển thị có giải thích tiếng Việt (mã SUCCESS/FAILURE/... giữ ở đầu nhãn).
    success = "Số lượt xét (trial) SUCCESS (nhận SYN-ACK đúng hạn)"
    failure = "Số lượt xét (trial) FAILURE (nhận RST-ACK đúng hạn)"
    # TIMEOUT gồm cả lượt có phản hồi đến TRỄ hơn hạn; CENSORED so với thời điểm lớn nhất của cả bản ghi (không phải "cuối tệp").
    timeout = "Số lượt xét (trial) TIMEOUT (hết thời gian chờ mà không có phản hồi đúng hạn)"
    censored = "Số lượt xét (trial) CENSORED (hạn chờ nằm sau mốc thời gian lớn nhất trong bản ghi, chưa biết kết quả)"
    assert (norm[success], norm[failure]) == ("3", "9")
    assert (norm[timeout], norm[censored]) == ("0", "0")
    assert len(norm) == 7      # 3 dòng đếm + 4 kết quả: không còn dòng nào mang tên trần


def late_reply_and_out_of_order_pcap() -> bytes:
    """PCAP tổng hợp XẾP KHÔNG THEO THỜI GIAN để thử nhãn TIMEOUT / CENSORED (timeout TRW 3 s).

    Thứ tự trong tệp (giây từ epoch), cùng cặp ``SCANNER -> TARGET``:
    * gói 0: SYN-ACK lúc 104,0 s, trả lời TRỄ cho SYN cổng 1000;
    * gói 1: SYN cổng 1000 lúc 100,0 s;
    * gói 2: SYN cổng 1001 lúc 103,5 s, KHÔNG có phản hồi;
    * gói 3 (gói cuối tệp): SYN cổng 1002 lúc 100,5 s, KHÔNG có phản hồi.

    Tính tay theo ``normalize_events``: mốc thời gian lớn nhất của bản ghi = 104,0 s (KHÔNG phải
    thời điểm của gói cuối tệp là 100,5 s). Sắp theo thời gian: SYN 100,0 / 100,5 / 103,5 s.
    * Phản hồi 104,0 s: hạn của SYN 100,0 s là 103,0 s < 104,0 s nên SYN đó đã quá hạn, bị bỏ khỏi
      hàng đợi; không còn SYN nào để ghép -> 1 phản hồi không ghép được.
    * SYN 100,0 s: hạn 103,0 s <= 104,0 s, không phản hồi hợp lệ -> TIMEOUT.
    * SYN 100,5 s: hạn 103,5 s <= 104,0 s -> TIMEOUT.
    * SYN 103,5 s: hạn 106,5 s > 104,0 s -> CENSORED.
    Kết quả: TIMEOUT = 2, CENSORED = 1, SUCCESS = FAILURE = 0, không ghép được = 1.
    """
    return make_pcap([
        (104, 0, reply(SYN | ACK, SCANNER, TARGET, 40000, 1000, 10)),
        (100, 0, syn(SCANNER, TARGET, 40000, 1000, 10)),
        (103, 500_000, syn(SCANNER, TARGET, 40001, 1001, 20)),
        (100, 500_000, syn(SCANNER, TARGET, 40002, 1002, 30)),
    ])


# Nhãn hiển thị (copy nguyên văn từ trang) - cố ý không lấy từ ``web.OUTCOME_TITLES`` để test độc lập với mã.
LABEL_TIMEOUT = "Số lượt xét (trial) TIMEOUT (hết thời gian chờ mà không có phản hồi đúng hạn)"
LABEL_CENSORED = "Số lượt xét (trial) CENSORED (hạn chờ nằm sau mốc thời gian lớn nhất trong bản ghi, chưa biết kết quả)"
LABEL_UNMATCHED = "Phản hồi không ghép được với SYN nào"


def test_timeout_and_censored_labels_use_late_and_out_of_order_records() -> None:
    data = late_reply_and_out_of_order_pcap()
    run = analyze_pcap(data, ALL_CFGS, now=NOW, commit="c")

    # Đối chiếu trực tiếp lõi trước (kỳ vọng tính tay ở docstring của hàm dựng PCAP).
    assert run.summary.end_ns == 104_000_000_000          # mốc lớn nhất, không phải gói cuối tệp (100,5 s)
    by_port = {trial.attempt.dst_port: trial.outcome for trial in run.normalization.trials}
    assert by_port == {1000: TrialOutcome.TIMEOUT, 1001: TrialOutcome.CENSORED, 1002: TrialOutcome.TIMEOUT}
    assert run.normalization.unmatched_responses == 1 and run.normalization.duplicate_attempts == 0

    # Rồi tới các dòng hiển thị: đúng chỉ số THEO NHÃN, không chỉ tổng.
    norm = {row["Chỉ số"]: row["Giá trị"] for row in web.normalization_rows(run)}
    assert norm[LABEL_TIMEOUT] == "2" and norm[LABEL_CENSORED] == "1" and norm[LABEL_UNMATCHED] == "1"
    assert norm["Số lượt xét (trial) SUCCESS (nhận SYN-ACK đúng hạn)"] == "0"
    assert norm["Số lượt xét (trial) FAILURE (nhận RST-ACK đúng hạn)"] == "0"


def test_timeout_and_censored_labels_on_the_streamlit_page(app) -> None:
    run_with_file(app, late_reply_and_out_of_order_pcap())

    assert not app.exception
    frame = app.dataframe[1].value      # bảng thống kê sau chuẩn hóa (bảng 0 là thống kê tệp)
    shown = dict(zip(frame["Chỉ số"], frame["Giá trị"]))
    assert shown[LABEL_TIMEOUT] == "2" and shown[LABEL_CENSORED] == "1" and shown[LABEL_UNMATCHED] == "1"


def test_header_only_pcap_shows_statistics_without_crash() -> None:
    stored = web.compute_result(make_pcap([]), ALL_CFGS, now=NOW, commit="c")
    stats = {row["Chỉ số"]: row["Giá trị"] for row in web.file_stat_rows(stored.run)}

    assert stored.error is None and stats["Trạng thái đọc"] == "Rỗng (không có gói nào)"
    assert stats["Số gói"] == "0" and "Gói đầu tiên (UTC)" not in stats
    for algorithm in ALL_CFGS:
        table = web.pair_table(stored.run.results[algorithm.algorithm_id], stored.run.summary.start_ns)
        assert (table.rows, table.total, table.alerted) == ([], 0, 0)


def test_time_formatting_is_integer_exact() -> None:
    assert web.format_seconds(2_600_000_000) == "2.600000000"
    assert web.format_seconds(1) == "0.000000001"
    # 1_700_000_000 s + 123_456_789 ns: float sẽ làm mất chữ số cuối, số nguyên thì không.
    assert web.format_utc(1_700_000_000_123_456_789) == "2023-11-14T22:13:20.123456789Z"


# --------------------------------------------------------------------------
# Lỗi nhập liệu: thông điệp tiếng Việt, không ném ngoại lệ ra giao diện
# --------------------------------------------------------------------------
@pytest.mark.parametrize("data, message", [
    (b"", "Tệp rỗng hoặc sai magic: không phải PCAP cổ điển."),
    (b"day khong phai pcap, chi la rac" * 5, "Tệp rỗng hoặc sai magic: không phải PCAP cổ điển."),
    (b"\x0a\x0d\x0d\x0a" + bytes(40), "Chưa hỗ trợ PCAPNG; hãy dùng tệp PCAP cổ điển."),
    (b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00", "Header PCAP bị thiếu hoặc bị cắt: cần ít nhất 24 byte."),
    (make_pcap([(1, 0, syn())])[:-5], "Record cuối bị cắt: thiếu dữ liệu gói."),
    (make_pcap([], link_type=113), "Chưa hỗ trợ Link type 113; chỉ nhận Ethernet (1)."),
])
def test_input_errors_are_shown_as_vietnamese_messages(data, message) -> None:
    stored = web.compute_result(data, ALL_CFGS, now=NOW, commit="c")

    assert stored.error == message
    assert stored.run is None and stored.downloads is None
    assert stored.key == web.input_key(data, ALL_CFGS)


def test_oversized_file_is_rejected_with_core_message() -> None:
    stored = web.compute_result(bytes(DEFAULT_MAX_BYTES + 1), ALL_CFGS)

    assert stored.error == f"PCAP vượt giới hạn {DEFAULT_MAX_BYTES} byte."


# --------------------------------------------------------------------------
# Khóa nhập và "không dùng lại kết quả cũ"
# --------------------------------------------------------------------------
def test_input_key_changes_with_file_and_every_parameter() -> None:
    data = scan_and_normal_pcap()
    base = web.input_key(data, ALL_CFGS)

    assert web.input_key(data, ALL_CFGS) == base
    assert web.input_key(data, tuple(reversed(ALL_CFGS))) == base      # thứ tự cấu hình không ảnh hưởng
    assert web.input_key(data + b"\x00", ALL_CFGS) != base             # đổi tệp
    assert web.input_key(data, ALL_CFGS[1:]) != base                   # bớt một thuật toán
    changed_sw = DetectorConfig(Algorithm.SW, threshold=4, window_ns=10_000_000_000)
    assert web.input_key(data, (CUSUM_CFG, changed_sw, TRW_CFG)) != base
    one_ns = DetectorConfig(Algorithm.SW, threshold=3, window_ns=10_000_000_001)
    assert web.input_key(data, (CUSUM_CFG, one_ns, TRW_CFG)) != base   # lệch 1 ns vẫn khác


def test_input_key_follows_integer_ns_not_float_seconds() -> None:
    data = scan_and_normal_pcap()
    key = lambda seconds: web.input_key(data, web.build_configs({
        "cusum_on": False, "trw_on": False, "sw_window_s": seconds}))

    assert key(0.1) == key(0.1 + 1e-12)           # cùng 100_000_000 ns
    assert key(0.1) != key(0.100000001)           # 100_000_001 ns
    assert key(10) == key(10.0)


def test_old_result_is_never_shown_for_different_input() -> None:
    data = scan_and_normal_pcap()
    stored = web.compute_result(data, ALL_CFGS, now=NOW, commit="c")
    same_key = web.input_key(data, ALL_CFGS)
    other_params = web.input_key(data, ALL_CFGS[1:])
    other_file = web.input_key(data + b"\x00", ALL_CFGS)

    assert web.select_current_result(None, same_key) == (None, "chua_co")
    assert web.select_current_result(stored, same_key) == (stored, "khop")
    assert web.select_current_result(stored, other_params) == (None, "cu")
    assert web.select_current_result(stored, other_file) == (None, "cu")
    assert web.select_current_result(stored, None) == (None, "cu")   # đã bỏ tệp hoặc tham số đang sai


# --------------------------------------------------------------------------
# Đọc benchmark đã lưu (thư mục giả trong tmp_path)
# --------------------------------------------------------------------------
SUMMARY_TEXT = "input_id,source,stage,median_ns\nsynthetic__1000,synthetic,parse,1500\n"
METADATA = {"platform_note": "Đo trên Windows; sơ bộ.", "data_note": "Dữ liệu tổng hợp.",
            "timing": {"scope_note": "Chỉ đo trong tiến trình."}, "git": {"working_tree_dirty": True}}


def make_run_dir(root: Path, name: str, summary: str | None = SUMMARY_TEXT, metadata: str | None = None) -> Path:
    run_dir = root / name
    run_dir.mkdir(parents=True)
    if summary is not None:
        (run_dir / "summary.csv").write_text(summary, encoding="utf-8")
    text = json.dumps(METADATA, ensure_ascii=False) if metadata is None else metadata
    if text != "":
        (run_dir / "metadata.json").write_text(text, encoding="utf-8")
    return run_dir


def test_list_benchmark_runs_sorted_newest_first_and_missing_root(tmp_path: Path) -> None:
    make_run_dir(tmp_path, "20261001T000000Z")
    make_run_dir(tmp_path, "20261025T101500Z")
    (tmp_path / "ghi_chu.txt").write_text("không phải thư mục", encoding="utf-8")

    assert web.list_benchmark_runs(tmp_path) == ["20261025T101500Z", "20261001T000000Z"]
    assert web.list_benchmark_runs(tmp_path / "khong_ton_tai") == []
    assert not (tmp_path / "khong_ton_tai").exists()      # chỉ đọc, không tạo thư mục
    assert web.list_benchmark_runs(tmp_path / "ghi_chu.txt") == []
    assert web.BENCHMARK_DIR.parts[-3:] == ("experiments", "results", "benchmark")


def test_load_complete_benchmark_run(tmp_path: Path) -> None:
    view = web.load_benchmark_run(make_run_dir(tmp_path, "r1"))

    assert (view.status, view.problems) == ("ok", ())
    assert view.summary_rows == [{"input_id": "synthetic__1000", "source": "synthetic",
                                  "stage": "parse", "median_ns": "1500"}]
    assert web.benchmark_notes(view.metadata) == {
        "platform_note": "Đo trên Windows; sơ bộ.", "data_note": "Dữ liệu tổng hợp.",
        "scope_note": "Chỉ đo trong tiến trình.", "working_tree_dirty": True}


@pytest.mark.parametrize("summary, metadata, status, problem", [
    (None, None, "partial", "Thiếu summary.csv."),
    (SUMMARY_TEXT, "", "partial", "Thiếu metadata.json."),
    (SUMMARY_TEXT, "{không phải json", "partial", "metadata.json không phải JSON hợp lệ."),
    (SUMMARY_TEXT, "[1, 2]", "partial", "metadata.json không phải một đối tượng JSON."),
    ("input_id,source\n", None, "partial", "summary.csv không có dòng dữ liệu nào."),
    (None, "", "error", "Thiếu summary.csv."),
])
def test_load_benchmark_run_reports_missing_or_broken_files(tmp_path, summary, metadata, status, problem) -> None:
    view = web.load_benchmark_run(make_run_dir(tmp_path, "r", summary, metadata))

    assert view.status == status
    assert any(problem in text for text in view.problems)


def test_load_benchmark_run_handles_missing_dir_and_bad_encoding(tmp_path: Path) -> None:
    missing = web.load_benchmark_run(tmp_path / "khong_co")
    run_dir = make_run_dir(tmp_path, "latin1")
    (run_dir / "summary.csv").write_bytes(b"input_id\n\xff\xfe\n")
    broken = web.load_benchmark_run(run_dir)

    assert missing.status == "error" and len(missing.problems) == 2
    assert broken.status == "partial" and broken.problems[0] == "summary.csv không đúng mã hóa UTF-8."
    assert web.benchmark_notes({}) == {"platform_note": None, "data_note": None,
                                       "scope_note": None, "working_tree_dirty": None}


# --------------------------------------------------------------------------
# Trang Streamlit thật bằng AppTest (cần extra ``web``)
# --------------------------------------------------------------------------
@pytest.fixture
def app():
    """Trang chính của MODULE ĐANG ĐƯỢC IMPORT (không phải đường dẫn cứng), đã chạy lần đầu."""
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    return AppTest.from_file(str(Path(web.__file__)), default_timeout=60).run()


def run_with_file(app, data: bytes) -> None:
    """Tải tệp lên rồi bấm "Chạy phân tích"."""
    app.file_uploader(key="tep_pcap").set_value(("mau.pcap", data, "application/octet-stream")).run()
    app.button(key="chay_phan_tich").click().run()


def test_page_builds_in_vietnamese(app) -> None:
    assert not app.exception
    assert app.title[0].value == "Phát hiện quét cổng dọc từ tệp PCAP"
    assert [tab.label for tab in app.tabs] == ["Phân tích PCAP", "Kết quả benchmark đã lưu"]
    assert any("Tham số minh họa, chưa tinh chỉnh" in caption.value for caption in app.sidebar.caption)
    labels = [w.label for kind in (app.checkbox, app.number_input, app.button, app.file_uploader)
              for w in kind]
    assert labels      # có widget
    for label in labels:   # nhãn chính: có chữ tiếng Việt (có dấu) và không có từ tiếng Anh dự đoán được
        assert any(ord(ch) > 127 for ch in label), label
        assert not {"upload", "run", "download", "settings", "threshold", "enable"} & set(label.lower().split())
    assert app.button(key="chay_phan_tich").disabled      # chưa có tệp -> chưa chạy được


def test_upload_run_shows_core_numbers_and_downloads(app) -> None:
    data = scan_and_normal_pcap()
    run_with_file(app, data)

    assert not app.exception
    assert [m.label for m in app.metric] == ["Số cặp (nguồn, đích)", "Số cặp có cảnh báo"] * 3
    # Tham số mặc định (K = 8, ngưỡng CUSUM = 8, thứ tự hiển thị SW, CUSUM, TRW): máy quét có 10 cổng khác
    # nhau nên SW đạt 10 >= 8 (cảnh báo); CUSUM chỉ lên tới 5 < 8 (không cảnh báo); TRW cảnh báo như
    # trên. Cả 3 thuật toán đều thấy 2 cặp.
    assert [m.value for m in app.metric] == ["2", "1", "2", "0", "2", "1"]
    # 2 bảng thống kê (0, 1) + 3 bảng cặp (2 = SW, 3 = CUSUM, 4 = TRW).
    assert len(app.dataframe) == 5
    sw_table, cusum_table = app.dataframe[2].value, app.dataframe[3].value
    # SW: cổng khác nhau thứ 8 là i = 7, lúc 100 + 3,5 s = 3,5 s sau gói đầu, SYN là gói số 14.
    assert sw_table[web.COL_SRC][0] == SCANNER
    assert (sw_table[web.COL_REL][0], sw_table[web.COL_EVIDENCE][0]) == ("3.500000000", 14)
    # Hiển thị số nguyên: cột bằng chứng/điểm/ngưỡng của SW là Int64 (không thành "14.0" do có ô trống).
    assert [str(sw_table[c].dtype) for c in (web.COL_EVIDENCE, web.COL_SCORE, web.COL_THRESHOLD)] == ["Int64"] * 3
    assert sw_table[web.COL_EVIDENCE].isna().tolist() == [False, True]
    assert (cusum_table[web.COL_MAX][0], cusum_table[web.COL_ALERT][0]) == (5, "Không")
    assert len(app.get("download_button")) == 2
    sha = web.input_key(data, web.build_configs(web.default_form_values())).split(":")[0]
    assert {b.proto.label for b in app.get("download_button")} == {"Tải kết quả JSON", "Tải kết quả CSV"}
    # Đuôi tệp trong URL của nút khớp nhãn (JSON -> .json, CSV -> .csv).
    assert {b.proto.label: b.proto.url.rsplit(".", 1)[-1] for b in app.get("download_button")} == {
        "Tải kết quả JSON": "json", "Tải kết quả CSV": "csv"}
    assert sha[:12] in app.session_state[web.SESSION_KEY].downloads[0]


def test_changing_parameters_hides_old_result_until_rerun(app) -> None:
    run_with_file(app, scan_and_normal_pcap())
    assert len(app.dataframe) == 5

    app.number_input(key="sw_threshold").set_value(5).run()
    assert not app.exception and len(app.dataframe) == 0 and len(app.get("download_button")) == 0
    assert any("không còn khớp" in w.value for w in app.warning)

    app.number_input(key="sw_threshold").set_value(8).run()      # trả lại đúng tham số cũ -> khớp lại
    assert len(app.dataframe) == 5 and not any("không còn khớp" in w.value for w in app.warning)

    app.number_input(key="sw_threshold").set_value(5).run()
    app.button(key="chay_phan_tich").click().run()               # chạy lại với tham số mới
    assert len(app.dataframe) == 5
    assert app.session_state[web.SESSION_KEY].run.configs[1].threshold == 5


def test_changing_file_hides_old_result(app) -> None:
    run_with_file(app, scan_and_normal_pcap())
    app.file_uploader(key="tep_pcap").set_value(("khac.pcap", make_pcap([(1, 0, syn())]), "x")).run()

    assert len(app.dataframe) == 0 and any("không còn khớp" in w.value for w in app.warning)


@pytest.mark.parametrize("data, message", [
    (b"", "Tệp rỗng hoặc sai magic: không phải PCAP cổ điển."),
    (b"\x0a\x0d\x0d\x0a" + bytes(40), "Chưa hỗ trợ PCAPNG; hãy dùng tệp PCAP cổ điển."),
])
def test_bad_upload_shows_vietnamese_error_without_traceback(app, data, message) -> None:
    run_with_file(app, data)

    assert not app.exception
    assert [e.value for e in app.error] == [message]


def test_no_algorithm_enabled_shows_error_and_blocks_run(app) -> None:
    for key in ("sw_on", "cusum_on", "trw_on"):
        app.checkbox(key=key).uncheck()
    app.file_uploader(key="tep_pcap").set_value(("mau.pcap", scan_and_normal_pcap(), "x")).run()

    assert not app.exception
    assert any("Hãy bật ít nhất một thuật toán" in e.value for e in app.error)
    assert app.button(key="chay_phan_tich").disabled


# --------------------------------------------------------------------------
# Tab benchmark bằng AppTest. Dữ liệu benchmark ở đây là TỔNG HỢP (không phải số đo thật),
# dựng trong tmp_path; BENCHMARK_DIR của module được monkeypatch sang tmp_path.
# --------------------------------------------------------------------------
BENCHMARK_SCRIPT = "import portscan_lab.web_app as w\nw.main()\n"
LINUX_WARNING = "Số đo trên hệ điều hành không phải Linux chỉ là sơ bộ"


def benchmark_app(monkeypatch, root: Path):
    """Chạy trang với BENCHMARK_DIR trỏ vào ``root``. Dùng ``from_string`` để trang dùng ĐÚNG module đã monkeypatch."""
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    monkeypatch.setattr(web, "BENCHMARK_DIR", root)
    return AppTest.from_string(BENCHMARK_SCRIPT, default_timeout=60).run()


def test_benchmark_tab_shows_notes_and_dirty_warning(monkeypatch, tmp_path: Path) -> None:
    make_run_dir(tmp_path, "20261001T000000Z")
    make_run_dir(tmp_path, "20261025T101500Z")     # METADATA tổng hợp: working_tree_dirty = True
    app = benchmark_app(monkeypatch, tmp_path)

    assert not app.exception
    warnings = [w.value for w in app.warning]
    assert any(LINUX_WARNING in text for text in warnings)
    assert "Ghi chú nền tảng: Đo trên Windows; sơ bộ." in warnings
    assert any("working_tree_dirty = true" in text for text in warnings)
    assert "Ghi chú dữ liệu: Dữ liệu tổng hợp." in [i.value for i in app.info]
    assert "Phạm vi đo thời gian: Chỉ đo trong tiến trình." in [i.value for i in app.info]
    assert app.selectbox(key="chon_benchmark").options == ["20261025T101500Z", "20261001T000000Z"]
    assert app.selectbox(key="chon_benchmark").value == "20261025T101500Z"   # mới nhất trước
    assert [tab.label for tab in app.tabs] == ["Phân tích PCAP", "Kết quả benchmark đã lưu"]
    # Bảng tóm tắt dùng tiêu đề cột tiếng Việt: tab phân tích có 0 bảng (chưa chạy), tab benchmark có 1.
    assert len(app.dataframe) == 1
    assert list(app.dataframe[0].value.columns) == ["Đầu vào", "Nguồn dữ liệu", "Công đoạn", "Trung vị (ns)"]
    assert not app.error


def test_benchmark_tab_clean_tree_has_no_dirty_warning(monkeypatch, tmp_path: Path) -> None:
    clean = {**METADATA, "git": {"working_tree_dirty": False}, "platform_note": "Đo trên Linux VM."}
    make_run_dir(tmp_path, "r1", metadata=json.dumps(clean, ensure_ascii=False))
    app = benchmark_app(monkeypatch, tmp_path)

    assert not app.exception
    assert not any("working_tree_dirty" in w.value for w in app.warning)
    assert any("working_tree_dirty = false" in c.value for c in app.caption)
    assert any(LINUX_WARNING in w.value for w in app.warning)     # cảnh báo nền tảng luôn hiện
    assert "Ghi chú nền tảng: Đo trên Linux VM." in [w.value for w in app.warning]


def test_benchmark_tab_unknown_tree_state_and_broken_files(monkeypatch, tmp_path: Path) -> None:
    metadata = {"platform_note": "p"}      # thiếu git -> không xác định được
    make_run_dir(tmp_path, "r1", summary=None, metadata=json.dumps(metadata))
    app = benchmark_app(monkeypatch, tmp_path)

    assert not app.exception
    assert any("Không xác định được trạng thái cây làm việc Git" in c.value for c in app.caption)
    assert any("Thiếu summary.csv." in w.value for w in app.warning)    # tệp thiếu -> cảnh báo, không sập
    assert not any("working_tree_dirty = true" in w.value for w in app.warning)


def test_benchmark_tab_empty_folder_and_missing_folder(monkeypatch, tmp_path: Path) -> None:
    empty = tmp_path / "rong"
    empty.mkdir()
    app = benchmark_app(monkeypatch, empty)
    assert not app.exception
    assert "Chưa có kết quả benchmark đã lưu." in [i.value for i in app.info]
    assert any(LINUX_WARNING in w.value for w in app.warning)       # cảnh báo vẫn hiện khi chưa có kết quả
    assert len(app.selectbox) == 0

    missing = tmp_path / "khong_ton_tai"
    app = benchmark_app(monkeypatch, missing)
    assert not app.exception and "Chưa có kết quả benchmark đã lưu." in [i.value for i in app.info]
    assert not missing.exists()      # giao diện không tạo thư mục


def test_unchecking_algorithm_disables_only_its_parameter_widgets(app) -> None:
    groups = {"sw_on": ("sw_threshold", "sw_window_s"),
              "cusum_on": ("cusum_threshold", "cusum_bin_s", "cusum_kappa"),
              "trw_on": ("trw_theta_normal", "trw_theta_scan", "trw_p_detect", "trw_p_false_alarm",
                         "trw_timeout_s")}
    assert not any(app.number_input(key=k).disabled for keys in groups.values() for k in keys)

    for off, keys in groups.items():
        app.checkbox(key=off).uncheck().run()
        for other, other_keys in groups.items():
            assert all(app.number_input(key=k).disabled == (other == off) for k in other_keys), (off, other)
        app.checkbox(key=off).check().run()


def test_visible_text_has_no_stray_english_words(app) -> None:
    run_with_file(app, scan_and_normal_pcap())
    texts = [e.value for kind in (app.markdown, app.caption, app.subheader, app.header, app.title,
                                  app.warning, app.info, app.error) for e in kind]
    texts += [w.label for kind in (app.checkbox, app.number_input, app.button, app.file_uploader) for w in kind]
    texts += [b.proto.label for b in app.get("download_button")]
    texts += [tab.label for tab in app.tabs]
    words = {w.lower() for text in texts for w in text.replace("-", " ").replace("/", " ").split()}
    # "results" không nằm trong danh sách vì có trong đường dẫn thư mục experiments/results/benchmark/.
    stray = {"detector", "tune", "traffic", "upload", "download", "threshold", "settings", "run", "enable", "window", "file", "files", "error", "warning", "analysis"}

    assert texts and not (words & stray), words & stray


# --------------------------------------------------------------------------
# Cấu hình Streamlit của dự án (.streamlit/config.toml): chỉ nghe 127.0.0.1, không gửi thống kê
# --------------------------------------------------------------------------
PROJECT_ROOT = Path(web.__file__).resolve().parents[2]


def test_streamlit_config_binds_localhost_and_matches_upload_limit() -> None:
    import tomllib

    config = tomllib.loads((PROJECT_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))

    assert config["server"]["address"] == "127.0.0.1"
    assert config["server"]["headless"] is True
    assert config["server"]["port"] == 8765
    assert config["browser"]["gatherUsageStats"] is False
    # maxUploadSize tính bằng MiB và phải đúng bằng giới hạn 100 MiB của bộ đọc PCAP.
    assert config["server"]["maxUploadSize"] * 1024 * 1024 == DEFAULT_MAX_BYTES == web.DEFAULT_MAX_BYTES


# --------------------------------------------------------------------------
# Kích thước tệp: kiểm tra TRƯỚC khi băm/phân tích
# --------------------------------------------------------------------------
def test_file_size_error_boundary_and_message() -> None:
    limit = 100 * 1024 * 1024

    assert web.file_size_error(0, limit) is None
    assert web.file_size_error(limit, limit) is None          # đúng bằng giới hạn vẫn nhận
    message = web.file_size_error(limit + 1, limit)
    # Nêu giới hạn bằng MiB và kích thước thực (byte lẫn MiB), bằng tiếng Việt.
    assert message == (f"Tệp quá lớn: {limit + 1} byte (100.00 MiB), vượt giới hạn 100 MiB "
                       f"({limit} byte). Hãy chọn tệp nhỏ hơn.")
    assert "5.00 MiB" in web.file_size_error(5 * 1024 * 1024, 1024 * 1024)


def count_input_key_calls(monkeypatch) -> list:
    """Bọc ``web.input_key`` để đếm số lần gọi (mỗi lần gọi là một lần băm cả tệp)."""
    calls = []
    real = web.input_key

    def counting(data, configs):
        calls.append(len(data))
        return real(data, configs)

    monkeypatch.setattr(web, "input_key", counting)
    return calls


def module_app():
    """Trang chính chạy qua module ``web`` đang import (để monkeypatch có tác dụng)."""
    pytest.importorskip("streamlit")
    from streamlit.testing.v1 import AppTest
    return AppTest.from_string(BENCHMARK_SCRIPT, default_timeout=60)


def test_oversized_upload_is_rejected_without_hashing_and_hides_old_result(monkeypatch) -> None:
    limit = 1024 * 1024
    monkeypatch.setattr(web, "DEFAULT_MAX_BYTES", limit)     # giới hạn nhỏ để test nhanh
    calls = count_input_key_calls(monkeypatch)
    app = module_app().run()
    run_with_file(app, scan_and_normal_pcap())               # một lần chạy hợp lệ trước
    assert len(app.dataframe) == 5 and calls            # có kết quả cũ và đã băm

    calls.clear()
    big = bytes(limit + 1)
    app.file_uploader(key="tep_pcap").set_value(("lon.pcap", big, "x")).run()

    assert not app.exception
    assert [e.value for e in app.error] == [web.file_size_error(len(big), limit)]
    assert "vượt giới hạn 1 MiB" in app.error[0].value and str(len(big)) in app.error[0].value
    assert calls == []                                       # KHÔNG băm tệp quá lớn
    assert app.button(key="chay_phan_tich").disabled         # khóa nút chạy
    assert len(app.dataframe) == 0 and len(app.get("download_button")) == 0   # không hiện kết quả cũ
    assert not any("không còn khớp" in w.value for w in app.warning)
    assert not any("Hãy tải lên" in i.value for i in app.info)   # đã có tệp (dù quá lớn) nên không nhắc tải lên


def test_upload_exactly_at_limit_is_accepted(monkeypatch) -> None:
    data = scan_and_normal_pcap()
    monkeypatch.setattr(web, "DEFAULT_MAX_BYTES", len(data))
    app = module_app().run()
    run_with_file(app, data)

    assert not app.exception and not app.error and len(app.dataframe) == 5


def test_removing_file_locks_button_without_stale_rerun_hint(monkeypatch) -> None:
    app = module_app().run()
    run_with_file(app, scan_and_normal_pcap())
    assert len(app.dataframe) == 5

    app.file_uploader(key="tep_pcap").set_value(None).run()

    assert not app.exception
    assert app.button(key="chay_phan_tich").disabled
    assert len(app.dataframe) == 0 and len(app.get("download_button")) == 0
    # Nút đang khóa nên KHÔNG được bảo "hãy bấm Chạy phân tích" vì kết quả cũ; chỉ nhắc tải tệp.
    assert not any("không còn khớp" in w.value for w in app.warning)
    assert any("Hãy tải lên một tệp PCAP" in i.value for i in app.info)


# --------------------------------------------------------------------------
# Lỗi đọc benchmark: thông điệp cố định tiếng Việt, không lộ lỗi Python thô
# --------------------------------------------------------------------------
RAW_PYTHON_FRAGMENTS = ("codec", "utf-8", "Traceback", "Error", "decode", "0x", "Expecting", "line 1", "column")


@pytest.mark.parametrize("name, payload, expected", [
    ("metadata.json", b"\xff\xfe\x00{", "metadata.json không đúng mã hóa UTF-8."),
    ("metadata.json", b"{khong phai json", "metadata.json không phải JSON hợp lệ."),
    ("summary.csv", b"input_id\n\xff\xfe\n", "summary.csv không đúng mã hóa UTF-8."),
])
def test_broken_benchmark_files_show_fixed_vietnamese_messages(monkeypatch, tmp_path, name, payload, expected) -> None:
    run_dir = make_run_dir(tmp_path, "r1")
    (run_dir / name).write_bytes(payload)

    view = web.load_benchmark_run(run_dir)
    app = benchmark_app(monkeypatch, tmp_path)

    assert expected in view.problems
    assert not app.exception
    shown = [w.value for w in app.warning] + [e.value for e in app.error]
    assert expected in shown
    for text in view.problems + tuple(shown):
        assert not [fragment for fragment in RAW_PYTHON_FRAGMENTS if fragment in text], text


def test_unreadable_benchmark_file_message_is_fixed_vietnamese(tmp_path: Path) -> None:
    run_dir = make_run_dir(tmp_path, "r1")
    (run_dir / "metadata.json").unlink()
    (run_dir / "metadata.json").mkdir()      # là thư mục nên mở đọc sẽ lỗi OSError

    view = web.load_benchmark_run(run_dir)

    assert "Không đọc được metadata.json (lỗi truy cập tệp)." in view.problems


@pytest.mark.parametrize("metadata", [
    {"platform_note": "p", "git": "chuỗi"},       # git không phải đối tượng
    {"platform_note": "p", "timing": "chuỗi"},    # timing không phải đối tượng
    {"git": ["working_tree_dirty"], "timing": 5},
])
def test_benchmark_notes_tolerate_non_dict_git_and_timing(monkeypatch, tmp_path, metadata) -> None:
    notes = web.benchmark_notes(metadata)
    assert notes["working_tree_dirty"] is None and notes["scope_note"] is None

    make_run_dir(tmp_path, "r1", metadata=json.dumps(metadata, ensure_ascii=False))
    app = benchmark_app(monkeypatch, tmp_path)

    assert not app.exception
    assert any("Không xác định được trạng thái cây làm việc Git" in c.value for c in app.caption)
    assert not any("working_tree_dirty = " in text for text in [w.value for w in app.warning] +
                   [c.value for c in app.caption if "Không xác định" not in c.value])


# --------------------------------------------------------------------------
# Câu giải thích quan trọng trên trang kết quả (dùng PCAP công khai nhỏ, chỉ đọc)
# --------------------------------------------------------------------------
PUBLIC_PCAP = (PROJECT_ROOT / "data" / "raw" / "public" / "vertical_scan"
               / "portscan_29ports_one-way_short__titaniumorca.pcap")
NOT_A_LABEL = "không phải nhãn thật và không phải bằng chứng có tấn công"
TRW_LATE_NOTE = "cảnh báo của TRW muộn hơn SW/CUSUM cỡ thời gian timeout"


def public_pcap_bytes() -> bytes:
    if not PUBLIC_PCAP.is_file():
        pytest.skip("Không có PCAP công khai nhỏ trong data/raw/public/ (dữ liệu không nằm trong Git).")
    return PUBLIC_PCAP.read_bytes()


def test_result_page_states_alert_is_not_a_label_and_trw_is_late(app) -> None:
    run_with_file(app, public_pcap_bytes())

    assert not app.exception and not app.error and len(app.dataframe) == 5
    assert any(NOT_A_LABEL in m.value for m in app.markdown)
    assert any(TRW_LATE_NOTE in c.value for c in app.caption)


def test_trw_late_note_only_when_trw_ran(app) -> None:
    app.checkbox(key="trw_on").uncheck()
    run_with_file(app, public_pcap_bytes())

    assert not app.exception and len(app.dataframe) == 4      # 2 bảng thống kê + SW + CUSUM
    assert not any(TRW_LATE_NOTE in c.value for c in app.caption)
    assert any(NOT_A_LABEL in m.value for m in app.markdown)   # câu "không phải nhãn thật" luôn có


# --------------------------------------------------------------------------
# Quét chữ tiếng Anh trong ô bảng (tab phân tích với PCAP công khai, tab benchmark với dữ liệu thật)
# --------------------------------------------------------------------------
ISO_UTC = re.compile(r"\d{4}-\d\d-\d\dT[\d:]+\.\d+Z")
# Thuật ngữ kỹ thuật hợp lệ. Mã kết quả (success...), nguồn (synthetic...) và công đoạn (normalize) chỉ được
# phép khi kèm giải thích tiếng Việt trong ngoặc; điều đó được kiểm riêng ở từng test.
TECH_WORDS = {
    "sw", "cusum", "trw", "pcap", "json", "csv", "syn", "ack", "rst", "ip", "ipv4", "tcp", "utc", "ns", "iqr",
    "mib", "rss", "bin", "ethernet", "trial", "attempt", "timeout",
    "success", "failure", "censored", "synthetic", "public", "lab", "normalize",
}
# Từ tiếng Anh dễ rò rỉ vào nhãn. Không dùng danh sách "từ ASCII lạ" vì tiếng Việt có nhiều từ chỉ gồm
# chữ ASCII ("sau", "khi", "cao", "gian"...).
ENGLISH_WORDS = {
    "detector", "tune", "traffic", "upload", "download", "threshold", "settings", "run", "enable", "window",
    "file", "files", "error", "warning", "analysis", "score", "alert", "alerts", "source", "stage", "input",
    "median", "total", "packet", "packets", "second", "seconds", "max", "evidence", "pair", "pairs", "result",
    "results", "yes", "true", "false", "none", "nan", "note", "start", "time", "count", "name", "value",
    "status", "column", "runs", "measured", "throughput", "peak", "memory", "data",
}


def stray_english(texts) -> set:
    """Các ô/từ nghi là tiếng Anh. Hai luật:

    * Luật 1 (theo từ): từ nằm trong ``ENGLISH_WORDS``.
    * Luật 2 (theo ô): ô có chữ cái nhưng không có chữ có dấu tiếng Việt thì mọi từ chữ cái ASCII phải thuộc
      ``TECH_WORDS``. Mã có gạch dưới/chữ số (ví dụ ``evidence_index``, ``Q1``) là mã máy đọc nên bỏ qua.
    """
    found = set()
    for text in texts:
        cleaned = ISO_UTC.sub("", text)
        tokens = re.findall(r"\w+", cleaned)
        found |= {t for t in tokens if t.lower() in ENGLISH_WORDS}
        if not cleaned.isascii():
            continue
        if [t for t in tokens if t.isalpha() and t.lower() not in TECH_WORDS]:
            found.add(text)
    return found


def frame_texts(frame, skip_columns=()) -> list[str]:
    """Tên cột và mọi ô (trừ ô trống và các cột ``skip_columns``) của DataFrame thành danh sách chuỗi."""
    import pandas as pd

    kept = frame.drop(columns=list(skip_columns))
    cells = [str(value) for value in kept.to_numpy().ravel() if not pd.isna(value)]
    return [str(column) for column in kept.columns] + cells


def test_stray_english_scanner_catches_english_and_allows_tech_terms() -> None:
    clean = ["Số lượt SUCCESS (nhận SYN-ACK)", "1970-01-01T00:01:41.000000000Z", "evidence_index", "IQR (ns)",
             "Q1 (ns)", "Giao thức: ethernet", "sau khi loại lặp", "Điểm cao nhất", "14", "tcp"]
    assert stray_english(clean) == set()
    assert stray_english(["Threshold"]) == {"Threshold"}                 # luật 1
    assert stray_english(["Điểm score"]) == {"score"}                    # luật 1 với ô có dấu
    assert stray_english(["Resident size"]) == {"Resident size"}        # luật 2 (ô toàn ASCII, không phải thuật ngữ)
    assert stray_english(["SUCCESS", "Số gói"]) == set()                 # mã trần chỉ bị bắt bằng kiểm tra riêng
    # Ô có dấu tiếng Việt vẫn bị bắt nếu chứa từ tiếng Anh đứng riêng.
    assert stray_english(["Giá trị (no data)"]) == {"data"}
    assert stray_english(["Bộ nhớ peak"]) == {"peak"}
    assert stray_english(["Tốc độ throughput"]) == {"throughput"}


def test_analysis_tables_have_no_stray_english_with_public_pcap(app) -> None:
    run_with_file(app, public_pcap_bytes())
    assert not app.exception and len(app.dataframe) == 5

    texts = [text for table in app.dataframe for text in frame_texts(table.value)]
    assert len(texts) > 40
    assert stray_english(texts) == set()
    # Mọi dòng đếm kết quả lượt xét phải kèm giải thích tiếng Việt trong ngoặc (không để mã trần).
    outcome_rows = [t for t in texts if t.startswith("Số lượt xét (trial) ")]
    assert len(outcome_rows) == 4 and all("(" in t and t.endswith(")") for t in outcome_rows)
    assert not [t for t in texts if t in {"SUCCESS", "FAILURE", "TIMEOUT", "CENSORED"}]


EXPECTED_SUMMARY_TITLES = {
    "input_id": "Đầu vào", "source": "Nguồn dữ liệu", "stage": "Công đoạn", "measured_runs": "Số lần đo",
    "packet_count": "Số gói", "pcap_bytes": "Số byte PCAP", "median_ns": "Trung vị (ns)",
    "q1_ns": "Q1 (ns)", "q3_ns": "Q3 (ns)", "iqr_ns": "IQR (ns)", "min_ns": "Nhỏ nhất (ns)",
    "max_ns": "Lớn nhất (ns)", "packets_per_second": "Gói/giây", "mib_per_second": "MiB/giây",
    "peak_rss_bytes": "RSS đỉnh (byte)", "baseline_rss_bytes": "RSS nền (byte)",
    "baseline_peak_rss_bytes": "RSS đỉnh nền (byte)", "peak_rss_growth_bytes": "RSS đỉnh tăng thêm (byte)",
    "peak_rss_note": "Ghi chú RSS",
}


def test_benchmark_table_has_no_stray_english_with_real_benchmark_output(monkeypatch, tmp_path: Path) -> None:
    """Chạy benchmark THẬT (nhỏ) vào tmp_path rồi quét bảng tóm tắt hiển thị."""
    pytest.importorskip("streamlit")      # thiếu streamlit thì bỏ qua trước khi tốn công chạy benchmark
    spec = importlib.util.spec_from_file_location("benchmark_for_web_test", PROJECT_ROOT / "experiments" / "benchmark.py")
    benchmark = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "benchmark_for_web_test", benchmark)   # dataclass cần module có trong sys.modules
    # Không để __pycache__ trong experiments/: tiến trình con đo bộ nhớ (chạy sys.executable, không có -B) thừa kế
    # biến môi trường này; còn sys.dont_write_bytecode chỉ có tác dụng trong tiến trình hiện tại.
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    spec.loader.exec_module(benchmark)
    pcap = tmp_path / "mau_cong_khai.pcap"
    pcap.write_bytes(public_pcap_bytes())
    results = tmp_path / "ket_qua"
    config = benchmark.BenchmarkConfig(
        synthetic_packet_counts=(100,), public_pcaps=(pcap,), warmup_runs=0, measured_runs=1,
        results_root=results, tmp_dir=tmp_path / "tam", measure_memory=True, run_id="20261025T000000Z")
    pycache = PROJECT_ROOT / "experiments" / "__pycache__"
    had_pycache = pycache.exists()
    outcome = benchmark.run_benchmark(config)
    assert had_pycache or not pycache.exists()     # benchmark thật không được để __pycache__ mới trong experiments/
    with (outcome.run_dir / "summary.csv").open(encoding="utf-8", newline="") as handle:
        csv_header = next(csv.reader(handle))      # tiêu đề cột THẬT do run_benchmark ghi

    app = benchmark_app(monkeypatch, results)

    assert not app.exception and not app.error
    assert len(app.dataframe) == 1
    frame = app.dataframe[0].value
    # Khóa cả số cột lẫn đơn vị: đổi "(ns)" thành "(giây)" hoặc làm mất cột (vd. peak_rss_note) đều làm test rớt.
    # EXPECTED_SUMMARY_TITLES là bản viết tay độc lập với web.SUMMARY_HEADERS (tránh so một bảng với chính nó).
    assert "peak_rss_note" in csv_header
    assert list(frame.columns) == [EXPECTED_SUMMARY_TITLES[key] for key in csv_header]
    assert list(frame.columns) == [web.SUMMARY_HEADERS[key] for key in csv_header]
    assert "Công đoạn" in frame.columns and len(frame) == 2 * len(benchmark.stage_names(config.detector_configs))
    # Cột "Đầu vào" là tên tệp/mã đầu vào lấy từ dữ liệu nên không quét; các cột còn lại phải sạch.
    assert stray_english(frame_texts(frame, skip_columns=["Đầu vào"])) == set()
    stages = set(frame["Công đoạn"])
    assert all("(" in stage and stage.endswith(")") for stage in stages) and len(stages) == 7
    sources = set(frame["Nguồn dữ liệu"])
    assert sources == {web.SOURCE_TITLES["synthetic"], web.SOURCE_TITLES["public"]}
    # Không còn cột nào mang tên mã máy đọc trần (có gạch dưới) trong bảng hiển thị.
    assert not [column for column in frame.columns if "_" in column]
    assert not [w for w in app.warning if any(f in w.value for f in RAW_PYTHON_FRAGMENTS)]


# --------------------------------------------------------------------------
# Hình thức giao diện: CSS tĩnh an toàn, theme trong cấu hình, nhóm tham số ở thanh bên
# --------------------------------------------------------------------------
def test_page_css_is_static_and_contains_no_scripts_or_external_resources() -> None:
    css = web.PAGE_CSS.lower()

    assert css.strip().startswith("<style>") and css.strip().endswith("</style>")
    assert css.count("<style>") == 1 and css.count("</style>") == 1
    # Chuỗi chỉ gồm CSS: không có mã chạy, không tải tài nguyên ngoài, không nhận chỗ trống để ghép dữ liệu.
    for forbidden in ("<script", "javascript:", "http://", "https://", "url(", "@import", "{}", "%s", "$"):
        assert forbidden not in css, forbidden


def test_page_html_is_only_the_static_css_even_with_hostile_file_name(app) -> None:
    hostile = '<img src=x onerror=alert(1)>.pcap'
    app.file_uploader(key="tep_pcap").set_value((hostile, scan_and_normal_pcap(), "x")).run()
    app.button(key="chay_phan_tich").click().run()

    assert not app.exception
    html_blocks = [element.proto.body for element in app.get("html")]
    assert html_blocks == [web.PAGE_CSS.strip()]          # dữ liệu người dùng không đi vào HTML thô
    assert not any("onerror" in block for block in html_blocks)


def test_sidebar_groups_parameters_by_algorithm_without_changing_keys(app) -> None:
    labels = [expander.label for expander in app.sidebar.expander]

    assert labels == ["SW (cửa sổ trượt)", "CUSUM (cộng dồn)", "TRW (kiểm định tuần tự)"]
    assert len(app.sidebar.checkbox) == 3 and len(app.sidebar.number_input) == 10


def test_streamlit_theme_defines_light_and_dark_palettes_with_one_accent() -> None:
    import re
    import tomllib

    config = tomllib.loads((PROJECT_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    theme = config["theme"]
    hex_color = re.compile(r"#[0-9a-fA-F]{6}")

    assert theme["light"].keys() == theme["dark"].keys() >= {
        "primaryColor", "backgroundColor", "secondaryBackgroundColor", "textColor"}
    for palette in (theme["light"], theme["dark"]):
        assert all(hex_color.fullmatch(value) for value in palette.values())
    assert theme["light"]["backgroundColor"] != theme["dark"]["backgroundColor"]


def test_result_page_groups_blocks_in_bordered_containers_and_keeps_download_row(app) -> None:
    run_with_file(app, scan_and_normal_pcap())

    assert not app.exception
    # Mỗi thuật toán một khối riêng có tiêu đề rõ; thứ tự tiêu đề khớp thứ tự bảng.
    assert [s.value for s in app.subheader] == ["Thống kê tệp", "Thống kê sau chuẩn hóa", "SW (cửa sổ trượt)",
                                                  "CUSUM (cộng dồn)", "TRW (kiểm định tuần tự)", "Tải kết quả"]
    assert [b.key for b in app.get("download_button")] == ["tai_json", "tai_csv"]
