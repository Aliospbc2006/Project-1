"""Giao diện web CỤC BỘ (Streamlit) của dự án: tải PCAP, chỉnh tham số, chạy, xem và tải kết quả.

Chạy (chỉ nghe trên 127.0.0.1, không gửi thống kê dùng). Hãy chạy từ THƯ MỤC GỐC dự án:

    uv run --locked --extra web streamlit run src/portscan_lab/web_app.py --server.address 127.0.0.1 --server.headless true --browser.gatherUsageStats false

Tệp ``.streamlit/config.toml`` ở thư mục gốc đặt sẵn cùng các giá trị an toàn đó (địa chỉ 127.0.0.1,
cổng 8765, tắt thống kê, giới hạn tải lên 100 MiB), nên nếu quên cờ thì Streamlit vẫn không mở ra
mạng ngoài. Cấu hình này chỉ có tác dụng khi chạy từ thư mục gốc, vì vậy lệnh trên vẫn giữ các cờ tường minh.

Nguyên tắc:
* Giao diện KHÔNG chứa logic phát hiện: chỉ gọi ``analyze_pcap``, ``export_json``, ``export_csv``.
* Phần "thuần Python" (đổi tham số, dựng bảng, khóa nhập, đọc benchmark đã lưu) nằm riêng,
  không cần Streamlit nên test được; ``import streamlit`` chỉ nằm trong các hàm giao diện.
* Tệp tải lên chỉ nằm trong bộ nhớ, không ghi ra đĩa.
* Cảnh báo là đầu ra của detector, KHÔNG phải nhãn thật; nhãn và đánh giá nằm ngoài giao diện này.

Giới hạn đã biết: vài dòng chữ có sẵn của chính Streamlit (ví dụ "Drag and drop file here",
"Browse files" trong ô tải tệp) là tiếng Anh và nằm trong framework, mã của dự án không đổi được.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from math import isfinite
from pathlib import Path

# Import tuyệt đối (không dùng ``from .x``) vì Streamlit chạy tệp này như một script.
from portscan_lab.analysis import AnalysisRun, analyze_pcap
from portscan_lab.export import export_csv, export_json
from portscan_lab.models import Algorithm, ConfigError, DetectorConfig, InputError, PairResult, TrialOutcome
from portscan_lab.pcap import DEFAULT_MAX_BYTES

NS_PER_SECOND = 1_000_000_000
MAX_TABLE_ROWS = 500   # một bảng cặp chỉ hiển thị tối đa chừng này dòng
SESSION_KEY = "ket_qua_phan_tich"   # chỗ cất kết quả trong st.session_state
# Gốc dự án xác định từ vị trí tệp này, không phụ thuộc thư mục đang làm việc.
BENCHMARK_DIR = Path(__file__).resolve().parents[2] / "experiments" / "results" / "benchmark"

ALGORITHM_TITLES = {
    Algorithm.SW: "SW (cửa sổ trượt)",
    Algorithm.CUSUM: "CUSUM (cộng dồn)",
    Algorithm.TRW: "TRW (kiểm định tuần tự)",
}
SKIP_REASONS = {   # lý do gói bị bỏ qua -> giải thích tiếng Việt
    "malformed_frame": "khung hỏng hoặc bị cắt",
    "non_ipv4": "không phải IPv4",
    "fragmented_ipv4": "IPv4 phân mảnh",
    "non_tcp": "không phải TCP",
    "not_syn_or_response": "TCP nhưng không phải SYN, SYN-ACK hay RST-ACK",
}
# Nhãn HIỂN THỊ của kết quả một lượt xét (trial). Mã máy đọc (tên enum) giữ ở đầu, kèm giải thích đúng
# theo định nghĩa trong ``models.TrialOutcome`` và ``normalize_events``.
OUTCOME_TITLES = {
    TrialOutcome.SUCCESS: "SUCCESS (nhận SYN-ACK đúng hạn)",
    TrialOutcome.FAILURE: "FAILURE (nhận RST-ACK đúng hạn)",
    TrialOutcome.TIMEOUT: "TIMEOUT (hết thời gian chờ mà không có phản hồi đúng hạn)",
    TrialOutcome.CENSORED: "CENSORED (hạn chờ nằm sau mốc thời gian lớn nhất trong bản ghi, chưa biết kết quả)",
}
STATUS_TEXT = {"ok": "Bình thường", "empty": "Rỗng (không có gói nào)", "partial": "Đọc được một phần"}

# Tiêu đề cột của bảng cặp (hiển thị cho người dùng).
COL_SRC, COL_DST = "Nguồn", "Đích"
COL_MAX, COL_ALERT = "Điểm cao nhất", "Có cảnh báo"
COL_REL = "Cảnh báo đầu: giây từ gói đầu"
COL_UTC = "Cảnh báo đầu (UTC)"
COL_SCORE, COL_THRESHOLD = "Điểm tại cảnh báo", "Ngưỡng"
COL_EVIDENCE = "Gói bằng chứng (evidence_index, tính từ 0)"


# --------------------------------------------------------------------------
# 1. Tham số: từ form (đơn vị giây) sang DetectorConfig (đơn vị nanosecond)
# --------------------------------------------------------------------------
def default_form_values() -> dict:
    """Giá trị mặc định của form, thời gian tính bằng giây. Đây là tham số MINH HỌA, chưa tune."""
    return {
        "sw_on": True, "sw_threshold": 8, "sw_window_s": 10.0,
        "cusum_on": True, "cusum_threshold": 8.0, "cusum_bin_s": 1.0, "cusum_kappa": 1.0,
        "trw_on": True, "trw_theta_normal": 0.8, "trw_theta_scan": 0.2,
        "trw_p_detect": 0.99, "trw_p_false_alarm": 0.01, "trw_timeout_s": 3.0,
    }


def _number(value, name: str, *, minimum_exclusive: bool = True) -> int | float:
    """Kiểm tra ``value`` là số hữu hạn (không phải bool) và > 0 (hoặc >= 0); số nguyên-trị thì trả int."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value):
        raise ConfigError(f"{name} phải là một số hợp lệ.")
    if value < 0 or (minimum_exclusive and value == 0):
        raise ConfigError(f"{name} phải {'lớn hơn' if minimum_exclusive else 'không nhỏ hơn'} 0.")
    return int(value) if float(value).is_integer() else value


def _seconds_to_ns(seconds, name: str) -> int:
    """Đổi giây sang nanosecond NGUYÊN bằng ``round(giây * 1e9)``; giây phải > 0."""
    ns = round(_number(seconds, name) * NS_PER_SECOND)
    if ns < 1:
        raise ConfigError(f"{name} quá nhỏ: tối thiểu 1 nano giây (ns).")
    return ns


def build_configs(form: dict) -> tuple[DetectorConfig, ...]:
    """Tạo cấu hình cho các thuật toán đang BẬT (sắp theo tên thuật toán, như ``AnalysisRun.configs``).

    ``DetectorConfig`` chỉ kiểm tra đủ/thiếu tham số, không kiểm tra miền giá trị; còn các detector
    sẽ chia cho 0 nếu tham số sai. Vì vậy miền giá trị được kiểm tra ở đây, báo ``ConfigError`` tiếng Việt.
    """
    form = {**default_form_values(), **form}
    configs = []
    if form["sw_on"]:
        threshold = _number(form["sw_threshold"], "Ngưỡng K của SW")
        if not isinstance(threshold, int):
            raise ConfigError("Ngưỡng K của SW phải là số nguyên (số cổng khác nhau).")
        configs.append(DetectorConfig(Algorithm.SW, threshold=threshold,
                                      window_ns=_seconds_to_ns(form["sw_window_s"], "Cửa sổ W của SW")))
    if form["cusum_on"]:
        configs.append(DetectorConfig(
            Algorithm.CUSUM, threshold=_number(form["cusum_threshold"], "Ngưỡng của CUSUM"),
            bin_width_ns=_seconds_to_ns(form["cusum_bin_s"], "Độ rộng bin của CUSUM"),
            kappa=_number(form["cusum_kappa"], "Mức cho phép κ của CUSUM", minimum_exclusive=False)))
    if form["trw_on"]:
        theta_normal = _number(form["trw_theta_normal"], "θ bình thường của TRW")
        theta_scan = _number(form["trw_theta_scan"], "θ quét của TRW")
        p_detect = _number(form["trw_p_detect"], "Xác suất phát hiện P_D của TRW")
        p_false_alarm = _number(form["trw_p_false_alarm"], "Xác suất báo động giả P_F của TRW")
        if not (0 < theta_scan < theta_normal < 1):
            raise ConfigError("TRW cần 0 < θ quét < θ bình thường < 1.")
        if not (0 < p_false_alarm < p_detect < 1):
            raise ConfigError("TRW cần 0 < P_F < P_D < 1.")
        configs.append(DetectorConfig(
            Algorithm.TRW, theta_normal=theta_normal, theta_scan=theta_scan, p_detect=p_detect,
            p_false_alarm=p_false_alarm,
            response_timeout_ns=_seconds_to_ns(form["trw_timeout_s"], "Thời gian chờ (timeout) của TRW")))
    if not configs:
        raise ConfigError("Hãy bật ít nhất một thuật toán (SW, CUSUM hoặc TRW) ở thanh bên.")
    return tuple(sorted(configs, key=lambda config: config.algorithm_id.value))


# --------------------------------------------------------------------------
# 2. Chạy phân tích, khóa nhập, "không dùng lại kết quả cũ", dữ liệu tải xuống
# --------------------------------------------------------------------------
def run_analysis(data: bytes, configs, **options) -> AnalysisRun:
    """Gọi lõi ``analyze_pcap``; ``options`` (ví dụ ``now``, ``commit``) chuyển nguyên cho lõi."""
    return analyze_pcap(data, configs, **options)


def file_size_error(size: int, limit: int) -> str | None:
    """Thông báo lỗi tiếng Việt nếu tệp ``size`` byte vượt ``limit`` byte; ``None`` nếu chấp nhận được.

    Giao diện gọi hàm này TRƯỚC khi băm hay phân tích, để tệp quá lớn không tốn thêm thời gian ở mỗi lần vẽ lại.
    """
    if size <= limit:
        return None
    mib = 1024 * 1024
    return (f"Tệp quá lớn: {size} byte ({size / mib:.2f} MiB), vượt giới hạn {limit / mib:g} MiB "
            f"({limit} byte). Hãy chọn tệp nhỏ hơn.")


def input_key(data: bytes, configs) -> str:
    """Khóa nhập = SHA-256 của byte tệp + SHA-256 của bộ cấu hình (dạng nanosecond).

    Đổi tệp hoặc đổi bất kỳ tham số nào (kể cả 1 ns) thì khóa đổi.
    """
    plain = [c.to_dict() for c in sorted(configs, key=lambda c: c.algorithm_id.value)]
    config_digest = hashlib.sha256(json.dumps(plain, sort_keys=True).encode()).hexdigest()
    return f"{hashlib.sha256(data).hexdigest()}:{config_digest}"


def download_files(run: AnalysisRun) -> tuple[str, str, str, str]:
    """Trả ``(tên JSON, nội dung JSON, tên CSV, nội dung CSV)``; nội dung chính là chuỗi lõi xuất."""
    stem = f"portscan_{run.metadata.input_sha256[:12]}"
    return f"{stem}.json", export_json(run), f"{stem}.csv", export_csv(run)


def download_specs(downloads: tuple[str, str, str, str]) -> list[dict]:
    """Thông số hai nút tải xuống (nhãn, nội dung, tên tệp, kiểu MIME, khóa widget); nội dung là chuỗi lõi xuất.

    Tách riêng khỏi ``render_result`` để test được mà không cần Streamlit.
    """
    json_name, json_text, csv_name, csv_text = downloads
    return [
        {"label": "Tải kết quả JSON", "data": json_text, "file_name": json_name,
         "mime": "application/json", "key": "tai_json"},
        {"label": "Tải kết quả CSV", "data": csv_text, "file_name": csv_name,
         "mime": "text/csv", "key": "tai_csv"},
    ]


@dataclass(frozen=True)
class StoredResult:
    """Kết quả một lần bấm "Chạy phân tích", gắn với khóa nhập lúc chạy.

    Nếu đầu vào lỗi thì ``run`` và ``downloads`` là ``None`` và ``error`` chứa thông báo tiếng Việt.
    """

    key: str
    run: AnalysisRun | None
    error: str | None
    downloads: tuple[str, str, str, str] | None


def compute_result(data: bytes, configs, **options) -> StoredResult:
    """Chạy phân tích; lỗi nhập liệu dự đoán được (``InputError``/``ConfigError``) không làm sập ứng dụng."""
    key = input_key(data, configs)
    try:
        run = run_analysis(data, configs, **options)
    except (InputError, ConfigError) as error:
        return StoredResult(key, None, str(error), None)
    return StoredResult(key, run, None, download_files(run))


def select_current_result(stored: StoredResult | None, current_key: str | None):
    """Quyết định có hiển thị kết quả đã lưu không. Trả ``(kết quả hoặc None, trạng thái)``.

    Trạng thái: ``"chua_co"`` (chưa chạy lần nào), ``"khop"`` (khớp tệp/tham số hiện tại),
    ``"cu"`` (đã có kết quả nhưng tệp/tham số hiện tại khác -> KHÔNG hiển thị).
    """
    if stored is None:
        return None, "chua_co"
    if current_key is not None and stored.key == current_key:
        return stored, "khop"
    return None, "cu"


# --------------------------------------------------------------------------
# 3. Dựng bảng hiển thị (thuần Python)
# --------------------------------------------------------------------------
def format_seconds(ns: int) -> str:
    """Số nanosecond (>= 0) thành chuỗi giây chính xác, ví dụ 2_600_000_000 -> ``"2.600000000"``."""
    return f"{ns // NS_PER_SECOND}.{ns % NS_PER_SECOND:09d}"


def format_utc(ns: int) -> str:
    """Mốc epoch nanosecond thành chuỗi UTC đủ 9 chữ số lẻ, ví dụ ``1970-01-01T00:01:42.600000000Z``."""
    moment = datetime.fromtimestamp(ns // NS_PER_SECOND, timezone.utc)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{ns % NS_PER_SECOND:09d}Z"


def file_stat_rows(run: AnalysisRun) -> list[dict]:
    """Thống kê tệp: trạng thái, số gói, số byte, thời lượng traffic, đếm giao thức, gói bị bỏ qua."""
    summary = run.summary
    rows = [("Trạng thái đọc", STATUS_TEXT.get(summary.status.value, summary.status.value)),
            ("Số gói", summary.packet_count), ("Số byte (phần đã bắt)", summary.byte_count)]
    if summary.start_ns is not None and summary.end_ns is not None:
        rows.append(("Gói đầu tiên (UTC)", format_utc(summary.start_ns)))
        rows.append(("Thời lượng lưu lượng đã bắt (giây)", format_seconds(summary.end_ns - summary.start_ns)))
    rows += [(f"Giao thức: {name}", count) for name, count in summary.protocol_counts]
    rows += [(f"Gói bị bỏ qua: {name} ({SKIP_REASONS.get(name, 'lý do khác')})", count)
             for name, count in summary.skipped]
    return [{"Chỉ số": label, "Giá trị": str(value)} for label, value in rows]


def normalization_rows(run: AnalysisRun) -> list[dict]:
    """Thống kê sau chuẩn hóa: attempt, SYN lặp bị loại, phản hồi không ghép được, trial theo kết quả."""
    normalization = run.normalization
    outcomes = {outcome: 0 for outcome in TrialOutcome}
    for trial in normalization.trials:
        outcomes[trial.outcome] += 1
    rows = [("Số lượt thử (attempt) từ SYN, sau khi loại lặp", len(normalization.attempts)),
            ("SYN lặp bị loại", normalization.duplicate_attempts),
            ("Phản hồi không ghép được với SYN nào", normalization.unmatched_responses)]
    rows += [(f"Số lượt xét (trial) {OUTCOME_TITLES[outcome]}", count) for outcome, count in outcomes.items()]
    return [{"Chỉ số": label, "Giá trị": str(value)} for label, value in rows]


@dataclass(frozen=True)
class PairTable:
    """Bảng cặp đã cắt: ``rows`` (tối đa N dòng), ``total`` cặp và ``alerted`` cặp có cảnh báo (đếm ĐỦ)."""

    rows: list[dict]
    total: int
    alerted: int


def pair_table(results: tuple[PairResult, ...], start_ns: int | None, limit: int = MAX_TABLE_ROWS) -> PairTable:
    """Dựng bảng cặp của một thuật toán.

    Thứ tự xác định: cặp CÓ cảnh báo trước, rồi điểm cao nhất giảm dần, rồi theo (nguồn, đích).
    Thời điểm tương đối tính từ ``start_ns`` (gói đầu tiên của capture).
    """
    ordered = sorted(results, key=lambda r: (r.first_alert is None, -r.max_score, r.pair))
    rows = []
    for result in ordered[:limit]:
        alert = result.first_alert
        row = {COL_SRC: result.pair[0], COL_DST: result.pair[1], COL_MAX: result.max_score,
               COL_ALERT: "Có" if alert else "Không", COL_REL: None, COL_UTC: None,
               COL_SCORE: None, COL_THRESHOLD: None, COL_EVIDENCE: None}
        if alert is not None:
            row[COL_REL] = format_seconds(alert.first_timestamp_ns - start_ns)
            row[COL_UTC] = format_utc(alert.first_timestamp_ns)
            row[COL_SCORE], row[COL_THRESHOLD] = alert.score, alert.threshold
            row[COL_EVIDENCE] = alert.evidence_index
        rows.append(row)
    return PairTable(rows, len(ordered), sum(1 for r in ordered if r.first_alert is not None))


PAIR_NULLABLE_COLUMNS = (COL_SCORE, COL_THRESHOLD, COL_EVIDENCE)   # cột có thể trống (cặp không cảnh báo)


def integer_columns(rows: list[dict]) -> list[str]:
    """Tên các cột (trong ``PAIR_NULLABLE_COLUMNS``) chỉ chứa số nguyên và ``None``, có ít nhất một số nguyên.

    Lý do: pandas biến cột "số nguyên lẫn None" thành ``float64`` nên ``st.dataframe`` sẽ hiện "14.0"
    thay vì "14". Hàm này chỉ trả TÊN cột; dữ liệu thuần của ``pair_table`` không bị đổi.
    """
    names = []
    for name in PAIR_NULLABLE_COLUMNS:
        values = [row[name] for row in rows if row[name] is not None]
        if values and all(isinstance(v, int) and not isinstance(v, bool) for v in values):
            names.append(name)
    return names


def display_frame(rows: list[dict]):
    """Bảng cặp dạng pandas DataFrame để hiển thị: cột số nguyên có ô trống dùng kiểu ``Int64`` ("14", không "14.0").

    Chỉ dùng cho hiển thị; ``import pandas`` nằm trong hàm nên module vẫn import được khi chưa có pandas.
    """
    import pandas as pd

    frame = pd.DataFrame(rows)
    for name in integer_columns(rows):
        frame[name] = frame[name].astype("Int64")
    return frame


def truncation_note(table: PairTable, limit: int = MAX_TABLE_ROWS) -> str | None:
    """Dòng thông báo khi bảng bị cắt bớt; ``None`` nếu hiển thị đủ."""
    if table.total <= limit:
        return None
    return f"Đang hiển thị {limit}/{table.total} cặp; tải JSON/CSV để xem đầy đủ."


# --------------------------------------------------------------------------
# 4. Đọc kết quả benchmark đã lưu (chỉ đọc, không tạo thư mục, không chạy benchmark)
# --------------------------------------------------------------------------
SUMMARY_HEADERS = {   # tên cột trong summary.csv -> tiêu đề tiếng Việt (cột lạ giữ nguyên tên)
    "input_id": "Đầu vào", "source": "Nguồn dữ liệu", "stage": "Công đoạn", "measured_runs": "Số lần đo",
    "packet_count": "Số gói", "pcap_bytes": "Số byte PCAP", "median_ns": "Trung vị (ns)",
    "q1_ns": "Q1 (ns)", "q3_ns": "Q3 (ns)", "iqr_ns": "IQR (ns)", "min_ns": "Nhỏ nhất (ns)",
    "max_ns": "Lớn nhất (ns)", "packets_per_second": "Gói/giây", "mib_per_second": "MiB/giây",
    "peak_rss_bytes": "RSS đỉnh (byte)", "baseline_rss_bytes": "RSS nền (byte)",
    "baseline_peak_rss_bytes": "RSS đỉnh nền (byte)", "peak_rss_growth_bytes": "RSS đỉnh tăng thêm (byte)",
    "peak_rss_note": "Ghi chú RSS",
}
# Giá trị của cột "source" và "stage" trong summary.csv -> nhãn HIỂN THỊ (mã máy đọc giữ ở đầu).
SOURCE_TITLES = {"synthetic": "synthetic (tổng hợp)", "public": "public (PCAP công khai)",
                 "lab": "lab (PCAP lab)"}
STAGE_TITLES = {
    "read_parse": "read_parse (đọc và phân tích PCAP)", "normalize": "normalize (chuẩn hóa)",
    "detect_sw": "detect_sw (phát hiện bằng SW)", "detect_cusum": "detect_cusum (phát hiện bằng CUSUM)",
    "detect_trw": "detect_trw (phát hiện bằng TRW)", "detect_total": "detect_total (tổng các bộ phát hiện)",
    "end_to_end": "end_to_end (toàn bộ quy trình)",
}


def summary_display_rows(rows: list[dict]) -> list[dict]:
    """Dòng tóm tắt benchmark để HIỂN THỊ: tiêu đề cột tiếng Việt, cột nguồn/công đoạn có giải thích."""
    values = {"source": SOURCE_TITLES, "stage": STAGE_TITLES}
    return [{SUMMARY_HEADERS.get(key, key): values.get(key, {}).get(value, value) for key, value in row.items()}
            for row in rows]


@dataclass(frozen=True)
class BenchmarkView:
    """Kết quả đọc một thư mục benchmark: ``status`` là ``"ok"``, ``"partial"`` hoặc ``"error"``."""

    status: str
    problems: tuple[str, ...]
    summary_rows: list[dict]
    metadata: dict | None


def list_benchmark_runs(root: Path | None = None) -> list[str]:
    """Tên các thư mục con của thư mục benchmark, mới nhất trước (tên là mốc giờ UTC). Thiếu thư mục -> ``[]``."""
    folder = BENCHMARK_DIR if root is None else Path(root)
    try:
        return sorted((p.name for p in folder.iterdir() if p.is_dir()), reverse=True)
    except OSError:   # thư mục chưa tồn tại hoặc không đọc được
        return []


def load_benchmark_run(run_dir: Path) -> BenchmarkView:
    """Đọc ``summary.csv`` và ``metadata.json`` của một lần benchmark; tệp thiếu/hỏng được báo, không ném lỗi."""
    run_dir = Path(run_dir)
    problems, rows, metadata = [], [], None
    try:
        with open(run_dir / "summary.csv", encoding="utf-8", newline="") as stream:
            rows = [dict(row) for row in csv.DictReader(stream)]
        if not rows:
            problems.append("summary.csv không có dòng dữ liệu nào.")
    except FileNotFoundError:
        problems.append("Thiếu summary.csv.")
    except UnicodeDecodeError:   # thông điệp cố định, không đưa nguyên văn lỗi Python lên giao diện
        problems.append("summary.csv không đúng mã hóa UTF-8.")
    except csv.Error:
        problems.append("summary.csv không đúng cấu trúc CSV.")
    except OSError:
        problems.append("Không đọc được summary.csv (lỗi truy cập tệp).")
    try:
        loaded = json.loads((run_dir / "metadata.json").read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            metadata = loaded
        else:
            problems.append("metadata.json không phải một đối tượng JSON.")
    except FileNotFoundError:
        problems.append("Thiếu metadata.json.")
    except UnicodeDecodeError:   # phải đứng trước ValueError vì nó là lớp con của ValueError
        problems.append("metadata.json không đúng mã hóa UTF-8.")
    except ValueError:   # JSON hỏng (json.JSONDecodeError là lớp con của ValueError)
        problems.append("metadata.json không phải JSON hợp lệ.")
    except OSError:
        problems.append("Không đọc được metadata.json (lỗi truy cập tệp).")
    status = "ok" if rows and metadata is not None else "partial" if rows or metadata is not None else "error"
    return BenchmarkView(status, tuple(problems), rows, metadata)


def benchmark_notes(metadata: dict) -> dict:
    """Lấy các ghi chú cần hiển thị nổi bật; khóa thiếu thì trả ``None``."""
    timing, git = metadata.get("timing"), metadata.get("git")
    return {
        "platform_note": metadata.get("platform_note"),
        "data_note": metadata.get("data_note"),
        "scope_note": timing.get("scope_note") if isinstance(timing, dict) else None,
        "working_tree_dirty": git.get("working_tree_dirty") if isinstance(git, dict) else None,
    }


# --------------------------------------------------------------------------
# 5. Giao diện Streamlit (chỉ phần này mới import streamlit)
# --------------------------------------------------------------------------
# CSS TĨNH để làm đẹp trang. Đây là chuỗi do mã dự án viết sẵn: TUYỆT ĐỐI không ghép dữ liệu người dùng,
# tên tệp hay địa chỉ IP vào đây (tránh chèn mã độc vào trang). Dữ liệu động chỉ đi qua widget gốc của Streamlit.
# Không đặt màu chữ/màu nền cố định, để giao diện vẫn đọc tốt khi Streamlit chuyển sang nền tối;
# chỉ dùng màu nhấn (xanh lục lam) cho viền và các màu trung tính trong suốt.
PAGE_CSS = """
<style>
/* Vùng nội dung: giới hạn bề rộng để dễ đọc trên màn hình rộng, vẫn co lại trên màn hình hẹp. */
[data-testid="stMainBlockContainer"] {
    max-width: 1180px;
    padding-top: 2.5rem;
    padding-bottom: 4rem;
}
/* Tiêu đề trang dạng "hero": chữ đậm, có đường nhấn mảnh bên dưới. */
[data-testid="stMainBlockContainer"] h1 {
    font-size: 2.1rem;
    font-weight: 700;
    letter-spacing: -0.01em;
    padding-bottom: 0.4rem;
    border-bottom: 3px solid #14b8a6;
    display: inline-block;
}
/* Tiêu đề phụ trong khối kết quả: gọn hơn, không có khoảng trống thừa phía trên. */
[data-testid="stMainBlockContainer"] h3 {
    padding-top: 0.2rem;
    font-size: 1.3rem;
    font-weight: 650;
}
/* Nhãn tab đậm hơn một chút để dễ nhìn. */
[data-testid="stTabs"] button[role="tab"] {
    font-weight: 600;
}
/* Thẻ số liệu: bo góc, viền nhấn bên trái, nền trong suốt nhẹ (đọc tốt cả nền sáng lẫn tối). */
[data-testid="stMetric"] {
    padding: 0.8rem 1.1rem;
    border-radius: 0.7rem;
    border-left: 4px solid #14b8a6;
    background: rgba(20, 184, 166, 0.09);
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.10);
}
/* Khối có viền: bo góc và đổ bóng nhẹ như thẻ. */
[data-testid="stVerticalBlockBorderWrapper"] {
    border-radius: 0.8rem;
    box-shadow: 0 1px 4px rgba(0, 0, 0, 0.07);
}
/* Bảng dữ liệu: bo góc cho khớp với các thẻ. */
[data-testid="stDataFrame"] {
    border-radius: 0.6rem;
    overflow: hidden;
}
/* Nút chính ("Chạy phân tích") và nút tải: chữ đậm, bo góc, cao thoải mái. */
[data-testid="stBaseButton-primary"],
[data-testid="stDownloadButton"] button {
    font-weight: 600;
    border-radius: 0.6rem;
    min-height: 2.75rem;
}
/* Thanh bên: tiêu đề nhỏ gọn hơn, khoảng cách đều giữa các nhóm tham số. */
[data-testid="stSidebar"] h2 {
    font-size: 1.25rem;
    font-weight: 700;
}
[data-testid="stSidebar"] [data-testid="stExpander"] {
    border-radius: 0.7rem;
    margin-bottom: 0.35rem;
}
/* Màn hình hẹp (khoảng 1000px trở xuống): bớt lề hai bên để bảng không bị chật. */
@media (max-width: 1000px) {
    [data-testid="stMainBlockContainer"] {
        padding-left: 1.2rem;
        padding-right: 1.2rem;
    }
}
</style>
"""


def inject_page_css() -> None:
    """Chèn CSS tĩnh ``PAGE_CSS`` vào trang (một lần mỗi lần dựng trang)."""
    import streamlit as st

    st.html(PAGE_CSS)


def render_header() -> None:
    """Đầu trang: tiêu đề, một dòng mô tả và khối ghi chú quyền riêng tư (tách riêng khỏi tiêu đề)."""
    import streamlit as st

    st.title("Phát hiện quét cổng dọc từ tệp PCAP")
    st.caption("Phân tích ngoại tuyến, chạy cục bộ trên máy của bạn.")
    with st.container(border=True):
        st.caption("Quyền riêng tư: tệp tải lên chỉ nằm trong bộ nhớ, không ghi ra đĩa. "
                   "Kết quả chỉ là đầu ra của bộ phát hiện.")


def render_sidebar() -> dict:
    """Thanh bên: bật/tắt từng thuật toán và tham số; trả form (giây) để ``build_configs`` xử lý.

    Mỗi thuật toán nằm trong một khối gập (expander) riêng, mặc định mở sẵn. Khóa và nhãn của
    từng ô nhập giữ nguyên; thuật toán bị tắt thì các ô tham số của nó bị vô hiệu hóa.
    """
    import streamlit as st

    defaults = default_form_values()
    side = st.sidebar
    side.header("Tham số bộ phát hiện")
    side.caption("Tham số minh họa, chưa tinh chỉnh. Thời gian nhập bằng giây.")
    form = {}
    with side.expander("SW (cửa sổ trượt)", expanded=True):
        form["sw_on"] = st.checkbox("Bật SW", defaults["sw_on"], key="sw_on")
        form["sw_threshold"] = st.number_input("Ngưỡng K (số cổng khác nhau)", min_value=1, step=1,
                                               value=defaults["sw_threshold"], key="sw_threshold",
                                               disabled=not form["sw_on"])
        form["sw_window_s"] = st.number_input("Cửa sổ W (giây)", min_value=0.0, step=1.0, format="%g",
                                              value=defaults["sw_window_s"], key="sw_window_s",
                                              disabled=not form["sw_on"])
    with side.expander("CUSUM (cộng dồn)", expanded=True):
        form["cusum_on"] = st.checkbox("Bật CUSUM", defaults["cusum_on"], key="cusum_on")
        off = not form["cusum_on"]
        form["cusum_threshold"] = st.number_input("Ngưỡng", min_value=0.0, step=1.0, format="%g",
                                                  value=defaults["cusum_threshold"], key="cusum_threshold",
                                                  disabled=off)
        form["cusum_bin_s"] = st.number_input("Độ rộng bin (giây)", min_value=0.0, step=0.5, format="%g",
                                              value=defaults["cusum_bin_s"], key="cusum_bin_s", disabled=off)
        form["cusum_kappa"] = st.number_input("Mức cho phép κ (kappa)", min_value=0.0, step=0.5, format="%g",
                                              value=defaults["cusum_kappa"], key="cusum_kappa", disabled=off)
    with side.expander("TRW (kiểm định tuần tự)", expanded=True):
        form["trw_on"] = st.checkbox("Bật TRW", defaults["trw_on"], key="trw_on")
        off = not form["trw_on"]
        for name, label in (("trw_theta_normal", "θ bình thường (xác suất kết nối thành công)"),
                            ("trw_theta_scan", "θ quét (xác suất kết nối thành công của máy quét)"),
                            ("trw_p_detect", "Xác suất phát hiện P_D"),
                            ("trw_p_false_alarm", "Xác suất báo động giả P_F")):
            form[name] = st.number_input(label, min_value=0.0, max_value=1.0, step=0.01, format="%g",
                                         value=defaults[name], key=name, disabled=off)
        form["trw_timeout_s"] = st.number_input("Thời gian chờ phản hồi - timeout (giây)", min_value=0.0, step=0.5,
                                                format="%g", value=defaults["trw_timeout_s"],
                                                key="trw_timeout_s", disabled=off)
    return form


def render_pair_section(run: AnalysisRun, algorithm: Algorithm) -> None:
    """Một khối của một thuật toán: số cặp, số cặp có cảnh báo và bảng cặp (đã cắt bớt nếu quá dài)."""
    import streamlit as st

    table = pair_table(run.results[algorithm], run.summary.start_ns)
    with st.container(border=True):
        st.subheader(ALGORITHM_TITLES[algorithm])
        left, right = st.columns(2)
        left.metric("Số cặp (nguồn, đích)", table.total)
        right.metric("Số cặp có cảnh báo", table.alerted)
        if not table.rows:
            st.info("Không có cặp nào (không có SYN nào được phát hiện).")
            return
        st.dataframe(display_frame(table.rows), hide_index=True, width="stretch")
        note = truncation_note(table)
        if note:
            st.warning(note)


def render_result(stored: StoredResult) -> None:
    """Hiển thị kết quả (hoặc lỗi nhập liệu) của một lần chạy, kèm nút tải JSON/CSV."""
    import streamlit as st

    if stored.run is None:
        st.error(stored.error)
        return
    run = stored.run
    # Thứ tự bảng giữ nguyên: [0] thống kê tệp, [1] sau chuẩn hóa, rồi bảng của từng thuật toán.
    with st.container(border=True):
        st.subheader("Thống kê tệp")
        st.dataframe(file_stat_rows(run), hide_index=True, width="stretch")
    with st.container(border=True):
        st.subheader("Thống kê sau chuẩn hóa")
        st.dataframe(normalization_rows(run), hide_index=True, width="stretch")
    for algorithm in Algorithm:
        if algorithm in run.results:
            render_pair_section(run, algorithm)
    if Algorithm.TRW in run.results:
        st.caption("TRW chỉ biết kết quả kết nối khi có phản hồi hoặc hết timeout, nên cảnh báo của TRW "
                   "muộn hơn SW/CUSUM cỡ thời gian timeout.")
    with st.container(border=True):
        st.subheader("Tải kết quả")
        specs = download_specs(stored.downloads)
        for column, spec in zip(st.columns(len(specs)), specs):   # mỗi nút một cột, cùng một hàng
            column.download_button(spec["label"], spec["data"], file_name=spec["file_name"], mime=spec["mime"],
                                   key=spec["key"], width="stretch")


def render_analysis_tab(form: dict) -> None:
    """Tab phân tích: tải tệp, nút chạy, và kết quả CHỈ KHI còn khớp tệp + tham số hiện tại."""
    import streamlit as st

    with st.expander("Cách đọc kết quả"):
        st.markdown(
            "- **Cảnh báo** là đầu ra của bộ phát hiện, không phải nhãn thật và không phải bằng chứng có tấn công.\n"
            "- SW và CUSUM cảnh báo ngay khi điểm đạt ngưỡng; TRW cần biết kết quả kết nối nên cảnh báo muộn hơn "
            "(cỡ timeout khi cổng không phản hồi).\n"
            "- Nhãn và đánh giá (recall, FPR...) nằm ngoài giao diện này.\n"
            "- Chỉ số gói bằng chứng tính từ 0; Wireshark đánh số gói từ 1.")
    # Khối đầu vào (tải tệp + nút chạy + thông báo trạng thái) gom trong một khung có viền.
    with st.container(border=True):
        uploaded = st.file_uploader("Tải lên tệp PCAP cổ điển (chưa hỗ trợ PCAPNG)", key="tep_pcap")
        # Kiểm tra kích thước bằng ``uploaded.size`` TRƯỚC khi đọc/băm: tệp quá lớn không bị đọc thêm.
        size_error = file_size_error(uploaded.size, DEFAULT_MAX_BYTES) if uploaded is not None else None
        if size_error:
            st.error(size_error)
        data = uploaded.getvalue() if uploaded is not None and not size_error else None   # chỉ giữ trong bộ nhớ

        configs = None
        try:
            configs = build_configs(form)
        except (ConfigError, InputError) as error:
            st.error(str(error))
        current_key = input_key(data, configs) if data is not None and configs else None

        if st.button("Chạy phân tích", type="primary", disabled=current_key is None, key="chay_phan_tich",
                     width="stretch"):
            with st.spinner("Đang phân tích..."):
                st.session_state[SESSION_KEY] = compute_result(data, configs)

        stored, state = select_current_result(st.session_state.get(SESSION_KEY), current_key)
        if current_key is not None:
            if state == "cu":
                st.warning("Kết quả cũ không còn khớp tệp/tham số hiện tại, hãy bấm Chạy phân tích.")
        elif uploaded is None and configs:   # nút đang khóa vì chưa có tệp: nhắc tải tệp, không nhắc bấm nút
            st.info("Hãy tải lên một tệp PCAP cổ điển rồi bấm Chạy phân tích.")
    if stored is not None:
        render_result(stored)


def render_benchmark_tab() -> None:
    """Tab xem kết quả benchmark đã lưu (chỉ đọc; giao diện không chạy benchmark)."""
    import streamlit as st

    st.caption("Chỉ xem kết quả đã lưu trong experiments/results/benchmark/; giao diện này không chạy benchmark.")
    st.warning("Số đo trên hệ điều hành không phải Linux chỉ là sơ bộ; benchmark cuối cùng phải chạy trên Linux.")
    runs = list_benchmark_runs()
    if not runs:
        st.info("Chưa có kết quả benchmark đã lưu.")
        return
    chosen = st.selectbox("Chọn lần benchmark (mới nhất trước)", runs, key="chon_benchmark")
    view = load_benchmark_run(BENCHMARK_DIR / chosen)
    for problem in view.problems:
        (st.error if view.status == "error" else st.warning)(problem)
    if view.metadata is not None:
        notes = benchmark_notes(view.metadata)
        if notes["platform_note"]:
            st.warning(f"Ghi chú nền tảng: {notes['platform_note']}")
        if notes["data_note"]:
            st.info(f"Ghi chú dữ liệu: {notes['data_note']}")
        if notes["scope_note"]:
            st.info(f"Phạm vi đo thời gian: {notes['scope_note']}")
        dirty = notes["working_tree_dirty"]
        if dirty is True:
            st.warning("Cây làm việc Git có thay đổi chưa commit lúc đo (working_tree_dirty = true).")
        elif dirty is False:
            st.caption("Cây làm việc Git sạch lúc đo (working_tree_dirty = false).")
        else:
            st.caption("Không xác định được trạng thái cây làm việc Git lúc đo.")
    if view.summary_rows:
        with st.container(border=True):
            st.subheader("Tóm tắt thời gian")
            st.dataframe(summary_display_rows(view.summary_rows), hide_index=True, width="stretch")
    if view.metadata is not None:
        with st.expander("Siêu dữ liệu đầy đủ (metadata.json)"):
            st.json(view.metadata)


def main() -> None:
    """Dựng trang: CSS tĩnh, đầu trang, thanh bên tham số và hai tab."""
    import streamlit as st

    st.set_page_config(page_title="Phát hiện quét cổng dọc từ PCAP", layout="wide")
    inject_page_css()
    render_header()
    form = render_sidebar()
    analysis_tab, benchmark_tab = st.tabs(["Phân tích PCAP", "Kết quả benchmark đã lưu"])
    with analysis_tab:
        render_analysis_tab(form)
    with benchmark_tab:
        render_benchmark_tab()


if __name__ == "__main__":   # Streamlit chạy tệp này như script chính
    main()
