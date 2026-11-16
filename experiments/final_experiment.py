"""Chạy đánh giá CUỐI trên dữ liệu TEST với tham số đã khóa (script nghiên cứu, KHÔNG phải CLI).

Cách dùng: chạy ``python experiments/final_experiment.py`` (không đọc tham số dòng lệnh). Điều kiện cần, do chủ dự án
chuẩn bị theo thứ tự: (1) chạy ``param_search.py`` trên tập dev để khóa tham số; (2) CHÉP NGUYÊN VẸN
``frozen_params.json`` của lần tìm kiếm đã chọn vào ``DEFAULT_FROZEN_PARAMS_PATH`` (không sửa; tên thư mục kết quả của
tìm kiếm chứa ``run_id`` nên không thể là đường dẫn cố định); (3) SAU KHI khóa mới thu PCAP test mới và viết manifest
test (``data/labels/test_manifest.json``). Thiếu một trong các bước đó thì script dừng với thông báo tiếng Việt.
Script này KHÔNG tune, KHÔNG sinh nhãn, KHÔNG đọc nhãn từ kết quả detector: nhãn chỉ đến từ manifest do con người cung cấp.

Các kiểm tra bảo vệ tính hợp lệ (vi phạm thì dừng, ``ExperimentError`` tiếng Việt):
  * manifest phải có ``set_name = "test"`` (manifest dev bị từ chối);
  * ``frozen_params.json`` phải còn nguyên vẹn (mã băm tự thân ``content_sha256``; sửa tay bị phát hiện);
  * không rò rỉ dữ liệu: ``run_id`` hoặc sha256 PCAP của test KHÔNG được trùng tập dev (danh sách dev nằm trong tệp
    khóa), và manifest test không được là chính manifest dev; nếu cung cấp ``dev_manifest_path`` thì sha256 của nó
    phải khớp ``manifest_sha256`` đã khóa (bắt trường hợp manifest dev bị đổi sau khi khóa);
  * "khóa trước khi thu": mọi run test phải có ``collected_at >= frozen_at`` (đúng bằng thì chấp nhận); ngoài ra
    ``collected_at`` không được ở tương lai so với lúc chạy (bắt giờ ghi sai múi giờ).

Phương pháp: với mỗi run test, ``analyze_pcap`` chạy CẢ ba thuật toán bằng đúng cấu hình đã khóa (và đúng
``dedup_interval_ns`` đã khóa), rồi ``evaluate_runs`` tính ma trận nhầm lẫn và metric. Báo cáo gồm tổng gộp và các
nhóm theo ``scenario`` (``kind``, ``ports``, ``rate_pps``, ``port_state``): mỗi nhóm được đánh giá lại độc lập trên
tập con run (một lần ``evaluate_runs`` cho mỗi nhóm), ghi kèm số run/đơn vị ``n`` để tránh diễn giải quá mức (nhóm
chỉ vài đơn vị thì tỉ lệ rất không ổn định). Mẫu số bằng 0 cho ``N/A`` (ví dụ nhóm chỉ toàn normal không có Recall).
Có hai kiểu nhóm: ``cell`` (đúng một tổ hợp đủ bốn trường) và theo từng trường riêng lẻ (``kind``, ``ports``, ...); giá
trị ``null`` của một trường tạo thành nhóm riêng ``null`` chứ không bị bỏ.

KHÔNG có ngưỡng "đạt/không đạt": kết quả kém vẫn là kết quả hợp lệ và được ghi nguyên văn.
``claims_allowed = false`` (kèm lý do) nếu có dữ liệu tổng hợp ở tập test HOẶC ở tập dev đã dùng để khóa tham số.

Đầu ra ``experiments/results/final/<run_id>/``: ``metrics.csv``, ``units.csv``, ``metadata.json``. Không ghi đè thư
mục có sẵn và không để lại thư mục dở dang khi lỗi.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sys
from typing import Any, Callable, Sequence

_EXPERIMENTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EXPERIMENTS_DIR.parent
if str(_EXPERIMENTS_DIR) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENTS_DIR))

_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True      # import anh em không được để lại experiments/__pycache__
try:
    import lab_manifest
    import param_search
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode

from lab_manifest import (
    ExperimentError, ManifestRun, check_label_windows, claims_assessment, configure_output_encoding, environment_info,
    json_text, load_manifest, metric_cell, publish_directory, read_pcap_bytes, source_commit, syn_time_ranges,
    utc_text, validate_run_id, write_csv,
)
from param_search import FrozenParams, load_frozen
from portscan_lab.analysis import analyze_pcap
from portscan_lab.evaluate import AlgorithmEvaluation, EvaluationRun, evaluate_runs
from portscan_lab.models import Algorithm, ConfigError, InputError, Label
from portscan_lab.pcap import read_pcap

FINAL_SCHEMA_VERSION = 1

DEFAULT_TEST_MANIFEST_PATH = _REPO_ROOT / "data" / "labels" / "test_manifest.json"
DEFAULT_FROZEN_PARAMS_PATH = _REPO_ROOT / "data" / "labels" / "frozen_params.json"
DEFAULT_DEV_MANIFEST_PATH = _REPO_ROOT / "data" / "labels" / "dev_manifest.json"
DEFAULT_PCAP_BASE_DIR = _REPO_ROOT / "data" / "raw" / "lab"
DEFAULT_OUTPUT_ROOT = _EXPERIMENTS_DIR / "results" / "final"

LIMITATIONS = (
    "Detector chỉ giữ cảnh báo ĐẦU TIÊN của mỗi cặp; cảnh báo nằm ngoài cửa sổ nhãn [start_ns, end_ns) bị coi là "
    "không cảnh báo (đếm ở alerts_outside_window).",
    "Số run và số đơn vị theo từng nhóm kịch bản thường rất nhỏ (cột n_units): tỉ lệ theo nhóm rất không ổn định, "
    "không suy diễn quá mức; kết quả chỉ áp dụng cho đúng kịch bản và môi trường đã thu.",
    "Tham số đã khóa lấy từ lưới tham số minh họa ở bước khóa tham số, không được chứng minh là tối ưu.",
    "Độ trễ của TRW gồm cả thời gian chờ phản hồi/timeout nên không so sánh trực tiếp với SW/CUSUM; độ trễ chỉ tính cho "
    "TP có scan_start_ns và là thời gian trong PCAP, không phải thời gian chạy của máy.",
    "Kiểm tra 'khóa trước khi thu' dựa trên collected_at do chủ dự án tự ghi trong manifest và mã băm tự thân của tệp "
    "khóa; công cụ không thể chứng minh các giá trị đó là trung thực.",
    "Tệp khóa và content_sha256 chỉ phát hiện việc sửa tay sau khi khóa, không phải chữ ký số và không xác thực người tạo.",
    "Có thể lùi frozen_at (qua SearchConfig.now) và final_experiment có thể chạy nhiều lần với các tệp khóa khác nhau, "
    "nên quy trình 'khóa trước khi thu' dựa vào sự trung thực của chủ dự án; chủ dự án chỉ được chạy final MỘT lần.",
    "PCAP 'gần trùng' (thêm byte hoặc gói) có sha256 khác nên vượt qua phép đối chiếu sha256 giữa dev và test; công cụ "
    "không phát hiện được kiểu rò rỉ này.",
)
NO_PASS_FAIL_NOTE = ("Không có ngưỡng đạt/không đạt: kết quả kém vẫn là kết quả hợp lệ và được báo cáo nguyên văn.")
NA_NOTE = "N/A nghĩa là mẫu số bằng 0 (không tính được), khác với giá trị 0."


# --------------------------------------------------------------------------
# Cấu hình
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class FinalConfig:
    """Mọi lựa chọn của một lần chạy cuối.

    * ``test_manifest_path``: manifest TEST; ``pcap_base_dir``: thư mục gốc đường dẫn PCAP (mặc định: thư mục chứa manifest);
    * ``frozen_params_path``: ``frozen_params.json`` (nguồn duy nhất của tham số);
    * ``dev_manifest_path``: tùy chọn; nếu có thì sha256 của nó phải khớp ``manifest_sha256`` đã khóa;
    * ``output_root`` / ``run_id``: nơi tạo ``<run_id>/`` (``run_id`` mặc định lấy từ giờ UTC);
    * ``now``: thời điểm chạy (có múi giờ; mặc định giờ hiện tại); ``commit``: thay commit Git (dùng cho test).
    """

    test_manifest_path: Path
    frozen_params_path: Path
    output_root: Path
    run_id: str | None = None
    dev_manifest_path: Path | None = None
    pcap_base_dir: Path | None = None
    now: datetime | None = None
    commit: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "test_manifest_path", Path(self.test_manifest_path))
        object.__setattr__(self, "frozen_params_path", Path(self.frozen_params_path))
        object.__setattr__(self, "output_root", Path(self.output_root))
        for name in ("dev_manifest_path", "pcap_base_dir"):
            if getattr(self, name) is not None:
                object.__setattr__(self, name, Path(getattr(self, name)))
        if self.run_id is not None:
            validate_run_id(self.run_id)
        if self.now is not None and self.now.utcoffset() is None:
            raise ConfigError("now phải có múi giờ (timezone-aware).")


# --------------------------------------------------------------------------
# Kiểm tra quy trình
# --------------------------------------------------------------------------
def check_protocol(frozen: FrozenParams, test_runs: Sequence[ManifestRun], now: datetime) -> dict[str, Any]:
    """Kiểm tra rò rỉ dữ liệu và thứ tự thời gian; vi phạm thì ``ExperimentError``, đạt thì trả bằng chứng cho metadata."""
    dev_ids, dev_hashes = set(frozen.dev_run_ids), set(frozen.dev_pcap_sha256)
    shared_ids = sorted(run.run_id for run in test_runs if run.run_id in dev_ids)
    shared_hashes = sorted(run.run_id for run in test_runs if run.sha256 in dev_hashes)
    if shared_ids or shared_hashes:
        raise ExperimentError(
            "Rò rỉ dữ liệu: run test trùng với tập dev đã dùng để khóa tham số"
            + (f"; run_id trùng: {', '.join(shared_ids)}" if shared_ids else "")
            + (f"; PCAP (sha256) trùng: {', '.join(shared_hashes)}" if shared_hashes else "")
            + ". Dữ liệu test phải là PCAP mới, thu sau khi khóa.")
    too_early = [f"{run.run_id} ({run.collected_at})" for run in test_runs if run.collected_at_utc < frozen.frozen_at]
    if too_early:
        raise ExperimentError(
            f"Vi phạm 'khóa trước khi thu': các run sau có collected_at sớm hơn frozen_at ({utc_text(frozen.frozen_at)}): "
            + ", ".join(too_early) + ". Dữ liệu test phải được thu SAU khi khóa tham số.")
    future = [f"{run.run_id} ({run.collected_at})" for run in test_runs if run.collected_at_utc > now]
    if future:
        raise ExperimentError("collected_at nằm ở tương lai so với thời điểm chạy (kiểm tra lại giờ UTC trong "
                              f"manifest): {', '.join(future)}.")
    collected = sorted(run.collected_at_utc for run in test_runs)
    return {
        "rule": "mọi run test phải có collected_at >= frozen_at và collected_at <= thời điểm chạy",
        "frozen_at": utc_text(frozen.frozen_at),
        "earliest_collected_at": utc_text(collected[0]),
        "latest_collected_at": utc_text(collected[-1]),
        "satisfied": True,
        "leak_check": {"dev_run_count": len(dev_ids), "run_id_overlap": [], "pcap_sha256_overlap": [],
                       "same_manifest_as_dev": False},
    }


# --------------------------------------------------------------------------
# Chia nhóm theo kịch bản
# --------------------------------------------------------------------------
_FIELDS = ("kind", "ports", "rate_pps", "port_state")
_NUMERIC_FIELDS = ("ports", "rate_pps")


def _normalize(name: str, value: Any) -> Any:
    """Số nguyên-trị viết dạng float (2.0) coi là số nguyên (2) để 2 và 2.0 cùng một nhóm."""
    if name in _NUMERIC_FIELDS and isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def _text(value: Any) -> str:
    return "null" if value is None else str(value)


def _sort_key(name: str, value: Any) -> tuple:
    """Khóa sắp xếp: ports/rate_pps theo THỨ TỰ SỐ (2 trước 10), null xếp cuối; trường chữ theo chữ (null là chuỗi "null")."""
    if name in _NUMERIC_FIELDS:
        return (1, 0) if value is None else (0, value)
    return (0, _text(value))


def scenario_groups(runs: Sequence[ManifestRun]) -> list[tuple[str, str, list[ManifestRun]]]:
    """``[(loại nhóm, tên nhóm, các run)]``: nhóm ``cell`` (đủ bốn trường) rồi từng trường riêng; xác định thứ tự.

    Giá trị số được chuẩn hóa trước khi nhóm (2.0 -> 2) và sắp theo thứ tự số; tên nhóm vẫn là chữ ``name=giá trị``
    / giá trị như cũ nên định dạng cột ``scope`` không đổi.
    """
    groups: dict[tuple[str, str], tuple[tuple, list[ManifestRun]]] = {}
    for run in runs:
        values = {name: _normalize(name, value) for name, value in run.scenario.as_dict().items()}
        cell = "|".join(f"{name}={_text(values[name])}" for name in _FIELDS)
        cell_key = tuple(_sort_key(name, values[name]) for name in _FIELDS)
        groups.setdefault(("cell", cell), (cell_key, []))[1].append(run)
        for name in _FIELDS:
            groups.setdefault((name, _text(values[name])), (_sort_key(name, values[name]), []))[1].append(run)
    order = {"cell": 0, **{name: index + 1 for index, name in enumerate(_FIELDS)}}
    ordered = sorted(groups.items(), key=lambda item: (order[item[0][0]], item[1][0]))
    return [(kind, scope, members) for (kind, scope), (_, members) in ordered]


METRIC_COLUMNS = (
    "scope_type", "scope", "n_runs", "n_units", "n_scan", "n_normal", "algorithm", "tp", "fp", "tn", "fn", "recall",
    "fpr", "precision", "f1", "latency_detected", "latency_median_ns", "latency_min_ns", "latency_max_ns", "missed",
    "unavailable", "early", "excluded_unknown", "no_detector_result", "unlabeled_pairs", "unlabeled_alerted_pairs",
    "alerts_outside_window",
)
UNIT_COLUMNS = (
    "algorithm", "run_id", "src", "dst", "label", "outcome", "first_alert_ns", "alert_ns", "latency_ns",
    "alert_outside_window", "had_detector_result", "data_origin", "scenario_kind", "scenario_ports",
    "scenario_rate_pps", "scenario_port_state",
)


def _metric_rows(scope_type: str, scope: str, n_runs: int,
                 evaluations: dict[Algorithm, AlgorithmEvaluation]) -> list[dict[str, Any]]:
    rows = []
    for algorithm, evaluation in evaluations.items():
        confusion, metrics, latency, diag = (evaluation.confusion, evaluation.metrics, evaluation.latency,
                                             evaluation.diagnostics)
        rows.append({
            "scope_type": scope_type, "scope": scope, "n_runs": n_runs,
            "n_units": confusion.tp + confusion.fp + confusion.tn + confusion.fn,
            "n_scan": confusion.tp + confusion.fn, "n_normal": confusion.fp + confusion.tn,
            "algorithm": algorithm.value, "tp": confusion.tp, "fp": confusion.fp, "tn": confusion.tn,
            "fn": confusion.fn, "recall": metric_cell(metrics.recall), "fpr": metric_cell(metrics.fpr),
            "precision": metric_cell(metrics.precision), "f1": metric_cell(metrics.f1),
            "latency_detected": latency.detected, "latency_median_ns": metric_cell(latency.median_ns),
            "latency_min_ns": metric_cell(latency.min_ns), "latency_max_ns": metric_cell(latency.max_ns),
            "missed": latency.missed, "unavailable": latency.unavailable, "early": latency.early,
            "excluded_unknown": diag.excluded_unknown, "no_detector_result": diag.no_detector_result,
            "unlabeled_pairs": diag.unlabeled_pairs, "unlabeled_alerted_pairs": diag.unlabeled_alerted_pairs,
            "alerts_outside_window": diag.alerts_outside_window,
        })
    return rows


def _unit_rows(evaluations: dict[Algorithm, AlgorithmEvaluation], runs: Sequence[ManifestRun]) -> list[dict[str, Any]]:
    by_id = {run.run_id: run for run in runs}
    rows = []
    for algorithm, evaluation in evaluations.items():
        for unit in evaluation.units:
            run = by_id[unit.run_id]
            scenario = run.scenario
            rows.append({
                "algorithm": algorithm.value, "run_id": unit.run_id, "src": unit.pair[0], "dst": unit.pair[1],
                "label": unit.label.value, "outcome": unit.outcome.value, "first_alert_ns": unit.first_alert_ns,
                "alert_ns": unit.alert_ns, "latency_ns": unit.latency_ns,
                "alert_outside_window": int(unit.alert_outside_window),
                "had_detector_result": int(unit.had_detector_result), "data_origin": run.data_origin,
                "scenario_kind": scenario.kind, "scenario_ports": scenario.ports,
                "scenario_rate_pps": scenario.rate_pps, "scenario_port_state": scenario.port_state,
            })
    return rows


def _display_path(path: Path) -> str:
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(_REPO_ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


@dataclass(frozen=True)
class FinalResult:
    run_dir: Path
    metric_rows: list[dict[str, Any]]
    unit_rows: list[dict[str, Any]]
    metadata: dict[str, Any]
    evaluations: dict[Algorithm, AlgorithmEvaluation]


# --------------------------------------------------------------------------
# Chạy
# --------------------------------------------------------------------------
def run_final(config: FinalConfig, *, progress: Callable[[str], None] | None = None) -> FinalResult:
    """Chạy đánh giá cuối trên manifest test với tham số đã khóa; ghi ``metrics.csv``, ``units.csv``, ``metadata.json``.

    Lỗi (``ExperimentError``/``ConfigError``/``InputError``, tiếng Việt): xem docstring đầu tệp. Khi lỗi không để lại
    thư mục kết quả nào.
    """
    log = progress or (lambda message: None)
    now = config.now or datetime.now(timezone.utc)
    run_id = config.run_id or utc_text(now).replace("-", "").replace(":", "")
    validate_run_id(run_id)
    if (config.output_root / run_id).exists():
        raise ExperimentError(f"Thư mục kết quả đã tồn tại, không ghi đè: {config.output_root / run_id}")

    frozen = load_frozen(config.frozen_params_path)
    dev_check: dict[str, Any] = {"provided": config.dev_manifest_path is not None, "sha256_matches_frozen": None}
    if config.dev_manifest_path is not None:
        dev = load_manifest(config.dev_manifest_path, verify_files=False)
        if dev.set_name != "dev":
            raise ExperimentError(f"dev_manifest_path trỏ tới manifest '{dev.set_name}', cần manifest 'dev'.")
        if dev.manifest_sha256 != frozen.manifest_sha256:
            raise ExperimentError("Manifest dev đã thay đổi sau khi khóa tham số: sha256 hiện tại "
                                  f"({dev.manifest_sha256}) khác sha256 đã khóa ({frozen.manifest_sha256}).")
        dev_check["sha256_matches_frozen"] = True

    manifest = load_manifest(config.test_manifest_path, config.pcap_base_dir)
    if manifest.set_name != "test":
        raise ExperimentError(f"Chạy cuối chỉ dùng manifest 'test'; manifest này là '{manifest.set_name}'. "
                              "Không dùng tập dev để báo cáo kết quả cuối.")
    if manifest.manifest_sha256 == frozen.manifest_sha256:
        raise ExperimentError("Rò rỉ dữ liệu: manifest test chính là manifest dev đã dùng để khóa tham số.")
    protocol = check_protocol(frozen, manifest.runs, now)

    commit_info = ({"commit": config.commit, "working_tree_dirty": None, "note": "commit do cấu hình chỉ định"}
                   if config.commit is not None else source_commit())
    commit_text = commit_info["commit"]
    configs = tuple(frozen.configs[a] for a in sorted(frozen.configs, key=lambda a: a.value))
    max_timeout_ns = frozen.configs[Algorithm.TRW].response_timeout_ns

    evaluation_runs: list[EvaluationRun] = []
    inputs: list[dict[str, Any]] = []
    window_warnings: list[str] = []
    for run in manifest.runs:
        log(f"Phân tích run {run.run_id} ({run.data_origin}) với tham số đã khóa ...")
        data = read_pcap_bytes(run)
        try:
            analysis = analyze_pcap(data, configs, dedup_interval_ns=frozen.dedup_interval_ns, now=now,
                                    commit=commit_text)
            summary, raw_attempts, _ = read_pcap(data)   # chỉ để kiểm tra cửa sổ nhãn (SYN thô, chưa loại lặp)
        except InputError as exc:
            raise ExperimentError(f"Run '{run.run_id}': PCAP không đọc được: {exc}") from None
        window_warnings += check_label_windows(run, syn_time_ranges(raw_attempts), summary.end_ns, max_timeout_ns)
        evaluation_runs.append(EvaluationRun(run.run_id, analysis.results, run.ground_truths))
        inputs.append({"run_id": run.run_id, "pcap": run.pcap, "sha256": run.sha256, "bytes": len(data),
                       "packet_count": summary.packet_count, "data_origin": run.data_origin,
                       "collected_at": run.collected_at, "scenario": run.scenario.as_dict()})
        del data, analysis

    log("Tính metric (tổng gộp và theo nhóm kịch bản) ...")
    overall = evaluate_runs(evaluation_runs)
    runs_by_id = {run.run_id: run for run in evaluation_runs}
    metric_rows = _metric_rows("all", "all", len(evaluation_runs), overall)
    group_info = []
    for scope_type, scope, members in scenario_groups(manifest.runs):
        subset = [runs_by_id[run.run_id] for run in members]
        metric_rows += _metric_rows(scope_type, scope, len(subset), evaluate_runs(subset))
        group_info.append({"scope_type": scope_type, "scope": scope, "runs": [run.run_id for run in members]})
    unit_rows = _unit_rows(overall, manifest.runs)

    test_origins = manifest.origin_counts()
    claims_reasons = []
    test_allowed, test_note = claims_assessment(test_origins)
    if not test_allowed:
        claims_reasons.append(f"Tập test: {test_note}")
    if not frozen.claims_allowed:
        claims_reasons.append(f"Tập dev dùng để khóa tham số: {frozen.claims_note}")
    claims_allowed = not claims_reasons
    counts = {label: sum(t.label is label for run in manifest.runs for t in run.ground_truths) for label in Label}
    metadata = {
        "final_schema_version": FINAL_SCHEMA_VERSION,
        "run_id": run_id,
        "created_at": utc_text(now),
        "test_manifest": {"path": _display_path(config.test_manifest_path), "sha256": manifest.manifest_sha256,
                          "set_name": manifest.set_name, "created_at": manifest.created_at,
                          "label_source": manifest.label_source},
        "pcap_base_dir": _display_path(manifest.base_dir),
        "frozen_params": {
            "path": _display_path(config.frozen_params_path), "file_sha256": frozen.file_sha256,
            "content_sha256": frozen.data["content_sha256"], "frozen_at": utc_text(frozen.frozen_at),
            "search_run_id": frozen.search_run_id, "dev_manifest_sha256": frozen.manifest_sha256,
            "grid_sha256": frozen.grid_sha256, "dedup_interval_ns": frozen.dedup_interval_ns,
            "commit_when_frozen": frozen.commit, "params": frozen.data["params"],
            "selection": frozen.data["selection"],
        },
        "dev_manifest_check": dev_check,
        "inputs": inputs,
        "data_origin_counts": {"test": test_origins, "dev": frozen.data_origin_counts},
        "claims_allowed": claims_allowed,
        "claims_note": " ".join(claims_reasons) if claims_reasons else None,
        "claims_reasons": claims_reasons,
        "freeze_before_collection": protocol,
        "unit_counts": {label.value: counts[label] for label in Label},
        "scenario_groups": group_info,
        "label_window_warnings": window_warnings,
        "git": commit_info,
        "environment": environment_info(),
        "limitations": list(LIMITATIONS),
        "no_pass_fail_note": NO_PASS_FAIL_NOTE,
        "na_note": NA_NOTE,
    }

    def write_files(directory: Path) -> None:
        write_csv(directory / "metrics.csv", METRIC_COLUMNS, metric_rows)
        write_csv(directory / "units.csv", UNIT_COLUMNS, unit_rows)
        (directory / "metadata.json").write_bytes(json_text(metadata).encode("utf-8"))

    run_dir = publish_directory(config.output_root, run_id, write_files)
    return FinalResult(run_dir, metric_rows, unit_rows, metadata, overall)


# --------------------------------------------------------------------------
# Điểm vào
# --------------------------------------------------------------------------
def main() -> None:
    """Điểm vào khi chạy trực tiếp: dùng đường dẫn mặc định (hằng số ``DEFAULT_*``), không đọc dòng lệnh."""
    configure_output_encoding()
    dev_path = DEFAULT_DEV_MANIFEST_PATH if Path(DEFAULT_DEV_MANIFEST_PATH).is_file() else None
    config = FinalConfig(test_manifest_path=DEFAULT_TEST_MANIFEST_PATH, frozen_params_path=DEFAULT_FROZEN_PARAMS_PATH,
                         output_root=DEFAULT_OUTPUT_ROOT, dev_manifest_path=dev_path,
                         pcap_base_dir=DEFAULT_PCAP_BASE_DIR)
    if dev_path is None:
        print("Không thấy manifest dev: bỏ qua phép đối chiếu sha256 manifest dev (vẫn chặn rò rỉ bằng danh sách "
              "run_id/sha256 trong tệp khóa).")
    try:
        result = run_final(config, progress=print)
    except (ExperimentError, ConfigError, InputError) as exc:
        print(f"LỖI: {exc}")
        raise SystemExit(1) from None
    print()
    print(f"{'thuật toán':<10}{'TP':>5}{'FP':>5}{'TN':>5}{'FN':>5}{'recall':>9}{'FPR':>9}{'precision':>11}{'F1':>9}")
    fmt = lambda value: "N/A" if value is None else f"{value:.3f}"
    for algorithm, evaluation in result.evaluations.items():
        c, m = evaluation.confusion, evaluation.metrics
        print(f"{algorithm.value:<10}{c.tp:>5}{c.fp:>5}{c.tn:>5}{c.fn:>5}{fmt(m.recall):>9}{fmt(m.fpr):>9}"
              f"{fmt(m.precision):>11}{fmt(m.f1):>9}")
    if not result.metadata["claims_allowed"]:
        print(f"CẢNH BÁO (claims_allowed=false): {result.metadata['claims_note']}")
    for warning in result.metadata["label_window_warnings"]:
        print(f"CẢNH BÁO nhãn cửa sổ: {warning}")
    print(f"Đã ghi kết quả vào: {result.run_dir}")


if __name__ == "__main__":
    main()
