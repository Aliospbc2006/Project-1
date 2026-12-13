from __future__ import annotations

import csv
import io
import json

from .analysis import AnalysisRun

EXPORT_BUNDLE_VERSION = 1   # phiên bản của "gói" xuất ra
EXPORT_SCHEMA_VERSION = 2   # phiên bản schema (khớp schema_version trong mỗi model)
_CSV_FIELDS = ("record_type", "algorithm_id", "pair_src_ip", "pair_dst_ip", "record_json")

# Gom toàn bộ kết quả AnalysisRun thành một dict thuần đã sắp thứ tự.
def _bundle(run: AnalysisRun) -> dict:
    results = [
        result.to_dict()
        for algorithm in sorted(run.results, key=lambda a: a.value)
        for result in sorted(run.results[algorithm], key=lambda r: r.pair)
    ]
    return {
        "bundle_version": EXPORT_BUNDLE_VERSION,
        "schema_version": EXPORT_SCHEMA_VERSION,
        "metadata": run.metadata.to_dict(),
        "parse_summary": run.summary.to_dict(),
        "normalization": {
            "attempt_count": len(run.normalization.attempts),
            "trial_count": len(run.normalization.trials),
            "duplicate_attempts": run.normalization.duplicate_attempts,
            "unmatched_responses": run.normalization.unmatched_responses,
        },
        "configs": [config.to_dict() for config in run.configs],
        "results": results,
    }

# Xuất kết quả phân tích thành chuỗi JSON đẹp và ổn định.
def export_json(run: AnalysisRun) -> str:
    return json.dumps(_bundle(run), ensure_ascii=False, sort_keys=True, indent=2) + "\n"

# Xuất kết quả thành chuỗi CSV (dòng đầu metadata, các dòng sau là từng cặp).
def export_csv(run: AnalysisRun) -> str:
    bundle = _bundle(run)
    compact = lambda obj: json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    metadata = {key: value for key, value in bundle.items() if key != "results"}
    writer.writerow({"record_type": "metadata", "record_json": compact(metadata)})
    for result in bundle["results"]:
        writer.writerow({
            "record_type": "result",
            "algorithm_id": result["algorithm_id"],
            "pair_src_ip": result["pair"][0],
            "pair_dst_ip": result["pair"][1],
            "record_json": compact(result),
        })
    return stream.getvalue()
