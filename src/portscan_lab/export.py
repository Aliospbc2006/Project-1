"""Xuất kết quả của một ``AnalysisRun`` thành JSON hoặc CSV (kết quả giống nhau mỗi lần chạy)."""

from __future__ import annotations

import csv
import io
import json

from .analysis import AnalysisRun

EXPORT_BUNDLE_VERSION = 1   # phiên bản của "gói" xuất ra
EXPORT_SCHEMA_VERSION = 2   # phiên bản schema (khớp schema_version trong mỗi model)
_CSV_FIELDS = ("record_type", "algorithm_id", "pair_src_ip", "pair_dst_ip", "record_json")


def _bundle(run: AnalysisRun) -> dict:
    """Dựng dict thuần chứa toàn bộ kết quả; kết quả sắp theo (thuật toán, cặp)."""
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


def export_json(run: AnalysisRun) -> str:
    """Trả chuỗi JSON (khóa sắp xếp, thụt 2 dấu cách, kết thúc bằng xuống dòng)."""
    return json.dumps(_bundle(run), ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def export_csv(run: AnalysisRun) -> str:
    """Trả chuỗi CSV: một dòng ``metadata`` (mọi thứ trừ kết quả) rồi mỗi ``PairResult`` một dòng."""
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
