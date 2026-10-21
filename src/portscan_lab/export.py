"""Xuất kết quả phân tích thành JSON hoặc CSV xác định và có thể truy nguyên."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Mapping, Sequence
from typing import Any

from .models import (
    Algorithm,
    Attempt,
    DetectorConfig,
    InputError,
    PairResult,
    ParseSummary,
    RunMetadata,
)
from .normalize import NormalizationResult, Trial


EXPORT_BUNDLE_VERSION = 1
EXPORT_SCHEMA_VERSION = 2
_CSV_FIELDS = ("record_type", "algorithm_id", "pair_src_ip", "pair_dst_ip", "record_json")


def _ordered_algorithms() -> tuple[Algorithm, ...]:
    return tuple(sorted(Algorithm, key=lambda item: item.value))


def _validate_and_bundle(
    parse_summary: ParseSummary,
    normalization: NormalizationResult,
    configs: Sequence[DetectorConfig],
    metadata: RunMetadata,
    results: Mapping[Algorithm, tuple[PairResult, ...]],
) -> dict[str, Any]:
    """Kiểm tra mọi liên kết giữa metadata, cấu hình và kết quả trước khi xuất."""
    if not isinstance(parse_summary, ParseSummary):
        raise InputError("parse_summary phải là ParseSummary.")
    if not isinstance(normalization, NormalizationResult):
        raise InputError("normalization phải là NormalizationResult.")
    if (not isinstance(normalization.attempts, tuple)
            or any(not isinstance(item, Attempt) for item in normalization.attempts)
            or not isinstance(normalization.trials, tuple)
            or any(not isinstance(item, Trial) for item in normalization.trials)):
        raise InputError("normalization phải chứa tuple Attempt và Trial hợp lệ.")
    for name, value in (("duplicate_attempts", normalization.duplicate_attempts),
                        ("unmatched_responses", normalization.unmatched_responses)):
        if type(value) is not int or value < 0:
            raise InputError(f"{name} phải là số nguyên không âm.")
    if not isinstance(metadata, RunMetadata):
        raise InputError("metadata phải là RunMetadata.")
    if not isinstance(configs, Sequence) or isinstance(configs, (str, bytes)):
        raise InputError("configs phải là một dãy DetectorConfig.")
    if any(not isinstance(config, DetectorConfig) for config in configs):
        raise InputError("configs chỉ được chứa DetectorConfig.")
    if len({config.algorithm_id for config in configs}) != len(configs):
        raise InputError("configs không được lặp thuật toán.")
    config_by_algorithm = {config.algorithm_id: config for config in configs}
    metadata_by_algorithm = {config.algorithm_id: config for config in metadata.configs}
    if config_by_algorithm != metadata_by_algorithm:
        raise InputError("configs phải khớp chính xác với cấu hình trong metadata.")
    if not isinstance(results, Mapping):
        raise InputError("results phải là mapping Algorithm -> tuple PairResult.")
    if any(not isinstance(key, Algorithm) for key in results):
        raise InputError("khóa results phải là Algorithm.")
    if set(results) != set(config_by_algorithm):
        raise InputError("thuật toán trong results phải khớp configs.")

    ordered_results: list[dict[str, Any]] = []
    for algorithm in _ordered_algorithms():
        if algorithm not in results:
            continue
        items = results[algorithm]
        if not isinstance(items, tuple) or any(not isinstance(item, PairResult) for item in items):
            raise InputError("mỗi giá trị results phải là tuple PairResult.")
        if any(item.algorithm_id is not algorithm for item in items):
            raise InputError("PairResult phải khớp thuật toán của mapping.")
        pairs = [item.pair for item in items]
        if len(set(pairs)) != len(pairs):
            raise InputError("results không được lặp cặp nguồn/đích trong một thuật toán.")
        for result in sorted(items, key=lambda item: item.pair):
            ordered_results.append(result.to_dict())

    return {
        "bundle_version": EXPORT_BUNDLE_VERSION,
        "schema_version": EXPORT_SCHEMA_VERSION,
        "metadata": metadata.to_dict(),
        "parse_summary": parse_summary.to_dict(),
        "normalization": {
            "attempt_count": len(normalization.attempts),
            "trial_count": len(normalization.trials),
            "duplicate_attempts": normalization.duplicate_attempts,
            "unmatched_responses": normalization.unmatched_responses,
        },
        "configs": [config_by_algorithm[algorithm].to_dict() for algorithm in _ordered_algorithms()
                    if algorithm in config_by_algorithm],
        "results": ordered_results,
    }


def export_json(
    parse_summary: ParseSummary,
    normalization: NormalizationResult,
    configs: Sequence[DetectorConfig],
    metadata: RunMetadata,
    results: Mapping[Algorithm, tuple[PairResult, ...]],
) -> str:
    """Trả JSON chuẩn hóa; hàm không đọc hoặc ghi tệp."""
    bundle = _validate_and_bundle(parse_summary, normalization, configs, metadata, results)
    try:
        return json.dumps(bundle, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise InputError("dữ liệu không thể biểu diễn thành JSON hữu hạn.") from exc


def export_csv(
    parse_summary: ParseSummary,
    normalization: NormalizationResult,
    configs: Sequence[DetectorConfig],
    metadata: RunMetadata,
    results: Mapping[Algorithm, tuple[PairResult, ...]],
) -> str:
    """Trả CSV có một bản ghi metadata và không cần dòng kết quả để giữ metadata."""
    bundle = _validate_and_bundle(parse_summary, normalization, configs, metadata, results)
    common = {key: value for key, value in bundle.items() if key != "results"}
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerow({"record_type": "metadata", "record_json": json.dumps(
        common, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )})
    for result in bundle["results"]:
        writer.writerow({
            "record_type": "result",
            "algorithm_id": result["algorithm_id"],
            "pair_src_ip": result["pair"][0],
            "pair_dst_ip": result["pair"][1],
            "record_json": json.dumps(result, ensure_ascii=False, sort_keys=True,
                                       separators=(",", ":"), allow_nan=False),
        })
    return stream.getvalue()
