"""Kiểm tra định dạng xuất và các liên kết metadata của P08."""

import csv
import io
import json

import pytest

from portscan_lab.export import export_csv, export_json
from portscan_lab.models import (
    Alert, Algorithm, DetectorConfig, InputError, PairResult, ParseStatus,
    ParseSummary, RunMetadata, SerializationError,
)
from portscan_lab.normalize import NormalizationResult


PAIR_A = ("192.0.2.1", "198.51.100.8")
PAIR_B = ("192.0.2.2", "198.51.100.9")


def sample(configs=None, results=None):
    """Tạo một phiên dữ liệu nhỏ, không dùng nhãn thật giả định."""
    if configs is None:
        configs = (DetectorConfig(Algorithm.SW, threshold=2, window_ns=10),)
    summary = ParseSummary(0, 0, (), None, None, (), ParseStatus.EMPTY)
    normalization = NormalizationResult((), (), 0, 0)
    metadata = RunMetadata(
        "a" * 64, "commit-1", tuple(configs), "Python 3.12", (("portscan-lab", "0.1.0"),),
        "2026-10-20T00:00:00Z",
    )
    if results is None:
        results = {Algorithm.SW: (
            PairResult(PAIR_B, None, 1, Algorithm.SW),
            PairResult(PAIR_A, None, 0, Algorithm.SW),
        )}
    return summary, normalization, tuple(configs), metadata, results


def test_json_bundle_has_independent_versions_and_schema_v2_metadata():
    source = export_json(*sample())
    parsed = json.loads(source)
    assert parsed["bundle_version"] == 1
    assert parsed["schema_version"] == 2
    assert parsed["metadata"]["schema_version"] == 2
    assert parsed["parse_summary"]["schema_version"] == 2
    assert parsed["metadata"]["input_sha256"] == "a" * 64
    assert "ground_truth" not in source.lower()


def test_export_order_and_json_bytes_are_deterministic():
    one = sample()
    reversed_results = {Algorithm.SW: tuple(reversed(one[4][Algorithm.SW]))}
    two = (*one[:4], reversed_results)
    assert export_json(*one) == export_json(*two)
    results = json.loads(export_json(*one))["results"]
    assert [tuple(row["pair"]) for row in results] == [PAIR_A, PAIR_B]


def test_json_rejects_non_finite_numbers():
    configs = (DetectorConfig(Algorithm.CUSUM, threshold=2.0, bin_width_ns=10, kappa=1.0),)
    summary, norm, configs, metadata, _ = sample(configs, {})
    valid_result = PairResult(PAIR_A, None, 1.0, Algorithm.CUSUM)
    # Cố ý làm hỏng object sau khi khởi tạo để kiểm tra chính exporter từ chối NaN.
    object.__setattr__(valid_result, "max_score", float("nan"))
    with pytest.raises(SerializationError):
        export_json(summary, norm, configs, metadata, {Algorithm.CUSUM: (valid_result,)})


def test_json_and_csv_round_trip_valid_results_for_all_detectors():
    sw = DetectorConfig(Algorithm.SW, threshold=2, window_ns=10)
    cusum = DetectorConfig(Algorithm.CUSUM, threshold=2.5, bin_width_ns=10, kappa=0.5)
    trw = DetectorConfig(Algorithm.TRW, theta_normal=.9, theta_scan=.2, p_detect=.8,
                         p_false_alarm=.05, response_timeout_ns=100)
    sw_alert = Alert("sw-alert", PAIR_A, 2**63 + 17, 2, 2, 2**63 + 3, Algorithm.SW)
    cusum_alert = Alert("cusum-alert", PAIR_B, 2**63 + 21, 3.25, 2.5,
                        2**63 + 4, Algorithm.CUSUM)
    values = sample((trw, cusum, sw), {
        Algorithm.TRW: (PairResult(PAIR_B, None, 0.75, Algorithm.TRW),),
        Algorithm.CUSUM: (PairResult(PAIR_B, cusum_alert, 3.25, Algorithm.CUSUM),),
        Algorithm.SW: (PairResult(PAIR_A, sw_alert, 2, Algorithm.SW),),
    })
    json_bundle = json.loads(export_json(*values))
    assert [config["algorithm_id"] for config in json_bundle["configs"]] == ["CUSUM", "SW", "TRW"]
    json_results = json_bundle["results"]
    by_algorithm = {item["algorithm_id"]: item for item in json_results}
    assert by_algorithm["SW"]["first_alert"]["first_timestamp_ns"] == 2**63 + 17
    assert by_algorithm["CUSUM"]["first_alert"]["score"] == 3.25
    assert by_algorithm["TRW"]["max_score"] == 0.75

    csv_rows = list(csv.DictReader(io.StringIO(export_csv(*values))))
    csv_metadata = json.loads(next(row["record_json"] for row in csv_rows
                                   if row["record_type"] == "metadata"))
    csv_results = [json.loads(row["record_json"]) for row in csv_rows
                   if row["record_type"] == "result"]
    assert [config["algorithm_id"] for config in csv_metadata["configs"]] == ["CUSUM", "SW", "TRW"]
    assert csv_results == json_results


def test_export_preserves_unicode_quotes_commas_newlines_and_large_timestamps():
    special_text = 'mô tả, "trích dẫn"\ndòng hai\r\n雪'
    base = sample()
    summary = ParseSummary(1, 64, (("ethernet", 1),), 2**63 + 5,
                          2**63 + 5, (), ParseStatus.OK)
    metadata = RunMetadata(base[3].input_sha256, base[3].commit, base[3].configs,
                           special_text, (("dependency,\n雪", '"1.0"\r\n'),), special_text)
    bundle = json.loads(export_json(summary, base[1], base[2], metadata, base[4]))
    assert bundle["parse_summary"]["status"] == "ok"
    assert bundle["parse_summary"]["start_ns"] == 2**63 + 5
    assert bundle["metadata"]["runtime"] == special_text
    assert bundle["metadata"]["created_at"] == special_text
    csv_rows = list(csv.DictReader(io.StringIO(export_csv(summary, base[1], base[2], metadata, base[4]))))
    restored = json.loads(csv_rows[0]["record_json"])["metadata"]
    assert restored["runtime"] == special_text
    assert restored["dependencies"] == [["dependency,\n雪", '"1.0"\r\n']]


def test_export_is_deterministic_across_algorithm_mapping_order_and_does_not_mutate_inputs():
    sw = DetectorConfig(Algorithm.SW, threshold=2, window_ns=10)
    trw = DetectorConfig(Algorithm.TRW, theta_normal=.9, theta_scan=.2, p_detect=.8,
                         p_false_alarm=.05, response_timeout_ns=100)
    configs = (trw, sw)
    summary, norm, _, metadata, _ = sample(configs, {})
    sw_result = PairResult(PAIR_A, None, 0, Algorithm.SW)
    trw_result = PairResult(PAIR_B, None, 0, Algorithm.TRW)
    first = {Algorithm.TRW: (trw_result,), Algorithm.SW: (sw_result,)}
    second = {Algorithm.SW: (sw_result,), Algorithm.TRW: (trw_result,)}
    before = (summary.to_json(), metadata.to_json(), sw_result.to_json(), trw_result.to_json(), norm)
    assert export_json(summary, norm, configs, metadata, first) == export_json(
        summary, norm, configs, metadata, second
    )
    assert export_csv(summary, norm, configs, metadata, first) == export_csv(
        summary, norm, configs, metadata, second
    )
    assert (summary.to_json(), metadata.to_json(), sw_result.to_json(), trw_result.to_json(), norm) == before


def test_rejects_non_finite_or_invalid_normalization_statistics():
    summary, _, configs, metadata, results = sample()
    malformed = NormalizationResult((), (), float("nan"), 0)
    with pytest.raises(InputError):
        export_json(summary, malformed, configs, metadata, results)


def test_csv_metadata_record_is_always_present_and_carries_common_bundle():
    source = export_csv(*sample())
    rows = list(csv.DictReader(io.StringIO(source)))
    metadata_rows = [row for row in rows if row["record_type"] == "metadata"]
    assert len(metadata_rows) == 1
    common = json.loads(metadata_rows[0]["record_json"])
    assert common["metadata"]["input_sha256"] == "a" * 64
    assert common["normalization"] == {
        "attempt_count": 0, "trial_count": 0,
        "duplicate_attempts": 0, "unmatched_responses": 0,
    }
    assert len([row for row in rows if row["record_type"] == "result"]) == 2


def test_csv_metadata_suffices_when_there_are_no_result_rows():
    source = export_csv(*sample(results={Algorithm.SW: ()}))
    rows = list(csv.DictReader(io.StringIO(source)))
    assert [row["record_type"] for row in rows] == ["metadata"]
    assert json.loads(rows[0]["record_json"])["metadata"]["input_sha256"] == "a" * 64


def test_csv_result_rows_are_sorted_and_reconstructible():
    rows = list(csv.DictReader(io.StringIO(export_csv(*sample()))))
    result_rows = [row for row in rows if row["record_type"] == "result"]
    assert [(row["pair_src_ip"], row["pair_dst_ip"]) for row in result_rows] == [PAIR_A, PAIR_B]
    assert all(json.loads(row["record_json"])["schema_version"] == 2 for row in result_rows)


def test_configs_must_match_run_metadata_exactly():
    summary, norm, configs, metadata, results = sample()
    changed = (DetectorConfig(Algorithm.SW, threshold=3, window_ns=10),)
    with pytest.raises(InputError):
        export_json(summary, norm, changed, metadata, results)


@pytest.mark.parametrize("results", [
    {"SW": ()},
    {Algorithm.CUSUM: ()},
    {Algorithm.SW: (PairResult(PAIR_A, None, 0, Algorithm.CUSUM),)},
    {Algorithm.SW: (PairResult(PAIR_A, None, 0, Algorithm.SW), PairResult(PAIR_A, None, 1, Algorithm.SW))},
])
def test_rejects_unknown_mismatched_or_duplicate_results(results):
    values = sample()
    with pytest.raises(InputError):
        export_json(*values[:4], results)


def test_empty_results_mapping_is_allowed_only_with_empty_configs():
    values = sample()
    with pytest.raises(InputError):
        export_json(*values[:4], {})
    empty = sample(configs=(), results={})
    assert json.loads(export_json(*empty))["results"] == []
