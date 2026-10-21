"""Kiểm tra các bất biến dữ liệu P02R, quy ước schema v2 và đặc tả oracle."""

import json
from pathlib import Path

import pytest

from portscan_lab.models import (
    Alert, Algorithm, Attempt, ConfigError, DetectorConfig, GroundTruth,
    InputError, Label, PairResult, ParseStatus, ParseSummary, Response,
    ResponseKind, RunMetadata, SerializationError,
)


PAIR = ("192.0.2.1", "198.51.100.8")


def good_config(algorithm=Algorithm.SW):
    if algorithm is Algorithm.SW:
        return DetectorConfig(algorithm, threshold=3, window_ns=10)
    if algorithm is Algorithm.CUSUM:
        return DetectorConfig(algorithm, threshold=2.0, bin_width_ns=10, kappa=1.0)
    return DetectorConfig(algorithm, theta_normal=.9, theta_scan=.2, p_detect=.8,
                          p_false_alarm=.05, response_timeout_ns=100)


def good_alert(algorithm=Algorithm.SW) -> Alert:
    return Alert("a-1", PAIR, 12, 3, 3, 8, algorithm)


@pytest.mark.parametrize("field,value", [
    ("timestamp_ns", True), ("packet_index", -1), ("packet_index", False),
    ("src_ip", "192.000.2.1"), ("dst_ip", "2001:db8::1"),
    ("src_port", -1), ("src_port", 65536), ("dst_port", True),
    ("tcp_seq", -1), ("tcp_seq", 2**32), ("timestamp_ns", 1.5),
])
def test_attempt_rejects_invalid_fields(field, value):
    values = dict(timestamp_ns=0, packet_index=0, src_ip=PAIR[0], dst_ip=PAIR[1], src_port=0, dst_port=65535, tcp_seq=2**32-1)
    values[field] = value
    with pytest.raises(InputError):
        Attempt(**values)


def test_attempt_pair_is_canonical_and_frozen():
    attempt = Attempt(0, 0, *PAIR, 0, 65535, 2**32-1)
    assert attempt.pair == PAIR
    with pytest.raises((AttributeError, TypeError)):
        attempt.packet_index = 1


@pytest.mark.parametrize("field,value", [
    ("timestamp_ns", True), ("packet_index", -1), ("src_ip", "192.000.2.1"),
    ("dst_ip", "2001:db8::1"), ("src_port", 65536), ("dst_port", False),
    ("kind", "SYN_ACK"), ("ack_number", -1), ("ack_number", 2**32),
])
def test_response_rejects_invalid_fields(field, value):
    values = dict(timestamp_ns=0, packet_index=0, src_ip=PAIR[1], dst_ip=PAIR[0],
                  src_port=80, dst_port=40000, kind=ResponseKind.SYN_ACK, ack_number=0)
    values[field] = value
    with pytest.raises(InputError):
        Response(**values)


def test_response_round_trip_and_candidate_semantics():
    response = Response(5, 2, PAIR[1], PAIR[0], 80, 40000, ResponseKind.RST_ACK, 0xFFFFFFFF)
    assert Response.from_json(response.to_json()) == response


@pytest.mark.parametrize("kwargs", [
    dict(algorithm_id=Algorithm.SW, threshold=True, window_ns=10),
    dict(algorithm_id=Algorithm.SW, threshold=3, window_ns=0),
    dict(algorithm_id=Algorithm.SW, threshold=3, window_ns=10, kappa=1),
    dict(algorithm_id=Algorithm.CUSUM, threshold=float("nan"), bin_width_ns=10, kappa=1),
    dict(algorithm_id=Algorithm.CUSUM, threshold=float("inf"), bin_width_ns=10, kappa=1),
    dict(algorithm_id=Algorithm.CUSUM, threshold=2, bin_width_ns=0, kappa=1),
    dict(algorithm_id=Algorithm.CUSUM, threshold=2, bin_width_ns=10, kappa=0),
    dict(algorithm_id=Algorithm.CUSUM, threshold=2, bin_width_ns=10, kappa=1, window_ns=10),
    dict(algorithm_id=Algorithm.TRW, theta_normal=.2, theta_scan=.2, p_detect=.8, p_false_alarm=.05, response_timeout_ns=1),
    dict(algorithm_id=Algorithm.TRW, theta_normal=.8, theta_scan=0, p_detect=.8, p_false_alarm=.05, response_timeout_ns=1),
    dict(algorithm_id=Algorithm.TRW, theta_normal=1, theta_scan=.2, p_detect=.8, p_false_alarm=.05, response_timeout_ns=1),
    dict(algorithm_id=Algorithm.TRW, theta_normal=.9, theta_scan=.2, p_detect=.05, p_false_alarm=.05, response_timeout_ns=1),
    dict(algorithm_id=Algorithm.TRW, theta_normal=.9, theta_scan=.2, p_detect=.8, p_false_alarm=0, response_timeout_ns=1),
    dict(algorithm_id=Algorithm.TRW, theta_normal=.9, theta_scan=.2, p_detect=1, p_false_alarm=.05, response_timeout_ns=1),
    dict(algorithm_id=Algorithm.TRW, theta_normal=.9, theta_scan=.2, p_detect=.8, p_false_alarm=.05, response_timeout_ns=0),
])
def test_config_rejects_missing_irrelevant_or_invalid_parameters(kwargs):
    with pytest.raises(ConfigError):
        DetectorConfig(**kwargs)


def test_valid_algorithm_specific_configs_are_immutable():
    assert good_config().threshold == 3
    assert good_config(Algorithm.CUSUM).bin_width_ns == 10
    assert good_config(Algorithm.TRW).theta_normal == .9
    assert all(good_config(a).version == "1" for a in Algorithm)


def test_parse_summary_coherence_and_strict_counts():
    assert ParseSummary(0, 0, (), None, None, (), ParseStatus.EMPTY)
    assert ParseSummary(1, 64, (("TCP", 1),), 4, 4, (), ParseStatus.OK)
    with pytest.raises(InputError):
        ParseSummary(True, 0, (), None, None, (), ParseStatus.EMPTY)
    with pytest.raises(InputError):
        ParseSummary(0, 0, (), 0, None, (), ParseStatus.EMPTY)
    with pytest.raises(InputError):
        ParseSummary(0, 0, (), None, None, (), ParseStatus.OK)


def test_alert_pairresult_and_ground_truth_invariants():
    with pytest.raises(InputError):
        Alert("x", PAIR, 0, 1, 2, 0, Algorithm.SW)
    with pytest.raises(InputError):
        PairResult(PAIR, Alert("x", ("192.0.2.2", PAIR[1]), 0, 1, 1, 0, Algorithm.SW), 1, Algorithm.SW)
    with pytest.raises(InputError):
        PairResult(PAIR, good_alert(Algorithm.SW), 3, Algorithm.CUSUM)
    with pytest.raises(InputError):
        GroundTruth("run", PAIR, 2, 2, Label.NORMAL)
    with pytest.raises(InputError):
        GroundTruth("run", PAIR, 0, 10, Label.SCAN)
    with pytest.raises(InputError):
        GroundTruth("run", PAIR, 0, 10, Label.NORMAL, scan_start_ns=1)
    assert GroundTruth("run", PAIR, 0, 10, Label.SCAN, 3, ("operator log",))


@pytest.mark.parametrize("model", [
    Attempt(12, 8, *PAIR, 123, 443, 2**31),
    Response(13, 9, PAIR[1], PAIR[0], 443, 123, ResponseKind.SYN_ACK, 2**31+1),
    ParseSummary(3, 200, (("TCP", 3),), 10, 20, (("ipv6", 1),), ParseStatus.OK),
    good_config(), good_config(Algorithm.CUSUM), good_config(Algorithm.TRW),
    good_alert(), PairResult(PAIR, good_alert(), 5, Algorithm.SW),
    GroundTruth("run-1", PAIR, 10, 50, Label.SCAN, 20, ("log A", "pcap hash")),
    RunMetadata("b" * 64, None, (good_config(),), "CPython 3.12", (("pytest", "8"),), "2026-10-12T00:00:00Z"),
])
def test_stable_json_round_trip(model):
    encoded = model.to_json()
    assert model.to_json() == encoded
    assert type(model).from_json(encoded) == model
    assert json.loads(encoded)["schema_version"] == 2


def test_schema_v1_is_rejected_without_changing_historical_fixture():
    v1 = '{"schema_version":1,"timestamp_ns":0,"packet_index":0,"src_ip":"192.0.2.1","dst_ip":"198.51.100.8","src_port":1,"dst_port":2,"tcp_seq":3}'
    with pytest.raises(SerializationError):
        Attempt.from_json(v1)
    path = Path(__file__).parents[1] / "data" / "fixtures" / "p02_detector_oracles.json"
    assert json.loads(path.read_text(encoding="utf-8"))["fixture_kind"] == "synthetic_correctness_oracles"


@pytest.mark.parametrize("payload", [
    "[]", "{", '{"schema_version":true}', '{"schema_version":3}',
    '{"schema_version":2,"timestamp_ns":0,"packet_index":0,"src_ip":"192.0.2.1","dst_ip":"198.51.100.8","src_port":1,"dst_port":2,"tcp_seq":3,"extra":1}',
    '{"schema_version":2,"timestamp_ns":true,"packet_index":0,"src_ip":"192.0.2.1","dst_ip":"198.51.100.8","src_port":1,"dst_port":2,"tcp_seq":3}',
    '{"schema_version":2,"timestamp_ns":NaN,"packet_index":0,"src_ip":"192.0.2.1","dst_ip":"198.51.100.8","src_port":1,"dst_port":2,"tcp_seq":3}',
])
def test_malformed_serialization_is_rejected(payload):
    with pytest.raises(SerializationError):
        Attempt.from_json(payload)


def test_duplicate_json_keys_rejected_at_every_object_depth():
    payload = '{"schema_version":2,"timestamp_ns":0,"packet_index":0,"src_ip":"192.0.2.1","dst_ip":"198.51.100.8","src_port":1,"dst_port":2,"tcp_seq":3,"timestamp_ns":0}'
    with pytest.raises(SerializationError):
        Attempt.from_json(payload)
    nested = {"schema_version": 2, "pair": list(PAIR), "algorithm_id": "SW",
              "first_alert": {"schema_version": 2, "alert_id": "a", "algorithm_id": "SW",
                              "pair": list(PAIR), "first_timestamp_ns": 0, "score": 1,
                              "threshold": 1, "evidence_index": 0}, "max_score": 1}
    encoded = json.dumps(nested).replace('"alert_id": "a"', '"alert_id": "a", "alert_id": "b"')
    with pytest.raises(SerializationError):
        PairResult.from_json(encoded)


@pytest.mark.parametrize("model,payload_changes", [
    (GroundTruth("r", PAIR, 0, 5, Label.SCAN, 1), {"evidence": "source"}),
    (RunMetadata("a" * 64, None, (), "py", (), "now"), {"dependencies": [{"name": "x", "version": "1"}]}),
    (RunMetadata("a" * 64, None, (), "py", (), "now"), {"dependencies": ["name", "version"]}),
    (RunMetadata("a" * 64, None, (), "py", (), "now"), {"dependencies": [["pkg", "1"], {"pkg": "1"}]}),
    (good_alert(), {"pair": {"src": PAIR[0], "dst": PAIR[1]}}),
    (good_alert(), {"pair": {PAIR[0]: PAIR[1]}}),
])
def test_json_rejects_iterable_coercions(model, payload_changes):
    data = model.to_dict()
    data.update(payload_changes)
    with pytest.raises(SerializationError):
        type(model).from_json(json.dumps(data))


def test_arbitrarily_large_integers_are_finite_without_overflow():
    huge = 10**1000
    assert DetectorConfig(Algorithm.CUSUM, threshold=huge, bin_width_ns=1, kappa=1).threshold == huge
    assert Alert("huge", PAIR, 0, huge, huge, 0, Algorithm.SW).score == huge
    assert PairResult(PAIR, None, huge, Algorithm.SW).max_score == huge
    config = DetectorConfig.from_json(DetectorConfig(Algorithm.CUSUM, threshold=huge, bin_width_ns=1, kappa=1).to_json())
    assert config.threshold == huge


def test_v2_oracle_fixture_structure_coverage_and_honest_scope():
    path = Path(__file__).parents[1] / "data" / "fixtures" / "p02v2_algorithm_oracles.json"
    fixture = json.loads(path.read_text(encoding="utf-8"))
    assert fixture["fixture_kind"] == "algorithm_specification_oracles"
    cases = fixture["cases"]
    assert len(cases) >= 12
    assert len({case["id"] for case in cases}) == len(cases)
    assert {case["algorithm"] for case in cases} == {algorithm.value for algorithm in Algorithm}
    assert all({"input", "expected", "rationale"} <= set(case) for case in cases)
    ids = {case["id"] for case in cases}
    assert {"cusum_empty_bin_decay", "cusum_ports_are_new_once_per_run", "trw_sequence_wrap",
            "trw_deadline_inclusive", "trw_same_timestamp_packet_index_order", "trw_capture_censoring"} <= ids
    assert fixture["claims_detector_outputs"] is False
    assert fixture["claims_pcap_or_lab_data"] is False

    by_id = {case["id"]: case for case in cases}
    repeated_port = by_id["cusum_ports_are_new_once_per_run"]
    assert repeated_port["expected"] == {
        "new_port_counts": [2, 1], "score_after_bin0": 1,
        "temporary_score_at_bin1": 1, "alert_at": None,
    }
    decay = by_id["cusum_empty_bin_decay"]["expected"]
    assert decay["committed_score_after_bin0"] == 2
    assert decay["score_after_empty_bin1"] == 1
    assert decay["temporary_score_at_t21"] == 2 and decay["alert_at"] is None
    same_time = by_id["trw_same_timestamp_packet_index_order"]["expected"]
    assert same_time["packet_order_at_t10"] == ["new", "response_old"]
    assert same_time["timeout_old_processed_after_packets"] is True
    assert (same_time["old_trial"], same_time["new_trial"]) == ("success", "censored")
    sprt = by_id["trw_sprt_upper_and_lower_boundaries"]
    assert sprt["input"]["observed_scores"] == ["A", "B"]
