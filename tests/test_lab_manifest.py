"""Kiểm tra ``experiments/lab_manifest.py`` (P14/P15: manifest, nhãn độc lập, tiện ích dùng chung).

Mọi PCAP là dữ liệu TỔNG HỢP dựng bằng byte trong test (không phải PCAP lab thật). Mọi thứ ghi vào ``tmp_path``.
"""

from __future__ import annotations

import copy
import dataclasses
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

import _exp_helpers as h
from pcap_builder import syn
from portscan_lab.models import GroundTruth, Label
from portscan_lab.pcap import read_pcap

lm = h.load_experiment("lab_manifest")
EXPERIMENTS = h.EXPERIMENTS_DIR


# --------------------------------------------------------------------------
# Nạp manifest hợp lệ
# --------------------------------------------------------------------------
def test_load_valid_dev_manifest_fields(tmp_path: Path) -> None:
    path = h.write_dev_manifest(tmp_path)
    manifest = lm.load_manifest(path)
    assert manifest.set_name == "dev"
    assert manifest.label_source.startswith("Kịch bản tổng hợp")
    assert manifest.created_at == "2026-10-30T10:00:00Z"
    assert manifest.manifest_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert manifest.base_dir == tmp_path.resolve()
    assert [run.run_id for run in manifest.runs] == ["dev_d1", "dev_d2"]
    run = manifest.runs[0]
    assert run.pcap == "pcaps/dev_d1.pcap" and run.pcap_path == (tmp_path / "pcaps" / "dev_d1.pcap").resolve()
    assert run.data_origin == "synthetic" and run.collected_at == "2026-10-20T09:00:00Z"
    assert run.collected_at_utc == datetime(2026, 10, 20, 9, tzinfo=timezone.utc)
    assert run.scenario.as_dict() == {"kind": "scan", "ports": 8, "rate_pps": 10, "port_state": "closed"}
    # GroundTruth đúng từng trường, nhãn là enum Label
    assert run.ground_truths == (
        GroundTruth("dev_d1", h.S1, h.ns(-1000), h.ns(200_000), Label.SCAN, h.ns(0), ("kịch bản test tổng hợp",)),
        GroundTruth("dev_d1", h.N1, h.ns(-1000), h.ns(200_000), Label.NORMAL, None, ("kịch bản test tổng hợp",)),
    )
    assert manifest.origin_counts() == {"synthetic": 2}


def test_origin_counts_are_sorted_and_only_present(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    runs[0]["data_origin"] = "lab"
    manifest = lm.load_manifest(h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs)))
    assert manifest.origin_counts() == {"lab": 1, "synthetic": 1}


def test_base_dir_can_differ_from_manifest_folder(tmp_path: Path) -> None:
    # Manifest ở labels/, PCAP ở raw/: dùng base_dir riêng, không cần '..'
    pcap_dir = tmp_path / "raw"
    doc = h.manifest_doc("dev", h.dev_runs(pcap_dir, collected_at="2026-10-20T09:00:00Z"))
    path = h.write_manifest(tmp_path / "labels" / "dev.json", doc)
    with pytest.raises(lm.ManifestError, match="không tìm thấy tệp PCAP"):
        lm.load_manifest(path)                     # mặc định base = labels/ -> không thấy PCAP
    manifest = lm.load_manifest(path, base_dir=pcap_dir)
    assert manifest.base_dir == pcap_dir.resolve()


def test_bom_manifest_is_accepted(tmp_path: Path) -> None:
    path = h.write_dev_manifest(tmp_path)
    path.write_bytes(b"\xef\xbb\xbf" + path.read_bytes())
    assert lm.load_manifest(path).set_name == "dev"


def test_unknown_label_needs_no_evidence_and_is_loaded(tmp_path: Path) -> None:
    runs = h.final_runs(tmp_path)
    manifest = lm.load_manifest(h.write_manifest(tmp_path / "m.json", h.manifest_doc("test", runs)))
    unknown = [t for t in manifest.runs[2].ground_truths if t.label is Label.UNKNOWN]
    assert len(unknown) == 1 and unknown[0].evidence == ()


def test_read_pcap_bytes_verifies_sha_of_actual_bytes(tmp_path: Path) -> None:
    manifest = lm.load_manifest(h.write_dev_manifest(tmp_path))
    run = manifest.runs[0]
    assert lm.read_pcap_bytes(run) == run.pcap_path.read_bytes()
    run.pcap_path.write_bytes(run.pcap_path.read_bytes() + b"x")      # đổi tệp SAU khi nạp manifest
    with pytest.raises(lm.ManifestError, match="sha256 của PCAP"):
        lm.read_pcap_bytes(run)


def test_read_pcap_bytes_enforces_size_limit(tmp_path: Path, monkeypatch) -> None:
    manifest = lm.load_manifest(h.write_dev_manifest(tmp_path))
    monkeypatch.setattr(lm, "MAX_PCAP_BYTES", 10)
    with pytest.raises(lm.ManifestError, match="lớn hơn giới hạn 10 byte"):
        lm.read_pcap_bytes(manifest.runs[0])


# --------------------------------------------------------------------------
# Manifest hỏng: mỗi trường hợp phải bị từ chối với thông báo tiếng Việt
# --------------------------------------------------------------------------
def _write_doc(tmp_path: Path, mutate) -> Path:
    doc = h.manifest_doc("dev", h.dev_runs(tmp_path))
    mutate(doc)
    return h.write_manifest(tmp_path / "m.json", doc)


def _set(run_index: int, key: str, value):
    def apply(doc):
        doc["runs"][run_index][key] = value
    return apply


def _set_label(key: str, value, run_index: int = 0, label_index: int = 0):
    def apply(doc):
        doc["runs"][run_index]["labels"][label_index][key] = value
    return apply


def _del_label(key: str):
    def apply(doc):
        del doc["runs"][0]["labels"][0][key]
    return apply


def _set_scenario(key: str, value):
    def apply(doc):
        doc["runs"][0]["scenario"][key] = value
    return apply


BAD_MANIFESTS = {
    "schema sai": (lambda d: d.update(schema="portscan-manifest-2"), "schema"),
    "thiếu schema": (lambda d: d.pop("schema"), "thiếu khóa: schema"),
    "khóa lạ ở gốc": (lambda d: d.update(extra=1), "khóa không hợp lệ: extra"),
    "set_name sai": (lambda d: d.update(set_name="prod"), "set_name"),
    "set_name Dev": (lambda d: d.update(set_name="Dev"), "set_name"),
    "created_at có múi giờ": (lambda d: d.update(created_at="2026-10-30T10:00:00+07:00"), "created_at"),
    "created_at thiếu Z": (lambda d: d.update(created_at="2026-10-30T10:00:00"), "created_at"),
    "created_at tháng 13": (lambda d: d.update(created_at="2026-13-30T10:00:00Z"), "created_at"),
    "created_at kiểu số": (lambda d: d.update(created_at=5), "created_at"),
    "label_source rỗng": (lambda d: d.update(label_source="   "), "label_source"),
    "label_source không phải chuỗi": (lambda d: d.update(label_source=None), "label_source"),
    "runs rỗng": (lambda d: d.update(runs=[]), "runs"),
    "runs không phải list": (lambda d: d.update(runs={}), "runs"),
    "run không phải dict": (lambda d: d["runs"].append(5), "phải là một đối tượng JSON"),
    "run thiếu khóa": (lambda d: d["runs"][0].pop("labels"), "thiếu khóa: labels"),
    "run khóa lạ": (_set(0, "note", "x"), "khóa không hợp lệ: note"),
    "run_id có dấu chấm đầu": (_set(0, "run_id", ".hidden"), "run_id"),
    "run_id có gạch chéo": (_set(0, "run_id", "a/b"), "run_id"),
    "run_id '..'": (_set(0, "run_id", ".."), "run_id"),
    "run_id tên thiết bị": (_set(0, "run_id", "CON"), "run_id"),
    "run_id rỗng": (_set(0, "run_id", ""), "run_id"),
    "run_id không phải chuỗi": (_set(0, "run_id", 7), "run_id"),
    "run_id quá dài": (_set(0, "run_id", "a" * 81), "run_id"),
    "run_id trùng": (_set(1, "run_id", "dev_d1"), "bị trùng"),
    "pcap '..'": (_set(0, "pcap", "../x.pcap"), "'..'"),
    "pcap '..' ở giữa": (_set(0, "pcap", "pcaps/../dev_d1.pcap"), "'..'"),
    "pcap tuyệt đối POSIX": (_set(0, "pcap", "/etc/passwd"), "tuyệt đối"),
    "pcap ổ đĩa": (_set(0, "pcap", "C:/x.pcap"), "':'"),
    "pcap dấu \\": (_set(0, "pcap", "pcaps\\dev_d1.pcap"), "dấu '/'"),
    "pcap '.'": (_set(0, "pcap", "./pcaps/dev_d1.pcap"), "'.'"),
    "pcap đoạn rỗng": (_set(0, "pcap", "pcaps//dev_d1.pcap"), "đoạn rỗng"),
    "pcap rỗng": (_set(0, "pcap", " "), "pcap"),
    "pcap không phải chuỗi": (_set(0, "pcap", None), "pcap"),
    "pcap thiếu tệp": (_set(0, "pcap", "pcaps/khong_co.pcap"), "không tìm thấy tệp PCAP"),
    "pcap là thư mục": (_set(0, "pcap", "pcaps"), "không tìm thấy tệp PCAP"),
    "sha256 sai": (_set(0, "sha256", "0" * 64), "không khớp"),
    "sha256 viết hoa": (lambda d: d["runs"][0].update(sha256=d["runs"][0]["sha256"].upper()), "sha256"),
    "sha256 ngắn": (_set(0, "sha256", "abc"), "sha256"),
    "data_origin public": (_set(0, "data_origin", "public"), "công khai không có nhãn độc lập"),
    "data_origin lạ": (_set(0, "data_origin", "real"), "data_origin"),
    "data_origin không phải chuỗi": (_set(0, "data_origin", None), "data_origin"),
    "data_origin rỗng": (_set(0, "data_origin", ""), "data_origin"),
    "data_origin là đoạn của tên hợp lệ": (_set(0, "data_origin", "synth"), "data_origin"),
    "data_origin viết hoa": (_set(0, "data_origin", "LAB"), "data_origin"),
    "data_origin có khoảng trắng": (_set(0, "data_origin", "lab "), "data_origin"),
    "collected_at sai": (_set(0, "collected_at", "2026-10-30 09:00:00Z"), "collected_at"),
    "collected_at có offset": (_set(0, "collected_at", "2026-10-30T09:00:00+00:00"), "collected_at"),
    "scenario không phải dict": (_set(0, "scenario", "scan"), "scenario"),
    "scenario thiếu khóa": (lambda d: d["runs"][0]["scenario"].pop("ports"), "thiếu khóa: ports"),
    "scenario.kind sai": (_set_scenario("kind", "attack"), "scenario.kind"),
    "scenario.ports bool": (_set_scenario("ports", True), "scenario.ports"),
    "scenario.ports 0": (_set_scenario("ports", 0), "scenario.ports"),
    "scenario.ports thực": (_set_scenario("ports", 1.5), "scenario.ports"),
    "scenario.rate_pps 0": (_set_scenario("rate_pps", 0), "scenario.rate_pps"),
    "scenario.rate_pps âm": (_set_scenario("rate_pps", -1), "scenario.rate_pps"),
    "scenario.rate_pps bool": (_set_scenario("rate_pps", True), "scenario.rate_pps"),
    "scenario.rate_pps chuỗi": (_set_scenario("rate_pps", "10"), "scenario.rate_pps"),
    "scenario.port_state sai": (_set_scenario("port_state", "half"), "scenario.port_state"),
    "labels rỗng": (_set(0, "labels", []), "labels"),
    "labels không phải list": (_set(0, "labels", {}), "labels"),
    "nhãn thiếu khóa": (_del_label("evidence"), "thiếu khóa: evidence"),
    "nhãn khóa lạ": (_set_label("note", "x"), "khóa không hợp lệ: note"),
    "nhãn Scan viết hoa": (_set_label("label", "Scan"), "label"),
    "nhãn lạ": (_set_label("label", "attack"), "label"),
    "src không hợp lệ": (_set_label("src", "10.0.0.256"), "src"),
    "src số 0 đầu": (_set_label("src", "010.0.0.1"), "src"),
    "dst không phải chuỗi": (_set_label("dst", 5), "dst"),
    "start_ns bool": (_set_label("start_ns", True), "start_ns"),
    "start_ns âm": (_set_label("start_ns", -1), "start_ns"),
    "end_ns thực": (_set_label("end_ns", 5.5), "end_ns"),
    "start_ns == end_ns": (lambda d: d["runs"][0]["labels"][0].update(end_ns=d["runs"][0]["labels"][0]["start_ns"]),
                           "start_ns phải nhỏ hơn end_ns"),
    "start_ns > end_ns": (lambda d: d["runs"][0]["labels"][0].update(
        start_ns=d["runs"][0]["labels"][0]["end_ns"] + 1), "start_ns phải nhỏ hơn end_ns"),
    "scan_start_ns trước start_ns": (lambda d: d["runs"][0]["labels"][0].update(
        scan_start_ns=d["runs"][0]["labels"][0]["start_ns"] - 1), "scan_start_ns"),
    "scan_start_ns bằng end_ns": (lambda d: d["runs"][0]["labels"][0].update(
        scan_start_ns=d["runs"][0]["labels"][0]["end_ns"]), "scan_start_ns"),
    "scan_start_ns trên nhãn normal": (_set_label("scan_start_ns", h.ns(0), label_index=1), "chỉ nhãn scan"),
    "scan_start_ns bool": (_set_label("scan_start_ns", True), "scan_start_ns"),
    "evidence rỗng cho scan": (_set_label("evidence", []), "bắt buộc có evidence"),
    "evidence rỗng cho normal": (_set_label("evidence", [], label_index=1), "bắt buộc có evidence"),
    "evidence chuỗi trắng": (_set_label("evidence", ["  "]), "evidence"),
    "evidence không phải list": (_set_label("evidence", "log"), "evidence"),
    "evidence chứa số": (_set_label("evidence", [5]), "evidence"),
    "cặp trùng nhãn": (lambda d: d["runs"][0]["labels"].append(copy.deepcopy(d["runs"][0]["labels"][0])),
                       "có hai nhãn"),
    "kịch bản normal nhưng có nhãn scan": (_set_scenario("kind", "normal"), "kịch bản 'normal' nhưng có nhãn scan"),
    "kịch bản scan nhưng không có nhãn scan": (
        lambda d: d["runs"][0].update(labels=[d["runs"][0]["labels"][1]]), "kịch bản 'scan' nhưng không có nhãn scan"),
}


@pytest.mark.parametrize("name", list(BAD_MANIFESTS))
def test_bad_manifest_is_rejected_in_vietnamese(tmp_path: Path, name: str) -> None:
    mutate, expected = BAD_MANIFESTS[name]
    path = _write_doc(tmp_path, mutate)
    with pytest.raises(lm.ManifestError, match=expected) as info:
        lm.load_manifest(path)
    assert isinstance(info.value, lm.ExperimentError) and isinstance(info.value, ValueError)


def test_two_runs_cannot_share_the_same_pcap(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    runs[1]["pcap"], runs[1]["sha256"] = runs[0]["pcap"], runs[0]["sha256"]
    with pytest.raises(lm.ManifestError, match="cùng PCAP"):
        lm.load_manifest(h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs)))


def test_manifest_json_must_be_strict(tmp_path: Path) -> None:
    good = h.write_dev_manifest(tmp_path)
    text = good.read_text(encoding="utf-8")
    cases = {
        "khóa JSON lặp": (text.replace('"set_name": "dev",', '"set_name": "dev", "set_name": "test",'), "bị lặp"),
        "NaN": (text.replace('"rate_pps": 10', '"rate_pps": NaN'), "NaN"),
        "Infinity": (text.replace('"rate_pps": 10', '"rate_pps": Infinity'), "Infinity"),
        "không phải JSON": ("{not json", "không phải JSON"),
        "gốc là list": ("[]", "đối tượng JSON"),
    }
    for name, (content, expected) in cases.items():
        bad = tmp_path / f"{name.replace(' ', '_')}.json"
        bad.write_text(content, encoding="utf-8")
        with pytest.raises(lm.ManifestError, match=expected):
            lm.load_manifest(bad, base_dir=tmp_path)


def test_manifest_file_problems(tmp_path: Path, monkeypatch) -> None:
    with pytest.raises(lm.ManifestError, match="Không đọc được manifest"):
        lm.load_manifest(tmp_path / "khong_co.json")
    with pytest.raises(lm.ManifestError, match="Không đọc được manifest"):
        lm.load_manifest(tmp_path)                              # thư mục, không phải tệp
    latin = tmp_path / "latin1.json"
    latin.write_bytes(b'{"x": "\xff\xfe"}')
    with pytest.raises(lm.ManifestError, match="không phải UTF-8"):
        lm.load_manifest(latin)
    good = h.write_dev_manifest(tmp_path)
    monkeypatch.setattr(lm, "MAX_MANIFEST_BYTES", good.stat().st_size - 1)
    with pytest.raises(lm.ManifestError, match="lớn hơn giới hạn"):
        lm.load_manifest(good)
    monkeypatch.setattr(lm, "MAX_MANIFEST_BYTES", good.stat().st_size)    # đúng bằng giới hạn thì được
    assert lm.load_manifest(good).set_name == "dev"


def test_pcap_size_limit_applies_at_load(tmp_path: Path, monkeypatch) -> None:
    path = h.write_dev_manifest(tmp_path)
    monkeypatch.setattr(lm, "MAX_PCAP_BYTES", 10)
    with pytest.raises(lm.ManifestError, match="lớn hơn giới hạn 10 byte"):
        lm.load_manifest(path)


def test_core_pcap_limit_is_reused() -> None:
    from portscan_lab.pcap import DEFAULT_MAX_BYTES
    assert lm.MAX_PCAP_BYTES == DEFAULT_MAX_BYTES


def test_symlink_escaping_base_dir_is_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    base = tmp_path / "base"
    outside.mkdir()
    base.mkdir()
    runs = h.dev_runs(outside)                      # PCAP thật nằm ngoài base
    runs[0]["pcap"] = "link/dev_d1.pcap"
    runs = runs[:1]
    try:
        os.symlink(outside / "pcaps", base / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Hệ thống không cho tạo symlink (cần quyền trên Windows)")
    path = h.write_manifest(base / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ManifestError, match="thoát ra ngoài"):
        lm.load_manifest(path)


def test_symlink_staying_inside_base_dir_is_allowed(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)[:1]
    runs[0]["pcap"] = "link/dev_d1.pcap"
    try:
        os.symlink(tmp_path / "pcaps", tmp_path / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Hệ thống không cho tạo symlink (cần quyền trên Windows)")
    manifest = lm.load_manifest(h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs)))
    assert manifest.runs[0].pcap_path == (tmp_path / "pcaps" / "dev_d1.pcap").resolve()


def _fake_resolve(monkeypatch, name: str, target: Path) -> None:
    """Giả lập symlink không cần quyền hệ thống: ``Path.resolve`` của tệp tên ``name`` trả về ``target``."""
    real = Path.resolve

    def resolve(self, *args, **kwargs):
        return target if self.name == name else real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)


def test_resolved_path_escaping_base_dir_is_rejected_without_symlink(tmp_path: Path, monkeypatch) -> None:
    """Tương đương test symlink nhưng chạy được trên Windows: đường dẫn SAU khi resolve nằm ngoài base_dir thì bị từ chối."""
    base = tmp_path / "base"
    base.mkdir()
    _fake_resolve(monkeypatch, "link.pcap", tmp_path / "outside" / "link.pcap")
    with pytest.raises(lm.ManifestError, match="thoát ra ngoài"):
        lm._safe_pcap_path("pcaps/link.pcap", base.resolve(), "Run 'x'")


def test_resolved_path_inside_base_dir_is_allowed_without_symlink(tmp_path: Path, monkeypatch) -> None:
    base = tmp_path / "base"
    base.mkdir()
    inside = base.resolve() / "that" / "link.pcap"
    _fake_resolve(monkeypatch, "link.pcap", inside)
    assert lm._safe_pcap_path("pcaps/link.pcap", base.resolve(), "Run 'x'") == inside


def test_verify_files_false_skips_file_checks_but_not_path_syntax(tmp_path: Path) -> None:
    runs = h.dev_runs(tmp_path)
    runs[0]["sha256"] = "0" * 64                    # sai nhưng sẽ không bị kiểm
    runs[1]["pcap"] = "pcaps/khong_co.pcap"         # không tồn tại nhưng sẽ không bị kiểm
    path = h.write_manifest(tmp_path / "m.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ManifestError):
        lm.load_manifest(path)
    manifest = lm.load_manifest(path, verify_files=False)
    assert [run.sha256 for run in manifest.runs][0] == "0" * 64
    runs[1]["pcap"] = "../x.pcap"
    path = h.write_manifest(tmp_path / "m2.json", h.manifest_doc("dev", runs))
    with pytest.raises(lm.ManifestError, match="'..'"):
        lm.load_manifest(path, verify_files=False)


# --------------------------------------------------------------------------
# check_label_windows: cảnh báo, tính tay (đơn vị mili-giây quy ra ns bằng h.ns)
# --------------------------------------------------------------------------
def _run_with(label_kind: str, *, start_ms=-1000, end_ms=100, tmp_path: Path):
    """Một ManifestRun có đúng một nhãn trên cặp S1 (và một nhãn normal phụ nếu cần kịch bản scan)."""
    runs = h.dev_runs(tmp_path)[:1]
    labels = [h.label(*h.S1, label_kind, start_ms=start_ms, end_ms=end_ms,
                      scan_start_ms=0 if label_kind == "scan" else None,
                      evidence=() if label_kind == "unknown" else ("x",))]
    if label_kind != "scan":
        labels.append(h.label("10.9.9.9", "10.9.9.8", "scan", scan_start_ms=0))   # để kịch bản vẫn là 'scan'
    runs[0]["labels"] = labels
    manifest = lm.load_manifest(h.write_manifest(tmp_path / "w.json", h.manifest_doc("dev", runs)))
    return manifest.runs[0]


def test_window_warning_boundary_is_exclusive_end(tmp_path: Path) -> None:
    # SYN cuối lúc 50 ms, timeout lớn nhất 3000 ms -> cảnh báo muộn nhất = 3050 ms (cuối capture 5000 ms lớn hơn).
    ranges = {h.S1: (h.ns(0), h.ns(50))}
    at = lambda end_ms: lm.check_label_windows(_run_with("scan", end_ms=end_ms, tmp_path=tmp_path), ranges,
                                               h.ns(5000), 3000 * 10**6)
    assert len(at(3050)) == 1 and "end_ns" in at(3050)[0]        # end == muộn nhất: cửa sổ cuối mở nên vẫn mất
    assert len(at(100)) == 1
    assert at(3051) == []                                         # hơn 1 ms thì đủ


def test_window_limit_is_capped_by_capture_end(tmp_path: Path) -> None:
    ranges = {h.S1: (h.ns(0), h.ns(50))}
    # cuối capture 200 ms nhỏ hơn 50 + 3000: cảnh báo không thể muộn hơn 200 ms
    check = lambda end_ms: lm.check_label_windows(_run_with("scan", end_ms=end_ms, tmp_path=tmp_path), ranges,
                                                  h.ns(200), 3000 * 10**6)
    assert len(check(200)) == 1
    assert check(201) == []


def test_window_capture_end_none_uses_timeout_only(tmp_path: Path) -> None:
    ranges = {h.S1: (h.ns(0), h.ns(50))}
    run = _run_with("scan", end_ms=3051, tmp_path=tmp_path)
    assert lm.check_label_windows(run, ranges, None, 3000 * 10**6) == []
    assert len(lm.check_label_windows(_run_with("scan", end_ms=3050, tmp_path=tmp_path), ranges, None,
                                      3000 * 10**6)) == 1


def test_window_warning_also_applies_to_normal_labels(tmp_path: Path) -> None:
    ranges = {h.S1: (h.ns(0), h.ns(50)), ("10.9.9.9", "10.9.9.8"): (h.ns(0), h.ns(1))}
    run = _run_with("normal", end_ms=100, tmp_path=tmp_path)
    messages = lm.check_label_windows(run, ranges, h.ns(5000), 3000 * 10**6)
    assert len(messages) == 1 and "nhãn normal" in messages[0]     # nhãn scan phụ có cửa sổ rộng nên không bị cảnh báo


def test_window_warning_for_syn_before_start(tmp_path: Path) -> None:
    ranges = {h.S1: (h.ns(-500), h.ns(50))}
    run = _run_with("scan", start_ms=-499, end_ms=100_000, tmp_path=tmp_path)
    messages = lm.check_label_windows(run, ranges, h.ns(5000), 3000 * 10**6)
    assert len(messages) == 1 and "sớm hơn start_ns" in messages[0]
    run = _run_with("scan", start_ms=-500, end_ms=100_000, tmp_path=tmp_path)      # đúng bằng start thì ổn
    assert lm.check_label_windows(run, ranges, h.ns(5000), 3000 * 10**6) == []


def test_window_warning_for_scan_without_any_syn(tmp_path: Path) -> None:
    run = _run_with("scan", end_ms=100_000, tmp_path=tmp_path)
    messages = lm.check_label_windows(run, {}, h.ns(5000), 3000 * 10**6)
    assert len(messages) == 1 and "không có gói SYN nào" in messages[0] and "FN" in messages[0]
    # nhãn normal không có SYN: không cảnh báo (TN hợp lệ); unknown luôn bị bỏ qua
    run = _run_with("normal", end_ms=100_000, tmp_path=tmp_path)
    assert len(lm.check_label_windows(run, {}, h.ns(5000), 3000 * 10**6)) == 1   # chỉ nhãn scan phụ (không có SYN)
    run = _run_with("unknown", end_ms=100, tmp_path=tmp_path)
    ranges = {("10.9.9.9", "10.9.9.8"): (h.ns(0), h.ns(1))}
    assert lm.check_label_windows(run, ranges, h.ns(5000), 3000 * 10**6) == []   # nhãn unknown (cặp S1) bị bỏ qua


def test_unknown_label_is_never_window_checked_even_with_narrow_window(tmp_path: Path) -> None:
    """Cặp S1 CÓ SYN (cuối 50 ms) và cửa sổ unknown rất hẹp (end 100 ms < 3050 ms): vẫn không cảnh báo, vì nhãn unknown bị bỏ qua."""
    ranges = {h.S1: (h.ns(-900), h.ns(50)), ("10.9.9.9", "10.9.9.8"): (h.ns(0), h.ns(1))}
    run = _run_with("unknown", start_ms=-100, end_ms=100, tmp_path=tmp_path)    # SYN đầu -900 ms < start_ns cũng bị bỏ qua
    assert lm.check_label_windows(run, ranges, h.ns(5000), 3000 * 10**6) == []
    scan_run = _run_with("scan", start_ms=-100, end_ms=100, tmp_path=tmp_path)  # cùng điều kiện nhưng nhãn scan thì cảnh báo
    assert len(lm.check_label_windows(scan_run, ranges, h.ns(5000), 3000 * 10**6)) == 2


def test_syn_time_ranges_uses_raw_attempts_including_retransmits() -> None:
    frame = syn(*h.S1, 40000, 80, 100)
    data = h.pcap_of([h.rec(0, frame), h.rec(1000, frame)],                       # SYN gửi lại (cùng seq) lúc 1 s
                     h.syns(*h.N1, [80, 81], [300, 200]))
    _, attempts, _ = read_pcap(data)
    ranges = lm.syn_time_ranges(attempts)
    assert ranges == {h.S1: (h.ns(0), h.ns(1000)), h.N1: (h.ns(200), h.ns(300))}


def test_clean_windows_give_no_warnings(tmp_path: Path) -> None:
    manifest = lm.load_manifest(h.write_dev_manifest(tmp_path))
    run = manifest.runs[0]
    _, attempts, _ = read_pcap(lm.read_pcap_bytes(run))
    assert lm.check_label_windows(run, lm.syn_time_ranges(attempts), h.ns(805), 3 * h.SECOND) == []


# --------------------------------------------------------------------------
# Tiện ích dùng chung
# --------------------------------------------------------------------------
def test_seconds_to_ns_rounds_instead_of_truncating() -> None:
    assert int(8.2 * 1e9) == 8_199_999_999               # đối chứng: 8,2 * 1e9 = 8199999999.999999, int() cắt sai
    assert lm.seconds_to_ns(8.2) == 8_200_000_000
    assert lm.seconds_to_ns(0.3) == 300_000_000
    assert lm.seconds_to_ns(5) == 5_000_000_000
    assert isinstance(lm.seconds_to_ns(5), int)


@pytest.mark.parametrize("run_id", ["abc", "run-1_a.b", "A" * 80, "dev_2026.11.01"])
def test_validate_run_id_accepts_good(run_id: str) -> None:
    assert lm.validate_run_id(run_id) == run_id


@pytest.mark.parametrize("run_id", ["", ".", "..", "...", ".x", "a/b", "a\\b", "a b", "tiếng việt", "CON", "con.txt",
                                    "NUL", "COM1", "LPT9", "COM¹", "A" * 81, 5, None, b"x"])
def test_validate_run_id_rejects_bad(run_id) -> None:
    with pytest.raises(lm.ExperimentError):
        lm.validate_run_id(run_id)


def test_validate_run_id_reuses_benchmark_rules(monkeypatch) -> None:
    calls = []
    real = lm.benchmark.BenchmarkConfig

    def spy(**kwargs):
        calls.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(lm.benchmark, "BenchmarkConfig", spy)
    lm.validate_run_id("ok")
    assert calls == [{"run_id": "ok"}]


def test_parse_and_format_utc_text() -> None:
    moment = lm.parse_utc_text("2026-11-01T08:00:05Z", "x")
    assert moment == datetime(2026, 11, 1, 8, 0, 5, tzinfo=timezone.utc)
    assert lm.utc_text(moment) == "2026-11-01T08:00:05Z"
    from datetime import timedelta
    local = datetime(2026, 11, 1, 15, 0, 5, tzinfo=timezone(timedelta(hours=7)))
    assert lm.utc_text(local) == "2026-11-01T08:00:05Z"
    with pytest.raises(lm.ExperimentError, match="múi giờ"):
        lm.utc_text(datetime(2026, 11, 1))
    for bad in ("2026-11-01T08:00:05", "2026-11-01T08:00:05+00:00", "2026-11-1T8:00:05Z", "2026-02-30T08:00:05Z", None):
        with pytest.raises(lm.ManifestError, match="x"):
            lm.parse_utc_text(bad, "x")
    with pytest.raises(lm.ExperimentError) as info:
        lm.parse_utc_text("bad", "x", lm.ExperimentError)
    assert not isinstance(info.value, lm.ManifestError)


def test_canonical_json_is_order_independent_and_compact() -> None:
    assert lm.canonical_json({"b": 1, "a": [1, 2.5, "é"]}) == '{"a":[1,2.5,"é"],"b":1}'
    assert lm.canonical_json({"a": 1, "b": 2}) == lm.canonical_json({"b": 2, "a": 1})
    with pytest.raises(ValueError):
        lm.canonical_json({"x": float("nan")})
    assert lm.sha256_hex("é") == hashlib.sha256("é".encode()).hexdigest()
    assert lm.sha256_hex(b"abc") == hashlib.sha256(b"abc").hexdigest()


def test_json_text_rejects_nan_and_keeps_unicode() -> None:
    assert lm.json_text({"a": "é"}) == '{\n  "a": "é"\n}\n'
    with pytest.raises(ValueError):
        lm.json_text({"a": float("inf")})


def test_write_csv_and_metric_cell(tmp_path: Path) -> None:
    path = tmp_path / "x.csv"
    lm.write_csv(path, ("a", "b", "c"), [{"a": 1, "b": None, "c": lm.metric_cell(None)},
                                          {"a": "é,\"q\"", "b": 0.5, "c": lm.metric_cell(0.0)}])
    assert path.read_bytes() == 'a,b,c\n1,,N/A\n"é,""q""",0.5,0.0\n'.encode("utf-8")
    assert lm.metric_cell(0) == 0 and lm.metric_cell(None) == "N/A"


def test_publish_directory_success_and_no_overwrite(tmp_path: Path) -> None:
    root = tmp_path / "out" / "deep"                 # chưa tồn tại: được tạo
    final = lm.publish_directory(root, "r1", lambda d: (d / "a.txt").write_text("1", encoding="utf-8"))
    assert final == root / "r1" and (final / "a.txt").read_text(encoding="utf-8") == "1"
    assert [p.name for p in root.iterdir()] == ["r1"]                 # không còn thư mục tạm
    with pytest.raises(lm.ExperimentError, match="không ghi đè"):
        lm.publish_directory(root, "r1", lambda d: (d / "a.txt").write_text("2", encoding="utf-8"))
    assert (final / "a.txt").read_text(encoding="utf-8") == "1"        # nội dung cũ còn nguyên
    assert [p.name for p in root.iterdir()] == ["r1"]


def test_publish_directory_leaves_nothing_when_writer_fails(tmp_path: Path) -> None:
    root = tmp_path / "out"

    def failing(directory: Path) -> None:
        (directory / "partial.csv").write_text("dở dang", encoding="utf-8")
        raise RuntimeError("lỗi giữa chừng")

    with pytest.raises(RuntimeError, match="lỗi giữa chừng"):
        lm.publish_directory(root, "r1", failing)
    assert list(root.iterdir()) == []                                  # không có r1, không có thư mục tạm


def test_publish_directory_detects_target_created_during_write(tmp_path: Path) -> None:
    root = tmp_path / "out"

    def sneaky(directory: Path) -> None:
        (root / "r1").mkdir()                                          # ai đó tạo r1 trong lúc ta ghi
        (root / "r1" / "keep.txt").write_text("của người khác", encoding="utf-8")
        (directory / "a.txt").write_text("x", encoding="utf-8")

    with pytest.raises(lm.ExperimentError, match="không ghi đè"):
        lm.publish_directory(root, "r1", sneaky)
    assert (root / "r1" / "keep.txt").read_text(encoding="utf-8") == "của người khác"
    assert [p.name for p in root.iterdir()] == ["r1"]                  # thư mục tạm đã được dọn


def test_environment_and_commit_info(monkeypatch) -> None:
    info = lm.environment_info()
    assert info["python_version"].startswith("3.12") and info["os"] and info["portscan_lab_version"]
    monkeypatch.setattr(lm, "read_git_commit", lambda: "abc123+dirty")
    assert lm.source_commit() == {"commit": "abc123", "working_tree_dirty": True, "note": None}
    monkeypatch.setattr(lm, "read_git_commit", lambda: "abc123")
    assert lm.source_commit() == {"commit": "abc123", "working_tree_dirty": False, "note": None}
    monkeypatch.setattr(lm, "read_git_commit", lambda: None)
    result = lm.source_commit()
    assert result["commit"] is None and result["working_tree_dirty"] is None and "Git" in result["note"]


def test_claims_assessment() -> None:
    assert lm.claims_assessment({"lab": 3}) == (True, None)
    allowed, reason = lm.claims_assessment({"lab": 3, "synthetic": 1})
    assert allowed is False and "tổng hợp" in reason and "không phải PCAP lab thật" in reason
    assert lm.claims_assessment({})[0] is False       # danh sách cho phép: không có run nào thì không có cơ sở kết luận


def test_claims_assessment_is_an_allow_list() -> None:
    """claims_allowed=true CHỈ khi có ít nhất một run và mọi run đều là lab; mọi trường hợp khác là false kèm lý do."""
    assert lm.claims_assessment({"lab": 2}) == (True, None)
    assert lm.claims_assessment({"lab": 1, "synthetic": 0}) == (True, None)     # số 0 không tính là có nguồn đó
    allowed, reason = lm.claims_assessment({"lab": 2, "synthetic": 1})
    assert allowed is False and "tổng hợp" in reason
    allowed, reason = lm.claims_assessment({})
    assert allowed is False and "Không có run nào" in reason
    for counts in ({"public": 1}, {"lab": 2, "public": 1}, {"real": 3}, {"": 1}, {"Lab": 1}):
        allowed, reason = lm.claims_assessment(counts)
        assert allowed is False and "không phải 'lab'" in reason, counts
    assert lm.claims_assessment({"synthetic": 2})[0] is False
    assert lm.claims_assessment({"lab": 0})[0] is False                           # tổng 0 run


def test_configure_output_encoding_survives_cp1252_and_odd_streams(monkeypatch) -> None:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stdout", stream)
    lm.configure_output_encoding()
    print("công đoạn")
    stream.flush()
    assert raw.getvalue().decode("utf-8") == "công đoạn\n"
    monkeypatch.setattr(sys, "stdout", io.StringIO())                  # không có reconfigure
    lm.configure_output_encoding()

    class Refusing:
        def reconfigure(self, **kwargs):
            raise ValueError("không đổi được")

    monkeypatch.setattr(sys, "stdout", Refusing())
    lm.configure_output_encoding()


# --------------------------------------------------------------------------
# Quy ước chung của script thực nghiệm: không CLI, import không ghi đĩa
# --------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["lab_manifest", "param_search", "final_experiment"])
def test_scripts_have_no_cli(name: str) -> None:
    source = (EXPERIMENTS / f"{name}.py").read_text(encoding="utf-8")
    assert "argparse" not in source and "sys.argv" not in source and "click" not in source and "getopt" not in source


def test_importing_scripts_does_not_write_to_disk(tmp_path: Path) -> None:
    """Import cả ba mô-đun trong tiến trình mới: không tạo tệp mới ở ``experiments/``, ``data/`` hay thư mục chạy."""
    repo = EXPERIMENTS.parent

    def snapshot(root: Path) -> set[str]:
        return {str(p.relative_to(root)) for p in root.rglob("*")} if root.exists() else set()

    before = (snapshot(EXPERIMENTS), snapshot(repo / "data"), snapshot(tmp_path))
    code = ("import sys; sys.path.insert(0, sys.argv[1]); sys.dont_write_bytecode = True; "
            "import lab_manifest, param_search, final_experiment; print('ok')")
    done = subprocess.run([sys.executable, "-B", "-c", code, str(EXPERIMENTS)], cwd=tmp_path,
                          capture_output=True, text=True, encoding="utf-8",
                          env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, timeout=120)
    assert done.returncode == 0 and done.stdout.strip() == "ok", done.stderr
    assert (snapshot(EXPERIMENTS), snapshot(repo / "data"), snapshot(tmp_path)) == before
    assert not (EXPERIMENTS / "results").exists() or "results" in before[0]
