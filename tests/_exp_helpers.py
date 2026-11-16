"""Hàm dùng chung cho test của các script thực nghiệm khóa tham số và đánh giá cuối (``experiments/``).

Mọi PCAP ở đây là dữ liệu TỔNG HỢP dựng bằng byte trong test (qua ``pcap_builder``), KHÔNG phải PCAP lab
thật. Mọi manifest dựng ở đây đặt ``data_origin = "synthetic"`` (hoặc ``lab`` chỉ để thử đường đi của mã, vẫn
là dữ liệu tổng hợp, không phải lab thật). Kết quả luôn ghi vào ``tmp_path``, không chạm repo.

Bộ dữ liệu "dev" và "test" bên dưới được thiết kế để TÍNH TAY được kết quả; phép tính nằm ở comment của test.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path
import sys
from typing import Any

from pcap_builder import make_pcap, syn
from portscan_lab.models import Algorithm, DetectorConfig

EXPERIMENTS_DIR = Path(__file__).resolve().parents[1] / "experiments"
SECOND = 1_000_000_000
BASE_S = 1_700_000_000   # giây Unix của mốc 0 trong mọi PCAP tổng hợp của test


def load_experiment(name: str):
    """Nạp ``experiments/<name>.py`` theo TÊN THẲNG (như khi chạy ``python experiments/<name>.py``).

    Chỉ nạp theo một tên duy nhất để lớp lỗi (``ManifestError``...) là cùng một đối tượng ở mọi nơi, và
    không để Python ghi ``experiments/__pycache__``.
    """
    if str(EXPERIMENTS_DIR) not in sys.path:
        sys.path.insert(0, str(EXPERIMENTS_DIR))
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return importlib.import_module(name)
    finally:
        sys.dont_write_bytecode = old


# --------------------------------------------------------------------------
# PCAP tổng hợp
# --------------------------------------------------------------------------
def ns(t_ms: int) -> int:
    """Thời điểm tuyệt đối (ns) của ``t_ms`` mili-giây sau mốc 0 của PCAP tổng hợp."""
    return (BASE_S * 1000 + t_ms) * 1_000_000


def rec(t_ms: int, frame: bytes) -> tuple[int, int, bytes]:
    """Bản ghi PCAP (giây, micro-giây, khung) tại ``t_ms`` mili-giây sau mốc 0."""
    return BASE_S + t_ms // 1000, (t_ms % 1000) * 1000, frame


def syns(src: str, dst: str, ports: list[int], times_ms: list[int]) -> list[tuple[int, int, bytes]]:
    """Các SYN từ ``src`` tới ``dst``: cổng ``ports[i]`` tại ``times_ms[i]``; cổng nguồn/seq khác nhau mỗi gói."""
    assert len(ports) == len(times_ms)
    return [rec(t, syn(src, dst, 40000 + i, port, 1000 + i)) for i, (port, t) in enumerate(zip(ports, times_ms))]


def pcap_of(*groups: list[tuple[int, int, bytes]]) -> bytes:
    """Ghép các nhóm bản ghi thành một PCAP (sắp theo thời gian)."""
    records = sorted((r for group in groups for r in group), key=lambda r: (r[0], r[1]))
    return make_pcap(records)


# --------------------------------------------------------------------------
# Manifest tổng hợp
# --------------------------------------------------------------------------
def label(src: str, dst: str, kind: str, *, start_ms: int = -1000, end_ms: int = 200_000,
          scan_start_ms: int | None = None, evidence: tuple[str, ...] = ("kịch bản test tổng hợp",)) -> dict[str, Any]:
    """Một nhãn dạng dict trong manifest; mặc định cửa sổ rộng bao hết capture và timeout."""
    return {"src": src, "dst": dst, "label": kind, "start_ns": ns(start_ms), "end_ns": ns(end_ms),
            "scan_start_ns": None if scan_start_ms is None else ns(scan_start_ms), "evidence": list(evidence)}


def run_entry(base_dir: Path, run_id: str, pcap_bytes: bytes, labels: list[dict[str, Any]], *,
              scenario: dict[str, Any] | None = None, origin: str = "synthetic",
              collected_at: str = "2026-10-20T09:00:00Z", subdir: str = "pcaps") -> dict[str, Any]:
    """Ghi PCAP vào ``base_dir/subdir/<run_id>.pcap`` và trả mục ``runs[i]`` của manifest."""
    import hashlib
    folder = base_dir / subdir
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{run_id}.pcap").write_bytes(pcap_bytes)
    kind = "scan" if any(item["label"] == "scan" for item in labels) else "normal"
    return {
        "run_id": run_id, "pcap": f"{subdir}/{run_id}.pcap", "sha256": hashlib.sha256(pcap_bytes).hexdigest(),
        "data_origin": origin, "collected_at": collected_at,
        "scenario": scenario or {"kind": kind, "ports": None, "rate_pps": None, "port_state": None},
        "labels": labels,
    }


def manifest_doc(set_name: str, runs: list[dict[str, Any]], *, created_at: str = "2026-10-30T10:00:00Z",
                 label_source: str = "Kịch bản tổng hợp trong test (không phải lab thật)") -> dict[str, Any]:
    return {"schema": "portscan-manifest-1", "set_name": set_name, "created_at": created_at,
            "label_source": label_source, "runs": runs}


def write_manifest(path: Path, doc: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


# --------------------------------------------------------------------------
# Bộ dữ liệu DEV (để tìm tham số) - tính tay
# --------------------------------------------------------------------------
# Run d1: S1 quét nhanh 8 cổng trong 0,7 s; N1 bình thường 3 cổng trong 0,8 s.
# Run d2: S2 quét chậm 6 cổng, mỗi 2 s một cổng (0..10 s); N2 bình thường 5 cổng trong 0,8 s.
S1, N1 = ("10.0.0.1", "10.0.9.1"), ("10.0.1.1", "10.0.9.2")
S2, N2 = ("10.0.0.2", "10.0.9.1"), ("10.0.1.2", "10.0.9.2")


def dev_pcaps() -> dict[str, bytes]:
    d1 = pcap_of(syns(*S1, list(range(1, 9)), [0, 100, 200, 300, 400, 500, 600, 700]),
                 syns(*N1, [80, 81, 82], [5, 405, 805]))
    d2 = pcap_of(syns(*S2, list(range(1, 7)), [0, 2000, 4000, 6000, 8000, 10000]),
                 syns(*N2, [80, 81, 82, 83, 84], [5, 205, 405, 605, 805]))
    return {"d1": d1, "d2": d2}


def dev_runs(base_dir: Path, *, origin: str = "synthetic", collected_at: str = "2026-10-20T09:00:00Z") -> list[dict]:
    pcaps = dev_pcaps()
    return [
        run_entry(base_dir, "dev_d1", pcaps["d1"],
                  [label(*S1, "scan", scan_start_ms=0), label(*N1, "normal")],
                  scenario={"kind": "scan", "ports": 8, "rate_pps": 10, "port_state": "closed"},
                  origin=origin, collected_at=collected_at),
        run_entry(base_dir, "dev_d2", pcaps["d2"],
                  [label(*S2, "scan", scan_start_ms=0), label(*N2, "normal")],
                  scenario={"kind": "scan", "ports": 6, "rate_pps": 0.5, "port_state": "closed"},
                  origin=origin, collected_at=collected_at),
    ]


def write_dev_manifest(base_dir: Path, *, origin: str = "synthetic", name: str = "dev_manifest.json") -> Path:
    return write_manifest(base_dir / name, manifest_doc("dev", dev_runs(base_dir, origin=origin)))


# Các ứng viên SW dùng trong test (K, W giây); kết quả tính tay trên bộ dev ghi ở test_param_search.
def sw(threshold: int, window_s: int) -> DetectorConfig:
    return DetectorConfig(Algorithm.SW, threshold=threshold, window_ns=window_s * SECOND)


def cusum_fixed() -> DetectorConfig:
    return DetectorConfig(Algorithm.CUSUM, threshold=4, bin_width_ns=SECOND, kappa=1)


def trw_fixed() -> DetectorConfig:
    return DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99, p_false_alarm=0.01,
                          response_timeout_ns=SECOND)


def tiny_grid(*sw_candidates: DetectorConfig) -> tuple[DetectorConfig, ...]:
    """Lưới nhỏ: các ứng viên SW theo thứ tự cho trước + đúng một ứng viên CUSUM và một TRW."""
    return (*sw_candidates, cusum_fixed(), trw_fixed())


# --------------------------------------------------------------------------
# Bộ dữ liệu TEST (chạy cuối) - tính tay với cấu hình khóa: SW K=6 W=30 s; CUSUM h=4 κ=1 bin 1 s; TRW timeout 1 s
# --------------------------------------------------------------------------
X1, Y1 = ("10.0.2.1", "10.0.9.1"), ("10.0.3.1", "10.0.9.1")
X2, Y2 = ("10.0.2.2", "10.0.9.1"), ("10.0.3.2", "10.0.9.1")
Y3, Z3, W3 = ("10.0.3.3", "10.0.9.1"), ("10.0.4.1", "10.0.9.1"), ("10.0.5.1", "10.0.9.1")


def final_pcaps() -> dict[str, bytes]:
    t1 = pcap_of(syns(*X1, list(range(1, 8)), [0, 600, 1200, 1800, 2400, 3000, 3600]),
                 syns(*Y1, [80, 81], [10, 1010]))
    t2 = pcap_of(syns(*X2, [1, 2, 3], [0, 500, 1000]),
                 syns(*Y2, [80, 81, 82, 83, 84, 85], [10, 510, 1010, 1510, 2010, 2510]))
    t3 = pcap_of(syns(*Y3, [80, 81, 82, 83], [0, 100, 200, 300]),
                 syns(*Z3, [80, 81, 82], [50, 150, 250]),
                 syns(*W3, [80], [5000]))
    return {"t1": t1, "t2": t2, "t3": t3}


def final_runs(base_dir: Path, *, origin: str = "synthetic", collected_at: str = "2026-11-02T10:00:00Z") -> list[dict]:
    pcaps = final_pcaps()
    return [
        run_entry(base_dir, "test_t1", pcaps["t1"],
                  [label(*X1, "scan", scan_start_ms=0), label(*Y1, "normal")],
                  scenario={"kind": "scan", "ports": 7, "rate_pps": 2, "port_state": "open"},
                  origin=origin, collected_at=collected_at, subdir="test_pcaps"),
        run_entry(base_dir, "test_t2", pcaps["t2"],
                  [label(*X2, "scan", scan_start_ms=0), label(*Y2, "normal")],
                  scenario={"kind": "scan", "ports": 3, "rate_pps": 2, "port_state": "closed"},
                  origin=origin, collected_at=collected_at, subdir="test_pcaps"),
        run_entry(base_dir, "test_t3", pcaps["t3"],
                  [label(*Y3, "normal"), label(*Z3, "unknown", evidence=())],
                  scenario={"kind": "normal", "ports": None, "rate_pps": None, "port_state": None},
                  origin=origin, collected_at=collected_at, subdir="test_pcaps"),
    ]


def write_final_manifest(base_dir: Path, *, origin: str = "synthetic", name: str = "test_manifest.json",
                        collected_at: str = "2026-11-02T10:00:00Z") -> Path:
    return write_manifest(base_dir / name,
                          manifest_doc("test", final_runs(base_dir, origin=origin, collected_at=collected_at)))

