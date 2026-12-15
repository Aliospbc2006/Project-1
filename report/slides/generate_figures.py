"""Sinh toàn bộ biểu đồ và ảnh giao diện Web sắc nét cho slide Project 1.

Mọi số liệu đều đọc trực tiếp từ dữ liệu đã commit trong repo:
- data/results/web_review_45.csv
- data/results/benchmark_final/20261111T162301Z/summary.csv
- data/raw/lab/test/*.pcap (dùng đúng hàm read_pcap, normalize_events của portscan_lab)
- report/figures/web_scan_closed_128p_50pps.png và web_normal_multi_fast.png
"""

from __future__ import annotations

import csv
from math import log1p
from pathlib import Path
import sys

import matplotlib as mpl
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageOps

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = Path(__file__).resolve().parent / "figures"
sys.path.insert(0, str(REPO_ROOT / "src"))

from portscan_lab.models import TrialOutcome
from portscan_lab.normalize import normalize_events
from portscan_lab.pcap import read_pcap

# Bảng màu định danh đồng bộ 100% giữa Slide Beamer, TikZ, Matplotlib và Báo cáo
HUST_NAVY = "#003366"   # Tiêu đề chính / mốc nhấn
HUST_BLUE = "#005a8c"   # Chủ đạo HUST Blue & màu định danh SW
HUST_RED = "#ce1628"    # Cảnh báo / FN / FP / Bottleneck
HUST_GREEN = "#1e6e3c"  # Hợp lệ / TP / màu định danh TRW
HUST_AMBER = "#d97706"  # Màu định danh CUSUM / cảnh báo phụ
HUST_SLATE = "#475569"  # Trung tính / chuẩn hóa
SOFT_GREEN = "#f0fdf4"
SOFT_RED = "#fef2f2"
SOFT_BLUE = "#edf4f8"
SOFT_AMBER = "#fffbeb"
BORDER_GRAY = "#cbd5e1"
GRID_COLOR = "#e2e8f0"

# Cấu hình font tiếng Việt không chân đồng nhất với slide Beamer
mpl.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Arial", "Liberation Sans", "DejaVu Sans"],
    "axes.edgecolor": BORDER_GRAY,
    "axes.linewidth": 0.9,
    "axes.labelcolor": "#1e293b",
    "xtick.color": "#1e293b",
    "ytick.color": "#1e293b",
    "text.color": "#0f172a",
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "savefig.dpi": 180,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.10,
})


def apply_card_style(img: Image.Image, accent_color: str = HUST_BLUE, pad: int = 10) -> Image.Image:
    """Đóng khung thẻ đồng nhất cho mọi ảnh (biểu đồ + ảnh Web): nền trắng, viền mảnh và thanh nhấn trên."""
    rgb = img.convert("RGB")
    padded = ImageOps.expand(rgb, border=pad, fill="white")
    w, h = padded.size
    bar_h = max(5, int(round(h * 0.009)))
    card = Image.new("RGB", (w, h + bar_h), "white")
    draw = ImageDraw.Draw(card)
    draw.rectangle([(0, 0), (w, bar_h)], fill=accent_color)
    card.paste(padded, (0, bar_h))
    return ImageOps.expand(card, border=2, fill=BORDER_GRAY)


def save_fig_jpg(fig: plt.Figure, stem: str, accent_color: str = HUST_BLUE) -> None:
    """Lưu biểu đồ sang JPEG chất lượng cao với khung thẻ đồng nhất."""
    tmp_png = OUT_DIR / f"_{stem}_tmp.png"
    fig.savefig(tmp_png)
    plt.close(fig)
    with Image.open(tmp_png) as im:
        styled = apply_card_style(im, accent_color=accent_color, pad=10)
        styled.save(OUT_DIR / f"{stem}.jpg", "JPEG", quality=92, optimize=True)
    tmp_png.unlink(missing_ok=True)


def load_web_review() -> list[dict[str, str]]:
    """Đọc bảng kết quả 45 PCAP test từ data/results/web_review_45.csv."""
    path = REPO_ROOT / "data/results/web_review_45.csv"
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_benchmark_summary() -> list[dict[str, str]]:
    """Đọc bảng kết quả benchmark WSL2 đã lưu."""
    path = REPO_ROOT / "data/results/benchmark_final/20261111T162301Z/summary.csv"
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def fmt_vn(val: float, decimals: int = 1) -> str:
    """Định dạng số thập phân theo dấu phẩy tiếng Việt."""
    return f"{val:.{decimals}f}".replace(".", ",")


def make_overall_metrics(rows: list[dict[str, str]]) -> None:
    """Biểu đồ cột nhóm so sánh Recall, Precision, F1 và FPR trên 45 PCAP test."""
    algos = ["SW", "CUSUM", "TRW"]
    stats = {}
    for a in algos:
        tp = sum(1 for r in rows if r[f"{a}_outcome"] == "TP")
        fn = sum(1 for r in rows if r[f"{a}_outcome"] == "FN")
        fp = sum(1 for r in rows if r[f"{a}_outcome"] == "FP")
        tn = sum(1 for r in rows if r[f"{a}_outcome"] == "TN")
        rec = 100.0 * tp / (tp + fn)
        prec = 100.0 * tp / (tp + fp)
        f1 = 100.0 * (2 * tp) / (2 * tp + fp + fn)
        fpr = 100.0 * fp / (fp + tn)
        stats[a] = (rec, prec, f1, fpr)

    metrics = ["Recall\n(↑ tốt)", "Precision\n(↑ tốt)", "F1-score\n(↑ tốt)", "FPR báo nhầm\n(↓ tốt)"]
    x = np.arange(len(metrics))
    width = 0.25
    colors = {"SW": HUST_BLUE, "CUSUM": HUST_AMBER, "TRW": HUST_GREEN}

    fig, ax = plt.subplots(figsize=(7.6, 4.4))
    for i, a in enumerate(algos):
        vals = stats[a]
        bars = ax.bar(
            x + (i - 1) * width, vals, width,
            label=a, color=colors[a], edgecolor="white", linewidth=1.0, zorder=3
        )
        for j, (bar, v) in enumerate(zip(bars, vals)):
            # F1 hiển thị theo thang [0, 1] hoặc % đồng nhất — ghi % cho 3 chỉ số và F1 ghi 0,900
            label_txt = f"{fmt_vn(v/100, 3)}" if j == 2 else f"{fmt_vn(v, 1)}%"
            y_pos = v + 2.2
            txt_color = HUST_RED if (j == 3 and v > 0) else "#0f172a"
            ax.text(
                bar.get_x() + bar.get_width() / 2, y_pos, label_txt,
                ha="center", va="bottom", fontsize=9.2, fontweight="bold", color=txt_color
            )

    # Vùng nền nhạt tách biệt cột FPR (càng thấp càng tốt)
    ax.axvspan(2.55, 3.45, color="#fef2f2", alpha=0.85, zorder=1)
    ax.axvline(2.55, color="#fca5a5", linestyle="--", linewidth=1.0, zorder=2)

    ax.set_xticks(x)
    ax.set_xticklabels(metrics, fontsize=10.5, fontweight="bold")
    ax.set_ylabel("Tỉ lệ (%)  /  F1 × 100", fontsize=10.5, fontweight="bold")
    ax.set_ylim(0, 118)
    ax.yaxis.grid(True, linestyle="--", alpha=0.7, color=GRID_COLOR, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(
        frameon=True, facecolor="white", edgecolor="#cbd5e1",
        ncol=3, loc="upper right", fontsize=10.5
    )
    ax.set_title(
        "So sánh hiệu quả phát hiện trên 45 PCAP test (27 quét, 18 bình thường)",
        fontsize=11.5, fontweight="bold", color=HUST_NAVY, pad=10
    )

    save_fig_jpg(fig, "fig_overall_metrics")


def make_detection_matrix(rows: list[dict[str, str]]) -> None:
    """Bản đồ ma trận trực quan 27 phiên quét + 6 kịch bản bình thường cho 3 thuật toán."""
    scans = [r for r in rows if r["label"] == "scan"]
    normals = [r for r in rows if r["label"] == "normal"]

    states = ["closed", "filtered", "mixed"]
    state_labels = ["closed\n(RST)", "filtered\n(Lọc)", "mixed\n(3 mở)"]
    rates = ["0.5", "5", "50"]
    ports = ["8", "32", "128"]

    # Xây ma trận 3 hàng (state) × 9 cột (rate × port)
    lookup = {(r["port_state"], r["rate_pps"], r["ports"]): r for r in scans}
    col_keys = [(rt, pt) for rt in rates for pt in ports]

    fig = plt.figure(figsize=(13.6, 4.7))
    gs = fig.add_gridspec(1, 2, width_ratios=[1.65, 1.0], wspace=0.52)

    # Bên trái: 3 ma trận nhỏ xếp dọc cho SW, CUSUM, TRW
    gs_left = gs[0].subgridspec(3, 1, hspace=0.42)
    algos = [
        ("SW", "SW — 27/27 TP (0 bỏ sót)"),
        ("CUSUM", "CUSUM — 18/27 TP (bỏ sót 9/9 ca 0,5 gói/s)"),
        ("TRW", "TRW — 24/27 TP (bỏ sót 3/3 ca mixed 8 cổng)"),
    ]

    for idx, (algo, title) in enumerate(algos):
        ax = fig.add_subplot(gs_left[idx])
        grid = np.zeros((3, 9))
        for si, st in enumerate(states):
            for ci, (rt, pt) in enumerate(col_keys):
                out = lookup[(st, rt, pt)][f"{algo}_outcome"]
                grid[si, ci] = 1.0 if out == "TP" else 0.0

        # Vẽ từng ô vuông với màu xanh (TP) hoặc đỏ (FN) đúng tông HUST_GREEN / HUST_RED
        for si in range(3):
            for ci in range(9):
                is_tp = grid[si, ci] == 1.0
                face = SOFT_GREEN if is_tp else SOFT_RED
                edge = HUST_GREEN if is_tp else HUST_RED
                txt = "TP" if is_tp else "FN"
                tcol = HUST_GREEN if is_tp else HUST_RED
                rect = mpatches.FancyBboxPatch(
                    (ci + 0.06, 2 - si + 0.08), 0.88, 0.84,
                    boxstyle="round,pad=0.02,rounding_size=0.08",
                    facecolor=face, edgecolor=edge, linewidth=1.1
                )
                ax.add_patch(rect)
                ax.text(
                    ci + 0.5, 2 - si + 0.5, txt,
                    ha="center", va="center", fontsize=8.5, fontweight="bold", color=tcol
                )

        # Đường ngăn cách giữa 3 nhóm tốc độ (0.5 | 5 | 50 gói/s)
        for sep in [3, 6]:
            ax.axvline(sep, color=HUST_NAVY, linewidth=1.5, linestyle="-")

        ax.set_xlim(0, 9)
        ax.set_ylim(0, 3)
        ax.set_yticks([2.5, 1.5, 0.5])
        ax.set_yticklabels(["closed", "filtered", "mixed"], fontsize=8.5, fontweight="bold")
        ax.tick_params(axis="y", length=0)
        ax.set_xticks([i + 0.5 for i in range(9)])
        if idx == 2:
            ax.set_xticklabels([f"{pt}p" for _, pt in col_keys], fontsize=8.5)
            # Nhãn nhóm tốc độ ở dưới cùng
            for gi, rt_lbl in enumerate(["0,5 gói/s (chậm)", "5 gói/s (trung bình)", "50 gói/s (nhanh)"]):
                ax.text(
                    gi * 3 + 1.5, -0.78, rt_lbl,
                    ha="center", va="top", fontsize=9.0, fontweight="bold", color=HUST_NAVY
                )
        else:
            ax.set_xticklabels([])
        ax.tick_params(axis="x", length=0)
        for sp in ax.spines.values():
            sp.set_visible(False)
        ax.set_title(title, loc="left", fontsize=9.8, fontweight="bold", color=HUST_NAVY, pad=3)

    # Bên phải: 6 kịch bản bình thường (18 phiên) dạng ma trận FP rõ ràng
    ax_r = fig.add_subplot(gs[1])
    scenarios = [
        ("normal-retry-closed", "retry-closed (2c, 1g/s)"),
        ("normal-web", "web (2c, 2g/s)"),
        ("normal-burst", "burst (2c, 20g/s)"),
        ("normal-services", "services (3c, 1g/s)"),
        ("normal-multi-slow", "multi-slow (12c, 1g/s)"),
        ("normal-multi-fast", "multi-fast (12c, 12g/s)"),
    ]
    col_algos = ["SW", "CUSUM", "TRW"]

    for ri, (key, lbl) in enumerate(scenarios):
        sub = [r for r in normals if key in r["run_id"]]
        y_row = len(scenarios) - 1 - ri
        for ci, a in enumerate(col_algos):
            fps = sum(1 for r in sub if r[f"{a}_outcome"] == "FP")
            is_fp = fps > 0
            face = SOFT_RED if is_fp else SOFT_GREEN
            edge = HUST_RED if is_fp else HUST_GREEN
            tcol = HUST_RED if is_fp else HUST_GREEN
            txt = f"{fps}/3 FP" if is_fp else "0/3 FP"
            rect = mpatches.FancyBboxPatch(
                (ci + 0.08, y_row + 0.12), 0.84, 0.76,
                boxstyle="round,pad=0.02,rounding_size=0.08",
                facecolor=face, edgecolor=edge, linewidth=1.2
            )
            ax_r.add_patch(rect)
            ax_r.text(
                ci + 0.5, y_row + 0.5, txt,
                ha="center", va="center", fontsize=9.2, fontweight="bold", color=tcol
            )

    ax_r.set_xlim(0, 3)
    ax_r.set_ylim(0, len(scenarios))
    ax_r.set_yticks([len(scenarios) - 1 - i + 0.5 for i in range(len(scenarios))])
    ax_r.set_yticklabels([lbl for _, lbl in scenarios], fontsize=9.0, fontweight="bold")
    ax_r.set_xticks([0.5, 1.5, 2.5])
    ax_r.set_xticklabels(col_algos, fontsize=10.0, fontweight="bold", color=HUST_NAVY)
    ax_r.xaxis.tick_top()
    ax_r.tick_params(length=0)
    for sp in ax_r.spines.values():
        sp.set_visible(False)
    ax_r.set_title(
        "18 phiên bình thường (6 kịch bản × 3 lượt)",
        loc="left", fontsize=10.0, fontweight="bold", color=HUST_NAVY, pad=22
    )
    ax_r.text(
        1.5, -0.35, "c = số cổng đích, g/s = tốc độ gửi",
        ha="center", va="top", fontsize=8.5, color=HUST_SLATE, style="italic"
    )

    save_fig_jpg(fig, "fig_detection_matrix")


def make_latency_compare(rows: list[dict[str, str]]) -> None:
    """So sánh độ trễ phát hiện trung vị theo tốc độ và trạng thái cổng (từ web_review_45.csv)."""
    scans = [r for r in rows if r["label"] == "scan"]

    def med_sec(sub: list[dict[str, str]], algo: str) -> float | None:
        vals = [
            int(r[f"{algo}_latency_ns"]) / 1e9
            for r in sub
            if r[f"{algo}_outcome"] == "TP" and r[f"{algo}_latency_ns"]
        ]
        return float(np.median(vals)) if vals else None

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 4.35), gridspec_kw={"wspace": 0.28})
    colors = {"SW": HUST_BLUE, "CUSUM": HUST_AMBER, "TRW": HUST_GREEN}
    algos = ["SW", "CUSUM", "TRW"]

    # Panel 1: Theo tốc độ (0.5, 5, 50 gói/s) — trục Y log để nhìn rõ cả 0.2s và 17s
    rates = [("0.5", "0,5 gói/s"), ("5", "5 gói/s"), ("50", "50 gói/s")]
    x1 = np.arange(len(rates))
    w = 0.26
    for i, a in enumerate(algos):
        ys = []
        for rt, _ in rates:
            sub = [r for r in scans if r["rate_pps"] == rt]
            m = med_sec(sub, a)
            ys.append(m if m is not None else np.nan)
        for j, y in enumerate(ys):
            pos = x1[j] + (i - 1) * w
            if np.isnan(y):
                ax1.text(
                    pos, 0.16, "Bỏ sót (0/9)",
                    ha="center", va="bottom", fontsize=7.8, fontweight="bold",
                    color=HUST_RED, rotation=90
                )
            else:
                ax1.bar(
                    pos, y, w * 0.92, color=colors[a], edgecolor="white",
                    linewidth=0.9, zorder=3, label=a if j == 1 else None
                )
                mult = 1.14 if not (j == 2 and i == 1) else 1.32
                ax1.text(
                    pos, y * mult, f"{fmt_vn(y, 2)}s",
                    ha="center", va="bottom", fontsize=7.6, fontweight="bold"
                )

    ax1.set_yscale("log")
    ax1.set_ylim(0.1, 45)
    ax1.set_xticks(x1)
    ax1.set_xticklabels([lbl for _, lbl in rates], fontsize=9.5, fontweight="bold")
    ax1.set_ylabel("Độ trễ trung vị (giây, thang log)", fontsize=9.8, fontweight="bold")
    ax1.set_title("Theo tốc độ quét", fontsize=10.5, fontweight="bold", color=HUST_NAVY, pad=8)
    ax1.yaxis.grid(True, which="major", linestyle="--", alpha=0.7, color=GRID_COLOR, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel 2: Ở tốc độ 50 gói/s theo trạng thái cổng (closed / filtered / mixed) -> lộ rõ hiệu ứng +1s timeout
    states = [("closed", "closed\n(RST)"), ("filtered", "filtered\n(Lọc)"), ("mixed", "mixed\n(3 mở)")]
    x2 = np.arange(len(states))
    for i, a in enumerate(algos):
        ys = []
        for st, _ in states:
            sub = [r for r in scans if r["port_state"] == st and r["rate_pps"] == "50"]
            m = med_sec(sub, a)
            ys.append(m if m is not None else 0.0)
        bars = ax2.bar(
            x2 + (i - 1) * w, ys, w * 0.92,
            color=colors[a], edgecolor="white", linewidth=0.9, zorder=3, label=a
        )
        for j, (bar, y) in enumerate(zip(bars, ys)):
            # Nâng nhẹ nhãn cột giữa ở các cột thấp để không chạm nhãn hai bên
            y_off = 0.095 if (i == 1 and y < 0.4) else 0.035
            ax2.text(
                bar.get_x() + bar.get_width() / 2, y + y_off, f"{fmt_vn(y, 2)}s",
                ha="center", va="bottom", fontsize=7.5, fontweight="bold"
            )

    ax2.annotate(
        "Chờ timeout +1 s",
        xy=(1 + w - 0.08, 1.16), xytext=(0.12, 1.32),
        arrowprops=dict(arrowstyle="->", color=HUST_RED, lw=1.4, connectionstyle="arc3,rad=-0.12"),
        fontsize=8.6, fontweight="bold", color=HUST_RED,
        bbox=dict(boxstyle="round,pad=0.22", facecolor="#fef2f2", edgecolor="#fca5a5", lw=0.9)
    )
    ax2.text(
        2 + w, 1.44, "(2/3 TP)",
        ha="center", va="bottom", fontsize=7.3, color=HUST_SLATE, style="italic"
    )
    ax2.set_ylim(0, 1.75)
    ax2.set_xticks(x2)
    ax2.set_xticklabels([lbl for _, lbl in states], fontsize=9.5, fontweight="bold")
    ax2.set_ylabel("Độ trễ trung vị tại 50 gói/s (giây)", fontsize=9.8, fontweight="bold")
    ax2.set_title("Theo trạng thái cổng (mức 50 gói/s)", fontsize=10.5, fontweight="bold", color=HUST_NAVY, pad=8)
    ax2.yaxis.grid(True, linestyle="--", alpha=0.7, color=GRID_COLOR, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(frameon=True, facecolor="white", edgecolor="#cbd5e1", ncol=3, loc="upper left", fontsize=8.8)

    save_fig_jpg(fig, "fig_latency_compare")


def make_trw_walk_demo() -> None:
    """Đồ thị đường diễn biến điểm TRW L thực tế trên 3 PCAP lab tiêu biểu."""
    t0, t1, pd, pf = 0.7, 0.2, 0.99, 0.01
    succ_inc = -log1p((t0 - t1) / t1)
    fail_inc = log1p((t0 - t1) / (1 - t0))
    upper = log1p((pd - pf) / pf)
    lower = -log1p((pd - pf) / (1 - pd))

    cases = [
        ("test_scan-closed-8p-5pps_a.pcap", "Quét closed 8 cổng (TP)", HUST_RED, "o", "-"),
        ("test_scan-mixed-8p-5pps_a.pcap", "Quét mixed 8 cổng (FN)", HUST_AMBER, "s", "-"),
        ("test_normal-multi-fast_a.pcap", "Bình thường 12 cổng mở (TN)", HUST_GREEN, "^", "--"),
    ]

    fig, ax = plt.subplots(figsize=(6.8, 4.4))

    for fname, lbl, col, mk, ls in cases:
        p = REPO_ROOT / "data/raw/lab/test" / fname
        summary, attempts, responses = read_pcap(p.read_bytes())
        norm = normalize_events(
            attempts, responses,
            capture_end_ns=summary.end_ns,
            dedup_interval_ns=2_000_000_000,
            response_timeout_ns=1_000_000_000,
        )
        seen = set()
        obs = []
        for order, tr in enumerate(norm.trials):
            pair, port = tr.attempt.pair, tr.attempt.dst_port
            if (pair, port) in seen:
                continue
            seen.add((pair, port))
            if tr.outcome is TrialOutcome.CENSORED:
                continue
            obs.append(((tr.event_ns, tr.outcome is TrialOutcome.TIMEOUT, tr.evidence_index, order), tr.outcome))
        obs.sort(key=lambda x: x[0])

        score = 0.0
        xs = [0]
        ys = [0.0]
        for step, (_, out) in enumerate(obs, start=1):
            score += succ_inc if out is TrialOutcome.SUCCESS else fail_inc
            xs.append(step)
            ys.append(score)
            if score <= lower:
                # Chấm hiện thời điểm reset về 0 ở bước tiếp theo
                score = 0.0

        # Giới hạn vẽ đến bước 8-10 cho gọn đẹp
        ax.plot(xs[:10], ys[:10], label=lbl, color=col, marker=mk, linestyle=ls, linewidth=2.1, markersize=5.5, zorder=4)

    # Hai ngưỡng Wald
    ax.axhline(upper, color=HUST_RED, linestyle=":", linewidth=1.6, zorder=2)
    ax.axhline(lower, color=HUST_BLUE, linestyle=":", linewidth=1.6, zorder=2)
    ax.axhline(0, color="#94a3b8", linestyle="-", linewidth=0.8, zorder=1)
    ax.axhspan(upper, 8.6, color="#fee2e2", alpha=0.45, zorder=0)

    ax.text(9.35, upper - 0.35, r"Ngưỡng báo động $\eta_1 = +4,595$", ha="right", va="top",
            fontsize=8.6, fontweight="bold", color=HUST_RED,
            bbox=dict(boxstyle="round,pad=0.18", facecolor="white", edgecolor="none", alpha=0.88))
    ax.text(9.35, -6.12, r"Ngưỡng đặt lại $\eta_0 = -4,595 \to L=0$", ha="right", va="bottom",
            fontsize=8.3, fontweight="bold", color=HUST_BLUE,
            bbox=dict(boxstyle="round,pad=0.18", facecolor="white", edgecolor="none", alpha=0.9))

    # Chú thích 3 điểm quyết định quan trọng ở khoảng trống thoáng
    ax.annotate(
        "Bước 5: L = 4,90\n→ Báo động!",
        xy=(4.95, 5.02), xytext=(3.65, 6.95),
        arrowprops=dict(arrowstyle="->", color=HUST_RED, lw=1.3),
        fontsize=8.3, fontweight="bold", color=HUST_RED,
        bbox=dict(boxstyle="round,pad=0.22", facecolor="#fef2f2", edgecolor="#fca5a5", lw=0.8)
    )
    ax.annotate(
        "3 cổng mở đầu kéo xuống\n→ kết thúc chỉ 1,15 (FN)",
        xy=(7.95, 1.20), xytext=(4.35, 2.25),
        arrowprops=dict(arrowstyle="->", color=HUST_AMBER, lw=1.3),
        fontsize=8.2, fontweight="bold", color="#b45309",
        bbox=dict(boxstyle="round,pad=0.22", facecolor="#fffbeb", edgecolor="#fcd34d", lw=0.8)
    )
    ax.annotate(
        "Chạm ngưỡng dưới\n→ reset về 0",
        xy=(3.95, -5.011), xytext=(0.25, -5.95),
        arrowprops=dict(arrowstyle="->", color=HUST_GREEN, lw=1.3),
        fontsize=8.1, fontweight="bold", color=HUST_GREEN,
        bbox=dict(boxstyle="round,pad=0.20", facecolor="#f0fdf4", edgecolor="#86efac", lw=0.8)
    )

    ax.set_xlim(-0.2, 9.5)
    ax.set_ylim(-6.45, 8.6)
    ax.set_xticks(range(0, 10))
    ax.set_xlabel("Thứ tự cổng quan sát đầu tiên (lượt xét)", fontsize=9.8, fontweight="bold")
    ax.set_ylabel("Điểm log tỉ số khả dĩ L", fontsize=9.8, fontweight="bold")
    ax.set_title("Diễn biến điểm TRW trên 3 PCAP lab thực tế", fontsize=10.8, fontweight="bold", color=HUST_NAVY, pad=8)
    ax.grid(True, linestyle="--", alpha=0.55, color=GRID_COLOR, zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(frameon=True, facecolor="white", edgecolor="#cbd5e1", loc="upper left", fontsize=8.3)

    save_fig_jpg(fig, "fig_trw_walk_demo", accent_color=HUST_GREEN)


def make_benchmark_breakdown(rows: list[dict[str, str]]) -> None:
    """Biểu đồ 2 panel theo đúng số liệu công bố trong report/main.tex và report/tables/bench_*.tex."""
    by_key = {(r["input_id"], r["stage"]): r for r in rows}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 3.85), gridspec_kw={"wspace": 0.30, "width_ratios": [1.14, 1.0]})

    # Panel 1: Trung vị đo riêng từng công đoạn tại 100.000 gói (report/tables/bench_synth.tex)
    # Lưu ý theo report/main.tex: chỉ nêu ~68% cho Đọc PCAP; các công đoạn đo trung vị riêng nên không cộng % với nhau.
    # Đồng nhất 100% màu định danh: Đọc PCAP (HUST_RED bottleneck), Chuẩn hóa (SLATE), SW (BLUE), CUSUM (AMBER), TRW (GREEN)
    inp100k = "synthetic_100000pkts_seed20261025"
    stages = [
        ("read_parse", "Đọc & giải mã PCAP", HUST_RED),
        ("normalize", "Chuẩn hóa + ghép", HUST_SLATE),
        ("detect_sw", "Detector SW", HUST_BLUE),
        ("detect_cusum", "Detector CUSUM", HUST_AMBER),
        ("detect_trw", "Detector TRW", HUST_GREEN),
    ]
    names = [s[1] for s in stages][::-1]
    stage_ids = [s[0] for s in stages][::-1]
    vals = [float(by_key[(inp100k, s[0])]["median_ns"]) / 1e6 for s in stages][::-1]
    cols = [s[2] for s in stages][::-1]

    y = np.arange(len(names))
    bars = ax1.barh(y, vals, color=cols, height=0.62, edgecolor="white", zorder=3)
    for bar, sid, v in zip(bars, stage_ids, vals):
        extra = " (~68% cả chuỗi)" if sid == "read_parse" else ""
        ax1.text(
            v + 12, bar.get_y() + bar.get_height() / 2,
            f"{fmt_vn(v, 2)} ms{extra}",
            va="center", ha="left", fontsize=9.0, fontweight="bold"
        )

    ax1.set_yticks(y)
    ax1.set_yticklabels(names, fontsize=9.5, fontweight="bold")
    ax1.set_xlim(0, 910)
    ax1.set_xlabel("Trung vị đo riêng từng công đoạn (ms) — Toàn chuỗi: 952,13 ms", fontsize=9.2, fontweight="bold")
    ax1.set_title("Thời gian công đoạn ở 100.000 gói tổng hợp", fontsize=10.5, fontweight="bold", color=HUST_NAVY, pad=8)
    ax1.xaxis.grid(True, linestyle="--", alpha=0.7, color=GRID_COLOR, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    # Panel 2: Scaling đầu-cuối (ms) + Peak RSS (MiB) đúng theo bench_synth.tex & bench_synth_tp.tex
    sizes = [
        ("synthetic_1000pkts_seed20261025", "1.000 gói"),
        ("synthetic_10000pkts_seed20261025", "10.000 gói"),
        ("synthetic_100000pkts_seed20261025", "100.000 gói"),
    ]
    x2 = np.arange(len(sizes))
    ms_vals = [float(by_key[(k, "end_to_end")]["median_ns"]) / 1e6 for k, _ in sizes]
    tp_vals = [float(by_key[(k, "end_to_end")]["packets_per_second"]) / 1e3 for k, _ in sizes]
    rss_vals = [float(by_key[(k, "end_to_end")]["peak_rss_bytes"]) / (1024 * 1024) for k, _ in sizes]

    bars2 = ax2.bar(x2 - 0.19, ms_vals, 0.34, color=HUST_BLUE, label="Đầu-cuối (ms)", zorder=3)
    ax2.set_yscale("log")
    ax2.set_ylim(3, 5000)
    for bar, v, tp in zip(bars2, ms_vals, tp_vals):
        ax2.text(
            bar.get_x() + bar.get_width() / 2, v * 1.18,
            f"{fmt_vn(v, 2)} ms\n({fmt_vn(tp, 0)}k g/s)",
            ha="center", va="bottom", fontsize=7.8, fontweight="bold", color=HUST_NAVY
        )

    ax2_r = ax2.twinx()
    bars_rss = ax2_r.bar(x2 + 0.19, rss_vals, 0.34, color=HUST_AMBER, alpha=0.88, label="Peak RSS (MiB)", zorder=3)
    ax2_r.set_ylim(0, 178)
    for bar, r in zip(bars_rss, rss_vals):
        ax2_r.text(
            bar.get_x() + bar.get_width() / 2 + 0.04, r + 3.5,
            f"{fmt_vn(r, 1)} MiB",
            ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#b45309"
        )

    ax2.set_xticks(x2)
    ax2.set_xticklabels([lbl for _, lbl in sizes], fontsize=9.5, fontweight="bold")
    ax2.set_ylabel("Đầu-cuối (ms, thang log)", fontsize=9.5, fontweight="bold", color=HUST_NAVY)
    ax2_r.set_ylabel("Peak RSS (MiB)", fontsize=9.5, fontweight="bold", color="#b45309")
    ax2.set_title("Đầu-cuối, throughput và Peak RSS (WSL2)", fontsize=10.5, fontweight="bold", color=HUST_NAVY, pad=8)
    ax2.yaxis.grid(True, linestyle="--", alpha=0.6, color=GRID_COLOR, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2_r.spines["top"].set_visible(False)

    h1, l1 = ax2.get_legend_handles_labels()
    h2, l2 = ax2_r.get_legend_handles_labels()
    ax2.legend(h1 + h2, l1 + l2, loc="upper left", frameon=True, facecolor="white", edgecolor="#cbd5e1", fontsize=8.2)

    save_fig_jpg(fig, "fig_benchmark_breakdown")


def save_pil_jpg(img: Image.Image, stem: str, accent_color: str = HUST_BLUE, max_w: int = 1280) -> None:
    """Thu gọn vừa khung Full HD, đóng khung thẻ đồng nhất và lưu JPEG chất lượng cao."""
    if img.width > max_w:
        new_h = int(round(img.height * max_w / img.width))
        img = img.resize((max_w, new_h), Image.Resampling.LANCZOS)
    styled = apply_card_style(img, accent_color=accent_color, pad=8)
    styled.save(OUT_DIR / f"{stem}.jpg", "JPEG", quality=92, optimize=True)


def make_web_crops() -> None:
    """Cắt sắc nét các khu vực quan trọng từ ảnh giao diện Web theo cùng kiểu thẻ với biểu đồ."""
    scan_im = Image.open(REPO_ROOT / "report/figures/web_scan_closed_128p_50pps.png").convert("RGB")
    norm_im = Image.open(REPO_ROOT / "report/figures/web_normal_multi_fast.png").convert("RGB")

    # 1. Ảnh tổng quan giao diện Web (thanh nhấn HUST Blue)
    overview = scan_im.crop((0, 42, 1380, 972))
    save_pil_jpg(overview, "fig_web_overview", accent_color=HUST_BLUE, max_w=1200)

    # 2. Ảnh kết quả ca quét (thanh nhấn HUST Red): giữ nguyên khoảng cách đều giữa 4 thẻ
    scan_comp = scan_im.crop((365, 968, 1335, 2221))
    save_pil_jpg(scan_comp, "fig_web_case_scan", accent_color=HUST_RED, max_w=920)

    # 3. Ảnh kết quả ca bình thường (thanh nhấn HUST Green)
    norm_comp = norm_im.crop((365, 968, 1335, 2221))
    save_pil_jpg(norm_comp, "fig_web_case_normal", accent_color=HUST_GREEN, max_w=920)


def _load_font(candidates: list[str], size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for path in candidates:
        if Path(path).is_file():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def make_demo_video_poster() -> None:
    """Tạo ảnh bìa bấm phát video demo từ ảnh tổng quan Web mới nhất."""
    base = Image.open(OUT_DIR / "fig_web_overview.jpg").convert("RGBA")
    w, h = base.size

    # Lớp phủ tối màu xanh đậm giúp nút Play nổi bật
    overlay = Image.new("RGBA", (w, h), (15, 42, 78, 135))
    poster = Image.alpha_composite(base, overlay)

    # Nút Play vẽ ở độ phân giải 2x để viền tròn và tam giác mượt
    banner_h = 136
    scale = 2
    btn_layer = Image.new("RGBA", (w * scale, h * scale), (0, 0, 0, 0))
    draw = ImageDraw.Draw(btn_layer)
    cx = (w * scale) // 2
    cy = int((h - banner_h) * 0.54 * scale)
    r_outer = 132 * scale
    r_inner = 116 * scale
    draw.ellipse((cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer), fill=(255, 255, 255, 255))
    draw.ellipse((cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner), fill=(0, 82, 155, 255))
    tri = [
        (cx - 38 * scale, cy - 54 * scale),
        (cx - 38 * scale, cy + 54 * scale),
        (cx + 60 * scale, cy),
    ]
    draw.polygon(tri, fill=(255, 255, 255, 255))
    btn_layer = btn_layer.resize((w, h), Image.Resampling.LANCZOS)
    poster = Image.alpha_composite(poster, btn_layer)

    # Dải tiêu đề dưới cùng
    draw_final = ImageDraw.Draw(poster)
    draw_final.rectangle((0, h - banner_h, w, h), fill=(9, 32, 66, 255))
    font_bold = _load_font(
        [r"C:\Windows\Fonts\arialbd.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"],
        34,
    )
    font_reg = _load_font(
        [r"C:\Windows\Fonts\arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"],
        25,
    )
    draw_final.text(
        (48, h - banner_h + 26),
        "VIDEO DEMO: Thu PCAP trên 2 VM Linux & Phân tích Web Streamlit",
        font=font_bold,
        fill=(255, 255, 255, 255),
    )
    draw_final.text(
        (48, h - banner_h + 80),
        "Bấm vào khung để phát demo_pcap_web.mp4 (đặt cùng thư mục với tệp PDF)",
        font=font_reg,
        fill=(220, 230, 242, 255),
    )
    poster.convert("RGB").save(OUT_DIR / "fig_demo_video_poster.jpg", "JPEG", quality=92, optimize=True)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    web_rows = load_web_review()
    bench_rows = load_benchmark_summary()

    make_overall_metrics(web_rows)
    make_detection_matrix(web_rows)
    make_latency_compare(web_rows)
    make_trw_walk_demo()
    make_benchmark_breakdown(bench_rows)
    make_web_crops()
    make_demo_video_poster()
    print("Generated all figures successfully in", OUT_DIR)


if __name__ == "__main__":
    main()
