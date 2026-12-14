# Slide thuyết trình Project 1 (IT3150) — Mẫu HUST Beamer

Thư mục này chứa bộ slide LaTeX Beamer hoàn chỉnh (tự chứa 100%, sẵn sàng nén ZIP tải lên Overleaf hoặc biên dịch cục bộ bằng XeLaTeX).

## Thành phần

- `slide_project1.tex`: Mã nguồn chính của bộ slide (22 trang, tỷ lệ 16:9, chủ đề HUST Blue).
- `beamerthemeHUST.sty` và `images/`: Mẫu Beamer HUST gốc sao chép từ `docs/Format_beamer_latex_Hust/`.
- `figures/`: Các biểu đồ độ phân giải cao (300 DPI) và ảnh giao diện Web cắt sắc nét, sinh trực tiếp từ dữ liệu thực nghiệm trong `data/`.
- `generate_figures.py`: Script Python tái tạo lại toàn bộ hình trong `figures/` từ `data/results/web_review_45.csv`, `data/results/benchmark_final/20261111T162301Z/summary.csv`, các PCAP lab và ảnh chụp Web trong `report/figures/`.

## Cách biên dịch

### Trên Overleaf (khuyến nghị)
1. Nén toàn bộ thư mục `report/slides/` (hoặc tải trực tiếp `report/slides_overleaf.zip`) lên Overleaf (`New Project -> Upload Project`).
2. Vào **Menu -> Compiler -> chọn `pdfLaTeX`** (biên dịch nhanh chỉ ~2–3 giây trên Overleaf Free; cũng hỗ trợ `XeLaTeX` nếu cần).
3. Chọn **Main document** là `slide_project1.tex` rồi bấm **Recompile**.

### Biên dịch cục bộ (TeX Live / MiKTeX)
```bash
cd report/slides
xelatex slide_project1.tex
xelatex slide_project1.tex
```
(Chạy 2 lần để cập nhật mục lục và vị trí khung nền TikZ `remember picture`.)

## Tái tạo biểu đồ (nếu cập nhật số liệu)
```powershell
.\.venv\Scripts\python.exe report\slides\generate_figures.py
```
