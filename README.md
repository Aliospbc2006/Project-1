# HUST Project I — Port Scan Lab

Nguyễn Cảnh Châu Tuấn (MSSV 202416634), môn Project 1 (IT3150), Đại học Bách khoa Hà Nội.
Hệ thống **phân tích PCAP ngoại tuyến** để phát hiện **quét cổng dọc bằng TCP SYN** (một máy nguồn thăm dò nhiều cổng của một máy đích) và so sánh ba thuật toán: **SW** (cửa sổ trượt), **CUSUM** (tổng tích lũy) và **TRW**(kiểm định tuần tự, biến thể quét dọc). Không dùng Machine Learning, không bắt gói trực tiếp.
Giao diện duy nhất là ứng dụng Web Streamlit chạy cục bộ

## Thành phần

| Thư mục / tệp      | Nội dung                                                                                                                                                                                                                                                                                                                 |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/portscan_lab/` | Lõi: `pcap.py` (đọc PCAP cổ điển), `normalize.py` (loại SYN lặp, ghép phản hồi), `detectors.py` (SW/CUSUM/TRW), `analysis.py` (chạy cả chuỗi + metadata truy nguyên), `evaluate.py` (chỉ số theo nhãn), `export.py` (JSON/CSV), `web_app.py` (giao diện Web)                             |
| `tests/`            | Bộ kiểm thử pytest (PCAP và oracle tổng hợp, kiểm tra vàng, kiểm tra công cụ thực nghiệm)                                                                                                                                                                                                                    |
| `experiments/`      | Công cụ thực nghiệm: `lab/*.sh` (chạy trong VM Kali), `lab_drive.py`, `lab_collect.py`, `lab_manifest.py`, `param_search.py` (khóa tham số trên tập dev), `final_experiment.py` (đánh giá cuối), `benchmark.py`, `benchmark_final.py`; kết quả đã chạy nằm ở `experiments/results/` |
| `data/labels/`      | Manifest nhãn (dev, test), báo cáo thu dữ liệu, tham số đã khóa `frozen_params.json`                                                                                                                                                                                                                           |
| `data/raw/lab/`     | Khai báo phạm vi lab, nhật ký điều phối và metadata từng phiên (`sessions/`); **tệp PCAP không nằm trong Git**                                                                                                                                                                                       |
| `data/fixtures/`    | Oracle tính tay cho các thuật toán                                                                                                                                                                                                                                                                                    |
| `report/`           | Báo cáo LaTeX của môn học (`main.tex`, `figures/`, `tables/`)                                                                                                                                                                                                                                                  |
| `docs/`             | Tài liệu cục bộ (không nằm trong Git): xem mục [Tài liệu](#tài-liệu)                                                                                                                                                                                                                                            |

## Kết quả chính (tập test, 45 run)

Đã thu và đóng gói 14 run dev và 45 run test (27 quét + 18 bình thường) trong lab hai máy ảo
`192.168.56.10` → `192.168.56.20` trên mạng host-only. Tham số được khóa trên tập dev (commit mã nguồn `3c29386`,
cây làm việc sạch), rồi đánh giá cuối chạy đúng một lần trên tập test (`experiments/results/final/20261111T152934Z`):

| Thuật toán                                      | Recall | FPR   | Precision | F1    |
| ------------------------------------------------- | ------ | ----- | --------- | ----- |
| SW (K=4, W=10 s)                                  | 1,000  | 0,333 | 0,818     | 0,900 |
| CUSUM (bin 1 s, κ=1, ngưỡng 4)                 | 0,667  | 0,167 | 0,857     | 0,750 |
| TRW (θ 0,7/0,2, P_D 0,99, P_F 0,01, timeout 1 s) | 0,889  | 0,000 | 1,000     | 0,941 |

**Điều kiện khi đọc kết quả:** chỉ áp dụng cho bộ test nhỏ của một lab duy nhất (mỗi ô lưới quét chỉ một run);
hai kịch bản `normal-multi-*` được thêm từ phân tích ngưỡng chứ không từ việc chạy detector trên dữ liệu lab;
TRW về cấu trúc không thể báo nhầm trên chuỗi toàn kết nối thành công nên ưu thế FPR của TRW một phần do thiết kế
bài kiểm tra. Nhãn lấy từ kịch bản và nhật ký phiên, không lấy từ đầu ra detector.

**Benchmark cuối** (`experiments/results/benchmark_final/20261111T162301Z`) chạy trên WSL2 Ubuntu 24.04: Linux thật
nhưng ảo hóa Hyper-V và dùng chung CPU với máy chủ Windows, nên chỉ có giá trị cho môi trường đó. Số liệu đánh giá
độ chính xác chạy trên Windows/Python 3.12.14.

## Tái lập và dữ liệu

- Tệp PCAP lab thật (`data/raw/lab/**/*.pcap`) và PCAP công khai (`data/raw/public/`) bị `.gitignore` loại khỏi Git vì
  dung lượng và quyền sử dụng. Repo giữ manifest, mã băm sha256, metadata phiên và toàn bộ kết quả đã chạy, nên có thể
  kiểm tra toàn vẹn nhưng **không chạy lại đánh giá cuối nếu thiếu các tệp PCAP**. Bản sao lưu PCAP do tác giả giữ riêng.
- Các PCAP dùng trong test là **tổng hợp**, không phải PCAP lab.
- `AGENTS.md` và thư mục `docs/` là tài liệu cục bộ của tác giả, được `.gitignore` loại khỏi Git.

## Yêu cầu

- Python 3.12.x (dự án giới hạn `>=3.12,<3.13`)
- [uv](https://docs.astral.sh/uv/)
- Kết nối mạng lần đầu để tải Python/dependencies, hoặc cache đã có sẵn

`uv.lock` khóa các dependency đã phân giải. `.python/`, `.venv/` và cache được giữ trong workspace, không sửa Python toàn hệ thống.

## Windows PowerShell

Từ thư mục gốc dự án:

```powershell
$env:UV_PYTHON_INSTALL_DIR = "$PWD\.python"
$env:UV_CACHE_DIR = "$PWD\.cache\uv"
$taskPythonVersion = (Get-Content -LiteralPath .python-version -Raw).Trim()
uv python install $taskPythonVersion --no-bin --no-registry
uv sync --locked --all-extras --dev
uv sync --locked --offline --all-extras --dev
uv run --locked --offline --all-extras --dev python -c "import portscan_lab; print(portscan_lab.__version__)"
uv run --locked --offline --all-extras --dev pytest
```

`--no-bin` và `--no-registry` giữ lệnh cài interpreter khỏi tạo shim trong user bin hoặc đăng ký interpreter trong Windows Registry.
Các biến môi trường chỉ có hiệu lực trong cửa sổ PowerShell hiện tại. Có thể dùng `uv sync --locked --dev` để cài phần lõi và
công cụ phát triển mà không cần extras cho web, plots hoặc benchmark. Nếu pytest báo `PermissionError` ở bước `tmp_path`,
thêm `--basetemp=<thư mục có quyền ghi>`.

Kiểm thử: **1168 test đạt, 2 bỏ qua** (Windows, Python 3.12.14; hai test bị bỏ qua cần quyền tạo symlink).

## Linux

```sh
export UV_PYTHON_INSTALL_DIR="$PWD/.python"
export UV_CACHE_DIR="$PWD/.cache/uv"
task_python_version="$(cat .python-version)"
uv python install "$task_python_version" --no-bin
uv sync --locked --all-extras --dev
uv sync --locked --offline --all-extras --dev
uv run --locked --offline --all-extras --dev python -c 'import portscan_lab; print(portscan_lab.__version__)'
uv run --locked --offline --all-extras --dev pytest
```

Trên Linux, chuỗi dựng môi trường (`uv sync`) và benchmark cuối đã được chạy thật trong WSL2 Ubuntu 24.04; **toàn bộ suite pytest
chỉ được chạy đầy đủ trên Windows** (log kiểm tra phụ trên Linux không nằm trong repo nên không được tính ở đây).
Dùng `uv lock --check` để kiểm tra lockfile khớp với cấu hình.

## Chạy giao diện Web (cục bộ)

Giao diện Streamlit chạy chỉ trên máy này (`127.0.0.1`); tệp PCAP tải lên chỉ nằm trong bộ nhớ. Từ thư mục gốc dự án:

```sh
uv run --locked --extra web streamlit run src/portscan_lab/web_app.py --server.address 127.0.0.1 --server.port 8765 --server.headless true --browser.gatherUsageStats false
```

Rồi mở `http://127.0.0.1:8765`. Tệp `.streamlit/config.toml` đã đặt sẵn các giá trị trên khi chạy từ thư mục gốc,
nhưng lệnh vẫn nên giữ các cờ tường minh. Chữ có sẵn của ô tải tệp ("Drag and drop", "Browse files") là tiếng Anh do
Streamlit; phần còn lại là tiếng Việt. Giao diện đã được chạy và chụp ảnh trên trình duyệt thật (11/11/2026, hai ảnh trong `report/figures/`).

**Lưu ý:** giá trị mặc định ở thanh bên là tham số minh họa, **không phải** tham số đã khóa; muốn tái hiện kết quả cuối
cần nhập tay các giá trị trong `data/labels/frozen_params.json`. Tab "Kết quả benchmark đã lưu" đọc
`experiments/results/benchmark/`, không phải `benchmark_final/`; thư mục đó chưa có trong repo nên trên bản clone tab này
hiện "Chưa có kết quả benchmark đã lưu" (không phải lỗi). Kết quả benchmark cuối nằm ở `experiments/results/benchmark_final/`.

## Báo cáo LaTeX

`report/main.tex` dựa trên mẫu của giảng viên; cần biên dịch bằng XeLaTeX hoặc LuaLaTeX (fontspec + TeX Gyre Termes), ví dụ
upload thư mục `report/` lên Overleaf với Compiler = XeLaTeX. Các bảng trong `report/tables/` được sinh từ CSV trong
`experiments/results/` bằng một script tạm (không nằm trong repo) và đã đối chiếu số liệu với CSV; không sửa tay.
Trạng thái: bản nháp, chưa biên dịch và chưa kiểm tra giới hạn 20 trang.

## Tài liệu

Thư mục `docs/` (cục bộ, không nằm trong Git) gồm ba tài liệu:

| Tài liệu                   | Nội dung                                                                                                                    |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `docs/PROJECT_OVERVIEW.md` | Tổng quan: bài toán, phạm vi, thiết kế, ba thuật toán, dữ liệu lab, quy trình thực nghiệm, kết quả, hạn chế |
| `docs/TOM_TAT_DU_AN.md`    | Bản tóm tắt ngắn của dự án và kết quả chính                                                                       |
| `docs/CODE_GUIDE.md`       | Hướng dẫn đọc mã cho người mới: từ byte PCAP đến JSON kết quả, kèm ví dụ trace thật                        |

Quy ước trong mã: comment và docstring bằng tiếng Việt; mọi chữ hiển thị trong Web bằng tiếng Việt; không có CLI.
