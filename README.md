# HUST Project I — Port Scan Lab

Đây là dự án cá nhân phân tích PCAP ngoại tuyến cho bài toán TCP SYN vertical scan, sử dụng SW, CUSUM và biến thể TRW dọc, không dùng Machine Learning. P01–P08 đã qua review kỹ thuật (mã do GPT-6 Luna viết, GPT-6.1 Sol review): đọc PCAP classic, chuẩn hóa và ghép phản hồi, ba detector SW/CUSUM/TRW dọc, xuất JSON/CSV. Kiểm tra dùng PCAP và oracle tổng hợp: 186 test toàn bộ đạt trên Windows/Python 3.12.14 (theo PROJECT_PLAN; điều phối viên chạy lại ngày 21/10/2026 và cũng thấy 186 passed khi dùng `--basetemp` có quyền ghi). P08.5 thêm `analyze_pcap` (chạy một PCAP qua cả chuỗi và tạo metadata truy nguyên; Sonnet viết, Opus review PASS). P08.6 rút gọn mã nguồn (bỏ Scapy, đầu vào là `bytes`, 1863 → 898 dòng) mà giữ nguyên thuật toán và định dạng xuất; Sonnet viết, Opus review PASS sau 5 vòng, hiện còn 100 test đạt (số test cũ 186/246 không còn áp dụng). Từ đó đã thêm `evaluate.py` (metrics, P10), `experiments/benchmark.py` (P11), `web_app.py` (giao diện Web, P13), công cụ thu dữ liệu lab (`experiments/lab/*.sh` chạy trong Kali và `experiments/lab_collect.py` đóng gói nhãn, P09), `experiments/param_search.py` (tìm và khóa tham số trên tập dev, P14) và `experiments/final_experiment.py` (thực nghiệm cuối, P15); `experiments/lab_drive.py` (điều phối thu 45 run test qua ssh) và `experiments/benchmark_final.py` (benchmark cuối với tham số đã khóa); toàn suite hiện 1163 test đạt, 2 bỏ qua (Windows, 11/11/2026). Đã thu và đóng gói 14 run dev và 45 run test lab (192.168.56.10 → 192.168.56.20 trên mạng host-only), khóa tham số trên tập dev (tag Git `p14-freeze`), rồi chạy đánh giá cuối đúng một lần trên tập test (`experiments/results/final/20261111T152934Z`; trên bộ test này F1 là SW 0,900, CUSUM 0,750, TRW 0,941). Kết quả chỉ áp dụng cho bộ test nhỏ này của một lab duy nhất; hai kịch bản `normal-multi-*` được thêm từ phân tích ngưỡng chứ không từ chạy detector trên dữ liệu lab, và TRW về cấu trúc không báo nhầm trên chuỗi toàn kết nối thành công, nên ưu thế FPR của TRW một phần do thiết kế bài test. Benchmark cuối chạy trên WSL2 Ubuntu 24.04 (Linux thật nhưng ảo hóa Hyper-V trên Windows, CPU dùng chung với host) tại `experiments/results/benchmark_final/20261111T162301Z`. Nghiệm thu của chủ dự án với P14/P15/P11 vẫn pending. Nếu pytest báo `PermissionError` ở bước `tmp_path`, thêm `--basetemp=<thư mục có quyền ghi>`. Sản phẩm chỉ có giao diện Web Streamlit; không xây CLI. PCAP dùng trong test là tổng hợp, không phải PCAP lab; PCAP lab thật nằm ở `data/raw/lab/` và không được đưa vào Git (xem `.gitignore`), nên cần sao lưu riêng. Comment/docstring trong mã và chữ hiển thị trong Web/TUI dùng tiếng Việt.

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

`--no-bin` và `--no-registry` giữ lệnh cài interpreter khỏi tạo shim trong user bin hoặc đăng ký interpreter trong Windows Registry. Các biến môi trường chỉ có hiệu lực trong cửa sổ PowerShell hiện tại. Có thể dùng `uv sync --locked --dev` để cài phần lõi và công cụ phát triển mà không cần extras cho web, plots hoặc benchmark.

## Chạy giao diện Web (cục bộ)

Giao diện Streamlit là giao diện duy nhất của dự án; chỉ chạy trên máy này (`127.0.0.1`), tệp PCAP tải lên chỉ nằm trong bộ nhớ. Từ thư mục gốc dự án:

```sh
uv run --locked --extra web streamlit run src/portscan_lab/web_app.py --server.address 127.0.0.1 --server.port 8765 --server.headless true --browser.gatherUsageStats false
```

Rồi mở `http://127.0.0.1:8765`. Tệp `.streamlit/config.toml` đã đặt sẵn các giá trị trên khi chạy từ thư mục gốc, nhưng lệnh vẫn nên giữ các cờ tường minh. Chữ có sẵn của ô tải tệp ("Drag and drop", "Browse files") là tiếng Anh do Streamlit; phần còn lại là tiếng Việt. Web chưa được thử trên trình duyệt thật; chủ dự án tự kiểm tra trước khi dùng để demo.

## Linux

Từ thư mục gốc dự án:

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

Các lệnh trên được hướng dẫn cho Windows PowerShell và Linux; trong phase này chỉ Windows đã được chạy thực tế. Kiểm tra offline xác nhận lockfile và các gói đã cache có thể được dùng mà không truy cập mạng; lần cài mới đầu tiên cần mạng hoặc cache phù hợp. Smoke test chỉ xác nhận package/import trên máy đang chạy, không phải benchmark Linux, kết quả detector, hay bằng chứng dữ liệu lab. Dùng `uv lock --check` để kiểm tra lockfile khớp với cấu hình.
