# HUST Project I — Port Scan Lab

Đây là dự án cá nhân phân tích PCAP ngoại tuyến cho bài toán TCP SYN vertical scan, sử dụng SW, CUSUM và biến thể TRW dọc, không dùng Machine Learning. P01–P08 đã qua review kỹ thuật (mã do GPT-6 Luna viết, GPT-6.1 Sol review): đọc PCAP classic, chuẩn hóa và ghép phản hồi, ba detector SW/CUSUM/TRW dọc, xuất JSON/CSV. Kiểm tra dùng PCAP và oracle tổng hợp: 186 test toàn bộ đạt trên Windows/Python 3.12.14 (theo PROJECT_PLAN; điều phối viên chạy lại ngày 21/10/2026 và cũng thấy 186 passed khi dùng `--basetemp` có quyền ghi). P08.5 thêm `analyze_pcap` (chạy một PCAP qua cả chuỗi và tạo metadata truy nguyên; Sonnet viết, Opus review PASS). P08.6 rút gọn mã nguồn (bỏ Scapy, đầu vào là `bytes`, 1863 → 898 dòng) mà giữ nguyên thuật toán và định dạng xuất; Sonnet viết, Opus review PASS sau 5 vòng, hiện còn 100 test đạt (số test cũ 186/246 không còn áp dụng). Chưa có dữ liệu lab, metrics, benchmark hay ứng dụng Web. Nếu pytest báo `PermissionError` ở bước `tmp_path`, thêm `--basetemp=<thư mục có quyền ghi>`. Sản phẩm chỉ có giao diện Web Streamlit; không xây CLI. Test hiện tại không phải PCAP lab hay kết quả thực nghiệm. Comment/docstring trong mã và chữ hiển thị trong Web/TUI dùng tiếng Việt.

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
