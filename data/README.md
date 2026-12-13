# Dữ liệu của dự án

| Nguồn gốc | Vị trí | Dùng vào việc gì |
|---|---|---|
| Tự thu trong lab, tập dev | [`raw/lab/dev/`](raw/lab/dev/) | 14 PCAP được nêu trong [manifest dev](labels/dev_manifest.json). Dùng để chọn tham số SW, CUSUM và TRW. |
| Tự thu trong lab, tập test | [`raw/lab/test/`](raw/lab/test/) | 45 PCAP được nêu trong [manifest test](labels/test_manifest.json). Dùng để đánh giá với tham số đã khóa. |
| Tự thu trong lab, kiểm tra ban đầu | `raw/lab/smoke/smoke.pcap` | Tệp kiểm tra riêng, nằm ngoài hai manifest và kết quả báo cáo. |
| Lấy từ Internet | [`raw/public/`](raw/public/) | Giữ mẫu TitaniumOrca 29 cổng cho kiểm thử hiển thị. [SOURCES.md](raw/public/SOURCES.md) ghi xuất xứ và danh mục tải thử trước đây. |
| Tự dựng để kiểm thử | [`fixtures/`](fixtures/) và [`tests/golden/`](../tests/golden/) | `fixtures/` giữ dữ liệu và kết quả tính tay của thuật toán. `tests/golden/` giữ PCAP tổng hợp và kết quả tham chiếu. |

[`labels/`](labels/) giữ nhãn, báo cáo thu thập và [bộ tham số đã khóa](labels/frozen_params.json). `raw/lab/sessions/` giữ nhật ký và thông tin từng phiên làm căn cứ cho nhãn. Đường dẫn PCAP `dev/...` và `test/...` trong manifest được tính từ `data/raw/lab/`.

Các PCAP trong `raw/` được lưu cục bộ. Khi sao chép repo sang máy khác, đặt chúng vào đúng đường dẫn trong manifest rồi kiểm tra SHA-256. [Quy trình đánh giá và lý do chọn tham số](../docs/BENCHMARK.md).

[`results/`](results/) giữ bảng [đánh giá 45 PCAP qua Web](results/web_review_45.csv), bảng chọn tham số trên dev, kết quả đánh giá cuối và số đo WSL2 dùng trong báo cáo. Các thư mục lịch sử giữ nguyên metadata của lúc chạy.
