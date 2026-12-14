# Đánh giá thuật toán theo từng PCAP

Dùng chương trình trong `src/portscan_lab`. Mỗi lượt phân tích một tệp đã thu, lấy kết quả của SW, CUSUM và TRW rồi đối chiếu với nhãn lab. Cách này cho biết thuật toán phát hiện được gì trong từng tình huống. Độ phức tạp được giải thích riêng theo số sự kiện và cách code xử lý chúng.

## Cách làm với một tệp

1. Chọn một PCAP trong `data/raw/lab/test/` và tìm phiên tương ứng trong [manifest test](../data/labels/test_manifest.json). Manifest cho biết cặp IP, nhãn `normal` hoặc `scan`, khoảng gán nhãn và mốc bắt đầu quét nếu có.
2. Mở tab **Phân tích PCAP** trên ứng dụng hiện có [theo README](../README.md#chạy-giao-diện-web-cục-bộ). Tải tệp, bật cả ba thuật toán và nhập [tham số đã khóa](../data/labels/frozen_params.json) theo bảng dưới. Web gọi [`analyze_pcap()`](../src/portscan_lab/analysis.py#L41), đọc PCAP và chuẩn hóa một lần rồi dùng kết quả đó cho cả ba thuật toán.
3. Ghi một dòng cho tệp, gồm số gói, số SYN sau lọc lặp, cặp IP có nhãn và kết quả mỗi thuật toán. Trong JSON tải xuống, đọc `parse_summary.packet_count`, `normalization.attempt_count`, `results[].max_score` và `results[].first_alert`. Đối chiếu thời điểm `first_timestamp_ns` của cảnh báo đầu tiên với `[start_ns, end_ns)` của manifest.
4. Ca quét báo trong khoảng nhãn là **TP**, bỏ sót là **FN**. Ca bình thường báo trong khoảng là **FP**, còn lại là **TN**. Với TP có mốc bắt đầu quét hợp lệ, lấy giờ cảnh báo trừ giờ bắt đầu quét để tính độ trễ trong PCAP.

| Thuật toán | Tham số nhập trên Web |
|---|---|
| SW | Ngưỡng 4, cửa sổ 10 giây |
| CUSUM | Ngưỡng 4, khoảng 1 giây, κ = 1 |
| TRW | Xác suất thành công bình thường 0,7 và khi quét 0,2. P_D = 0,99, P_F = 0,01, chờ phản hồi 1 giây. |

Lõi dùng cửa sổ lọc SYN lặp 2 giây. Dùng cùng tham số cho mọi tệp test. Với trường thời gian ns dài, đọc chuỗi số trong JSON gốc hoặc xử lý bằng số nguyên Python để giữ chính xác khi tính độ trễ.

## Vì sao chọn các tham số này?

Dự án thử **37 cấu hình trên 14 PCAP dev** gồm 8 ca quét và 6 ca bình thường. Mỗi thuật toán chọn cấu hình có **F1 cao nhất**. Nếu hòa, chọn **FPR thấp nhất**. Nếu vẫn hòa, lấy cấu hình **xuất hiện trước trong lưới**. Kết quả được khóa trước khi đánh giá 45 PCAP test. Bạn có thể tìm từng ứng viên theo `candidate_index` trong [bảng kết quả trên dev](../data/results/param_search/20261103T021521Z/grid_results.csv) và đối chiếu mục `selection` trong [tệp tham số đã khóa](../data/labels/frozen_params.json).

| Thuật toán | Các giá trị đã thử | Cấu hình được khóa và bằng chứng trên dev |
|---|---|---|
| SW | Ngưỡng 4, 8, 16, 32 cổng kết hợp cửa sổ 5, 10, 30 giây. | **Ứng viên 1, K=4, W=10 giây.** Phát hiện 8/8 ca quét và báo nhầm 2/6 ca bình thường. F1=0,889 và FPR=33,3%. Ba ứng viên `(4, 10 s)`, `(4, 30 s)`, `(8, 30 s)` hòa cả hai chỉ số. Ứng viên 1 đứng trước. |
| CUSUM | Bin cố định 1 giây. Thử κ bằng 0,5, 1, 2 và ngưỡng bằng 4, 8, 16. | **Ứng viên 15, bin 1 giây, κ=1, ngưỡng 4.** Phát hiện 6/8 và báo nhầm 1/6, cho F1=0,800, cao nhất trong lưới. Với κ=0,5 và cùng ngưỡng, vẫn phát hiện 6/8 nhưng báo nhầm 2/6. Với κ=2 và cùng ngưỡng, chỉ phát hiện 5/8. |
| TRW | Xác suất thành công giả định của máy bình thường là 0,7 hoặc 0,8, của máy quét là 0,2 hoặc 0,3. P_D cố định 0,99. Thử P_F bằng 0,01 hoặc 0,001 và hạn chờ 1 hoặc 3 giây. | **Ứng viên 21, θ bình thường=0,7, θ quét=0,2, P_D=0,99, P_F=0,01, chờ 1 giây.** Phát hiện 7/8, báo nhầm 0/6 và F1=0,933. Có 14 ứng viên hòa cả F1 và FPR, gồm ứng viên 22 với cùng tham số nhưng chờ 3 giây. Ứng viên 21 đứng trước. |

- **SW.** Với ngưỡng 4, mở cửa sổ từ 5 lên 10 giây giúp gom đủ bốn cổng của các lượt quét chậm hơn. Trên dev, lựa chọn 5 giây chỉ phát hiện 6/8, trong khi 10 giây phát hiện 8/8.
- **CUSUM.** Bin 1 giây dùng để nhóm lần thử, κ=1 trừ một điểm mỗi bin và ngưỡng 4 là mức điểm để báo. Khi mỗi bin chỉ có tối đa một cổng mới, điểm không tăng từ 0. Điều này giải thích kết quả trên 9 ca quét ở 0,5 gói/giây trong tập test. Độ rộng bin 1 giây được cố định trong lần thử nên bảng chưa so sánh nó với các độ rộng khác.
- **TRW.** Hai giá trị θ biểu diễn giả định rằng nguồn bình thường kết nối thành công thường xuyên hơn nguồn quét. P_D và P_F là tham số đặt ngưỡng của mô hình. Với bộ đã khóa, ngưỡng trên là ln(0,99/0,01) ≈ 4,60. Mỗi lần thử thất bại hoặc hết hạn cộng khoảng 0,98 điểm, còn thành công trừ khoảng 1,25. Ví dụ, năm lần thất bại liên tiếp từ điểm 0 vừa đủ vượt ngưỡng. Hạn chờ 1 giây quyết định lúc SYN không có phản hồi được ghi nhận là `TIMEOUT` nếu PCAP kéo dài đủ lâu. P_D=0,99 và P_F=0,01 không phải tỷ lệ thực đo trên tập test.

Khoảng lọc SYN lặp 2 giây được giữ cố định cho cả ba thuật toán. Khi hai ứng viên hòa cả F1 và FPR, thứ tự trong lưới quyết định lựa chọn. Kết luận dựa trên những cấu hình đã thử trên 14 phiên dev.

## Kết quả chạy lại bằng lõi

Đã tải từng tệp trong **45 PCAP lab** lên Streamlit và bấm **Chạy phân tích** bằng AppTest. Đây là thao tác trên giao diện của repo được chạy tự động. Mỗi lần dùng đúng tham số khóa và đối chiếu SHA-256 của PCAP. Kết quả và điểm lấy từ nội dung JSON mà Web chuẩn bị cho nút tải xuống. Nhãn và cửa sổ đánh giá lấy từ manifest. **135 kết quả** khớp với bản đánh giá cũ về phân loại, thời điểm báo được tính và độ trễ. [Bảng ghi một dòng cho mỗi PCAP](../data/results/web_review_45.csv) · [Kết quả lịch sử](../data/results/final/20261111T152934Z/units.csv).

### 1. Tổng quan trên 45 phiên

| Thuật toán | TP / FN | FP / TN | Recall | FPR | Precision | F1 | Độ trễ trung vị (nhỏ nhất–lớn nhất) |
|---|---:|---:|---:|---:|---:|---:|---|
| SW | 27 / 0 | 6 / 12 | **100,0%** | 33,3% | 81,8% | 0,900 | **773,4 ms** (141,2 ms–12,14 s) |
| CUSUM | 18 / 9 | 3 / 15 | 66,7% | 16,7% | 85,7% | 0,750 | **566,0 ms** (164,2 ms–1,34 s) |
| TRW | 24 / 3 | 0 / 18 | 88,9% | **0,0%** | **100,0%** | **0,941** | **2.314,4 ms** (188,3 ms–35,23 s) |

Trong Excel hoặc bảng tính khác, dùng `COUNTIF` trên từng cột `*_outcome` để đếm TP, FN, FP và TN. Sau đó tính Recall = TP/(TP+FN), FPR = FP/(FP+TN), Precision = TP/(TP+FP), F1 = 2TP/(2TP+FP+FN). Với độ trễ, lấy các giá trị `*_latency_ns` của ca TP và đổi sang ms hoặc s. Ví dụ, chia nano giây cho 1.000.000 để ra ms, rồi dùng `MEDIAN` trên những giá trị đã chọn. Ô trống khi bỏ sót được bỏ khỏi phép tính.

SW phát hiện đủ 27 ca quét và báo nhầm nhiều nhất. TRW có F1 cao nhất trên tập này và không có báo nhầm trong 18 ca bình thường. CUSUM có trung vị thấp nhất trong bảng vì trung vị của nó chỉ tính trên 18 ca ở 5 và 50 gói/giây. Muốn so thuật toán nào báo trước, hãy so trên cùng tệp hoặc cùng tập tệp mà cả hai đều phát hiện.

### 2. Báo nhầm trên 18 phiên bình thường

| Nhóm phiên bình thường | SW | CUSUM | TRW |
|---|---:|---:|---:|
| `normal-multi-fast` (truy cập nhiều cổng nhanh) | 3/3 | 3/3 | 0/3 |
| `normal-multi-slow` (truy cập nhiều cổng chậm) | 3/3 | 0/3 | 0/3 |
| Các kịch bản bình thường còn lại | 0/12 | 0/12 | 0/12 |
| **Tổng số ca báo nhầm** | **6/18** | **3/18** | **0/18** |

- **SW** đếm số cổng khác nhau trong cửa sổ 10 giây. Điểm cao nhất là 12 ở nhóm nhanh và 10 ở nhóm chậm, đều vượt ngưỡng 4.
- **CUSUM** đạt điểm 11 ở nhóm nhanh. Ở nhóm chậm, số cổng mới trong từng bin không vượt κ = 1, nên điểm cao nhất bằng 0.
- **TRW** có điểm cao nhất bằng 0 ở cả sáu phiên. Khi kiểm tra thêm PCAP gốc, cả 12 lượt thử đầu theo cổng trong mỗi phiên đều có SYN-ACK hợp lệ. Các lượt thành công kéo điểm TRW xuống.

### 3. Theo tốc độ quét

Mỗi ô ghi **số ca phát hiện / số ca quét** của nhóm, kèm trung vị độ trễ trên các ca phát hiện.

| Tốc độ | SW | CUSUM | TRW |
|---|---:|---:|---:|
| 0,5 gói/giây | 9/9 (6,23 s) | 0/9 (không có độ trễ) | 8/9 (17,13 s) |
| 5 gói/giây | 9/9 (773 ms) | 9/9 (972 ms) | 8/9 (2,31 s) |
| 50 gói/giây | 9/9 (208 ms) | 9/9 (229 ms) | 8/9 (1,21 s) |

CUSUM bỏ sót cả 9 ca ở 0,5 gói/giây và có `max_score = 0` trong cả nhóm. Với bin 1 giây, khi có tối đa một cổng mới trong bin, sau khi trừ κ = 1 thì điểm không tăng. Với 5 và 50 gói/giây, SW và CUSUM đều phát hiện đủ 9 ca ở mỗi tốc độ.

### 4. Theo trạng thái và số cổng đích

| Trạng thái cổng | SW | CUSUM | TRW |
|---|---:|---:|---:|
| `closed` (cổng đóng, trả RST-ACK) | 9/9 (773 ms) | 6/9 (557 ms) | 9/9 (972 ms) |
| `filtered` (cổng lọc, không có phản hồi) | 9/9 (1,32 s) | 6/9 (793 ms) | 9/9 (2,32 s) |
| `mixed` (cổng mở xen cổng đóng hoặc lọc) | 9/9 (712 ms) | 6/9 (562 ms) | 6/9 (3,20 s) |

| Số cổng đích trong kịch bản | SW | CUSUM | TRW |
|---|---:|---:|---:|
| 8 cổng | 9/9 (773 ms) | 6/9 (569 ms) | 6/9 (1,76 s) |
| 32 cổng | 9/9 (777 ms) | 6/9 (581 ms) | 9/9 (2,34 s) |
| 128 cổng | 9/9 (691 ms) | 6/9 (566 ms) | 9/9 (2,31 s) |

- **Cổng lọc.** TRW đợi đến hạn 1 giây để tính một lượt im lặng là TIMEOUT. Ở 50 gói/giây, cùng số cổng đích, độ trễ TRW của các ca `filtered` cao hơn các ca `closed` khoảng 0,98–1,02 s. Đây là chênh lệch quan sát được ở ba cặp ca so sánh đó.
- **Quét 8 cổng hỗn hợp.** Cả ba ca TRW bỏ sót thuộc nhóm này. Khi đối chiếu PCAP gốc, TRW nhận ba lượt thành công trước, sau đó mới có ba lượt thất bại và hai lượt hết hạn trên các cổng khác. Điểm cao nhất ở cả ba ca chỉ khoảng 1,15, dưới ngưỡng 4,60.
- **Cỡ mẫu.** Mỗi tổ hợp tốc độ, trạng thái và số cổng chỉ có một phiên. Các số trên phản ánh 45 phiên với bộ tham số đã khóa.

Đọc vài dòng cụ thể trong CSV trước khi nhìn tỷ lệ tổng:

- **Quét nhanh 128 cổng đóng** (`test_scan-closed-128p-50pps_a`). Tệp có 264 gói, 128 lần thử, cả 128 đều gặp phản hồi từ chối. Cả ba phát hiện. Độ trễ từ mốc bắt đầu quét là **236,3 ms với SW** và khoảng **256,2 ms với CUSUM và TRW**.
- **Quét chậm 32 cổng lọc** (`test_scan-filtered-32p-0.5pps_a`). Tệp có 64 lượt timeout nhưng chỉ có 32 cặp nguồn–đích–cổng khác nhau. TRW xét lần thử đầu của mỗi cổng. SW báo sau khoảng 12,13 s và TRW sau 17,13 s. CUSUM giữ điểm 0 vì số cổng mới trong từng khoảng một giây không vượt κ = 1.
- **Quét 8 cổng hỗn hợp** (`test_scan-mixed-8p-5pps_a`). SW và CUSUM báo đúng. Điểm TRW cao nhất chỉ khoảng 1,15, dưới ngưỡng khoảng 4,60. Khi xét cả tập test, ba ca TRW bỏ sót đều thuộc nhóm quét 8 cổng hỗn hợp.
- **Lưu lượng bình thường chạm 12 cổng nhanh** (`test_normal-multi-fast_a`). Cả 12 lần thử thành công. SW lên điểm 12 và CUSUM lên 11, dẫn tới báo nhầm. Điểm cao nhất của TRW là 0 nên không báo.
- **Lưu lượng bình thường nhiều gói** (`test_normal-burst_c`). Có 2.086 gói và 200 lần thử, nhưng chỉ chạm 2 cổng. SW đạt điểm 2, CUSUM đạt 1 và cả ba đều không báo. Đặt cạnh tệp quét nhanh 264 gói để thấy các thuật toán nhận biết hành vi từ cấu trúc của lần thử và phản hồi.

Nhận xét giới hạn trong 45 phiên lab và bộ tham số đã khóa. Độ trễ ở các ví dụ là chênh lệch giữa mốc bắt đầu quét trong nhãn và mốc báo từ PCAP. Lần chạy này dùng để kiểm tra kết quả phát hiện và số lượng dữ liệu xử lý.

## Giải thích độ phức tạp từ mã nguồn

Đặt **n** là số lần thử SYN sau chuẩn hóa. Mã tạo một lượt xét cho mỗi lần thử. **p** là số cặp IP nguồn–đích, **d** là số bộ ba nguồn–đích–cổng đích khác nhau và **q** là số quan sát TRW thực sự chấm điểm. TRW lấy lượt đầu của mỗi bộ ba rồi bỏ lượt chưa đủ dữ liệu, nên q ≤ d ≤ n. CSV ghi `attempts` và `trials`. Các giá trị p, d và q được xác định từ dữ liệu đã chuẩn hóa của PCAP.

| Thuật toán | Nhìn vào đoạn nào của code | Chi phí thời gian của detector |
|---|---|---|
| SW | Mỗi SYN vào hàng đợi một lần và có thể ra một lần. Vòng `while` dọn các SYN đã hết hạn. [`detect_sw()`](../src/portscan_lab/detectors.py#L28) | O(n) cho phần duyệt và cập nhật, với tra bảng băm trung bình O(1). |
| CUSUM | Duyệt một lượt qua SYN. Khi có khoảng trống, trừ gộp `empty_bins * kappa` thay vì duyệt từng bin rỗng. [`detect_cusum()`](../src/portscan_lab/detectors.py#L57) | O(n) cho phần duyệt và cập nhật, với tra bảng băm trung bình O(1). |
| TRW | Duyệt các lượt xét, lọc quan sát theo cổng rồi sắp q quan sát theo lúc biết kết quả. Sau đó duyệt để cập nhật điểm. [`detect_trw()`](../src/portscan_lab/detectors.py#L97) | O(n + q log q) ở trường hợp xấu cho phần chọn, sắp và chấm. Nếu q tăng theo n, giới hạn là O(n log n). |

Cả ba còn có bước [sắp p cặp để trả kết quả](../src/portscan_lab/detectors.py#L21), tốn tối đa O(p log p). Các số trên tính từ đầu detector, sau khi PCAP đã được đọc và chuẩn hóa. Ví dụ `normal-burst_c` có n = 200, p = 1, d = 2 và q = 2. SW và CUSUM duyệt 200 lần thử, còn TRW duyệt 200 lượt để chọn rồi chỉ sắp 2 quan sát. Số lượng này minh họa đường chạy qua code. Ký hiệu O được rút ra từ vòng lặp và thao tác sắp xếp.

## Nguồn số liệu hiệu năng trong báo cáo

Ba bảng thời gian, thông lượng và bộ nhớ của LaTeX vẫn tham chiếu [lần đo WSL2 `20261111T162301Z`](../data/results/benchmark_final/20261111T162301Z/summary.csv) và [metadata môi trường](../data/results/benchmark_final/20261111T162301Z/metadata.json). Tab **Kết quả benchmark đã lưu** đọc số liệu này. Nếu cần truy lại mã đã tạo phép đo, mở `experiments/benchmark_final.py` và `experiments/benchmark.py` tại commit `e158cc9`.
