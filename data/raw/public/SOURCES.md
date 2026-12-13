# Nguồn gốc các PCAP công khai (data/raw/public)

**Danh mục hiện tại.** Chỉ giữ `vertical_scan/portscan_29ports_one-way_short__titaniumorca.pcap` vì các test hiển thị Web còn đọc tệp này. Danh sách bên dưới lưu nguồn gốc của các mẫu đã tải thử trước đây để tra cứu.

**Cập nhật:** 25/10/2026. File này giữ lại thông tin từ Readme/log của nguồn trước khi các thư mục giải nén bị xóa.
**Quan trọng:** đây là dữ liệu công khai để thử parser và chuỗi xử lý. Không phải PCAP lab, **không có nhãn độc lập**: mọi thông tin "ai quét ai" dưới đây chỉ lấy từ chữ của nguồn, chưa đối chiếu bằng Wireshark. Không dùng làm dữ liệu đánh giá.

## Cách tổ chức thư mục

Tên file có dạng `<nội dung>__<nguồn>.pcap`. Phần nội dung chỉ ghi điều đã đo trên chính file (số cổng, có hay không có phản hồi).

| Thư mục | Ý nghĩa | Dùng để |
|---|---|---|
| `vertical_scan/` | Một nguồn quét nhiều cổng của một đích; lưu lượng chủ yếu là cuộc quét | Ca dương tính (mong đợi có cảnh báo) khi thử chuỗi xử lý |
| `mixed_traffic/` | Nhiều kiểu quét hoặc lẫn lưu lượng khác (flood, khai thác, nền) | Thử nhiều cặp trong một file, thử quy mô lớn |
| `not_vertical_syn/` | Không phải quét SYN dọc: SYN flood, ACK scan, idle scan | Ca âm tính / ngoài phạm vi (mong đợi không cảnh báo) |
| `invalid_format/` | PCAPNG, parser từ chối | Minh họa file lỗi (báo `Chưa hỗ trợ PCAPNG`) |

Parser chỉ nhận classic pcap, Ethernet, IPv4/TCP. Muốn dùng file `.pcapng` phải đổi sang `.pcap` trước (`editcap -F pcap vào.pcapng ra.pcap`).

## Nguồn

| Nguồn | Link | Giấy phép / điều kiện |
|---|---|---|
| TitaniumOrca | https://github.com/ganesh-k13/TitaniumOrca (thư mục `pcap/`) | Repo dùng MIT; chưa rõ có áp cho các capture hay không. README ghi các file nmap là capture Wireshark |
| kbandla/pcaps | https://github.com/kbandla/pcaps/tree/master/malicious/scanning | Repo không ghi giấy phép |
| Zenodo 15649231 "Shennina, HPing, Nmap Scanning, DDOS attack PCAPs" | https://zenodo.org/records/15649231 | CC BY 4.0 (phải ghi nguồn). Zip gốc 90,1 MB, MD5 `efc27d2f30ed9b8c1b5ba3fd103f3a60` |
| Zenodo 3558350 "ProbingDataset v1.0.0" | https://zenodo.org/records/3558350 , repo https://github.com/gubertoli/ProbingDataset | "Other (Open)", không mô tả thêm. Zip gốc 34,0 MB, MD5 `f1add364245093be052c78567ff42c03` |

## Danh sách file

**`vertical_scan/`**

| File | Ghi chú theo nguồn / đo được |
|---|---|
| `synscan_1000ports_with-responses__kbandla.pcap` | SYN scan 1.000 cổng; 172.16.0.8 → 64.13.134.52; có SYN-ACK và RST-ACK |
| `nmap-standard_1000ports_no-responses__titaniumorca.pcap` | nmap quét chuẩn, 1.000 cổng; 192.168.100.103 → 192.168.100.102; không có phản hồi nào được ghi |
| `nmap-os-detect_1000ports_no-responses__titaniumorca.pcap` | nmap dò hệ điều hành; 192.168.100.103 → 192.168.100.102; không có phản hồi |
| `nmap-os-detect_1000ports_with-responses__titaniumorca.pcap` | nmap dò hệ điều hành; 192.168.100.103 → 192.168.100.101; có phản hồi |
| `portscan_29ports_one-way_short__titaniumorca.pcap` | 29 SYN tới 29 cổng, dài 2,8 s, chỉ một chiều (ngắn hơn timeout TRW mặc định 3 s) |
| `hping3-syn_slow-1000ports__probingdataset.pcap` | hping3 `-S` quét chậm (khoảng 1 cổng/giây), IP nguồn 192.168.181.160; đổi từ pcapng bằng editcap |

**`mixed_traffic/`**

| File | Ghi chú theo nguồn / đo được |
|---|---|
| `multi-scan-types_nmap__probingdataset.pcap` | nmap nhiều kiểu quét; chỉ `-sS` (192.168.181.140) và `-sT` (192.168.181.142) có SYN nên thành cặp; đổi từ pcapng |
| `multi-scan-types_unicornscan__probingdataset.pcap` | unicornscan nhiều kiểu quét; cặp có SYN: `-mT` (.150) và `-msf` (.152), mỗi cặp 338 cổng; đổi từ pcapng |
| `shennina_scan-then-exploit__zenodo15649231.pcap` | Shennina (khung khai thác tự động): quét dịch vụ 192.168.61.55 → 192.168.61.50 rồi thử exploit; 18 cặp, chỉ một cặp là scan; bắt từ pfSense |
| `manual-nmap-and-hping3-flood__zenodo15649231.pcap` | Tấn công thủ công: nmap rồi hping3 SYN flood; 815.197 gói, 317.525 cặp (hầu hết là nguồn giả mạo của flood); bắt từ pfSense |

**`not_vertical_syn/`**

| File | Ghi chú theo nguồn / đo được |
|---|---|
| `syn-flood_99-sources__titaniumorca.pcap` | SYN flood: 99 nguồn, mỗi cặp 1 cổng; 8.181 gói chỉ trong 0,001 s nên thời gian có vẻ đã bị ghi lại |
| `ack-scan_port80__titaniumorca.pcap` | ACK scan, không có SYN |
| `ack-scan_port80-v2__titaniumorca.pcap` | ACK scan, không có SYN (có thêm gói IPv4 phân mảnh) |
| `idle-zombie-scan__titaniumorca.pcap` | idle (zombie) scan, chỉ lộ 1 SYN |

**`invalid_format/`**

| File | Ghi chú |
|---|---|
| `pcapng_hping3__probingdataset.pcapng` | Bản gốc của file hping3 ở trên; giữ làm ví dụ file lỗi |
| `pcapng_masscan-5k__probingdataset.pcapng` | masscan quét ngang, bản rút gọn 5.000 gói; giữ làm ví dụ file lỗi, cũng ngoài phạm vi vì không phải quét dọc |

**Đã xóa (25/10/2026):** hai file Wireshark `.pcapng` của Zenodo 15649231 (trùng nội dung với hai file pfSense), hai bản `.pcapng` gốc của nmap/unicornscan (đã có bản `.pcap`), và các file masscan/zmap của ProbingDataset (quét ngang hoặc UDP, ngoài phạm vi); tải lại từ Zenodo 3558350 nếu cần.

## Thông tin lấy từ Readme / log trước khi xóa

**Zenodo 15649231** (Readme của nguồn tự mâu thuẫn: ghi cả máy tấn công lẫn máy nạn nhân là 192.168.61.55; log Terminal và dữ liệu cho thấy nạn nhân là **192.168.61.50**):
- Máy tấn công (AttackVM): 192.168.61.55. Nạn nhân (PACS server): 192.168.61.50. pfSense: 192.168.62.5. Wazuh: 192.168.56.50.
- Shennina: bắt đầu 16:34:08, "Service Scan" 16:34:08–16:34:40 tại 192.168.61.50, sau đó thử 25 exploit.
- Tấn công thủ công: arp-scan, netdiscover (xong 16:49:56), nmap bắt đầu 16:50:04, nmap `-sV` bắt đầu 16:50 và xong 16:51:17, hping3 flood 16:51:23–16:52:03 vào TCP cổng 8042.
- Sự kiện Wazuh/Suricata lệch 2 giờ so với giờ ghi trong Readme (múi giờ khác nhau).

**ProbingDataset** (bảng của nguồn, các dòng liên quan quét SYN; mọi mục tiêu là 192.168.181.1, một máy host Windows):

| Công cụ | Cách quét | Lệnh | IP nguồn |
|---|---|---|---|
| nmap | TCP SYN | `nmap -sS` | 192.168.181.140 |
| nmap | TCP Connect | `nmap -sT` | 192.168.181.142 |
| unicornscan | TCP SYN | `unicornscan -Iv -mT` | 192.168.181.150 |
| unicornscan | TCP Connect | `unicornscan -Iv -msf` | 192.168.181.152 |
| hping3 | TCP SYN | `hping3 -c 1000 -V -p ++20 -S` | 192.168.181.160 |
| masscan | TCP SYN | `masscan -p21,22,23,80,8000 200.0.0.0/8 --rate=10000` | 192.168.181.131 (quét ngang ra Internet, không phải quét dọc) |

Mỗi file của công cụ chứa nhiều kiểu quét (UDP, NULL, XMAS, FIN, ACK...), mỗi kiểu từ một IP nguồn riêng. Chỉ các dòng có SYN thuần liên quan tới dự án.

## Kết quả chạy thử

Các file này chỉ dùng để chạy thử ba thuật toán với tham số minh họa, chưa tune; đó không phải đánh giá và không dùng làm kết quả của dự án.
