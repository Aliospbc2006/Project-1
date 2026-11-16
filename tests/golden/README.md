# Golden output của mã trước khi tinh gọn

**Đây là fixture TỔNG HỢP**, do script dựng bằng tay. Chúng **không phải PCAP lab thực** và **không phải kết quả thực nghiệm** của dự án; chỉ dùng để kiểm tra rằng bản mã đã tinh gọn cho cùng đầu ra với mã cũ.

Toàn bộ `*.json`, `*.csv`, `*.trials.json` được sinh từ **mã cũ, commit `fcaa963`** (mã trước khi tinh gọn), lấy bằng `git archive`, không phải từ mã đang sửa.

## Tệp

Mỗi kịch bản `<tên>` có bốn tệp:

| Tệp | Nội dung |
| --- | --- |
| `<tên>.pcap` | PCAP cổ điển, link type 1, little-endian, micro-giây |
| `<tên>.json` | `export_json(...)` của mã cũ |
| `<tên>.csv` | `export_csv(...)` của mã cũ |
| `<tên>.trials.json` | `[packet_index, src_ip, dst_ip, dst_port, outcome]` theo thứ tự `normalization.trials` |

Kịch bản: `scan_all_alert`, `normal_few_ports`, `vlan_and_noise`, `timeouts_and_censored`, `retransmit_and_dup`, `ack_wraparound`, `empty_header_only`.

## Cấu hình cố định cho mọi kịch bản

- SW: `threshold=5`, `window_ns=10_000_000_000`
- CUSUM: `threshold=4`, `bin_width_ns=1_000_000_000`, `kappa=0.5`
- TRW: `theta_normal=0.8`, `theta_scan=0.2`, `p_detect=0.99`, `p_false_alarm=0.01`, `response_timeout_ns=5_000_000_000`
- `now = datetime(2026, 10, 21, 12, 0, 0, tzinfo=timezone.utc)` (ra `created_at = "2026-10-21T12:00:00Z"`)
- commit giả: `"0" * 40`
- dedup mặc định 2 giây (không truyền tham số).

## Cách gọi

Mã cũ (đã dùng để sinh):

```python
run = analyze_pcap(path, configs, now=NOW, commit_provider=lambda: "0" * 40)
export_json(run.summary, run.normalization, run.metadata.configs, run.metadata, run.results)
export_csv(run.summary, run.normalization, run.metadata.configs, run.metadata, run.results)
```

API của mã đã tinh gọn:

```python
run = analyze_pcap(data_bytes, configs, now=NOW, commit="0" * 40)
export_json(run)
export_csv(run)
```

## Lưu ý khi so sánh

- `metadata.dependencies` (có `scapy` ở mã cũ) và `metadata.runtime` (phiên bản Python/hệ điều hành của máy sinh) phụ thuộc môi trường; khi so cần bỏ hoặc không so hai khóa này. Trong CSV, hai khóa nằm trong cột `record_json` của dòng `metadata`.
- Số thực (điểm CUSUM/TRW, ngưỡng TRW) so bằng dung sai tương đối, ví dụ `pytest.approx`; phần còn lại so chính xác.
- `vlan_and_noise` có hai khung `malformed_frame` (khung ngắn hơn 14 byte và TCP bị cắt); `protocol_counts` và `skipped` của kịch bản này là hành vi cần giữ.
- `*.json`/`*.csv` được giữ ở dạng LF (xem `.gitattributes`).
