#!/usr/bin/env bash
# Danh mục kịch bản thu dữ liệu lab (P09). Tệp này được `source` bởi scanner_session.sh, chạy trên ps-scanner.
#
# Đây là công cụ lab chạy trong terminal Kali, KHÔNG phải CLI của ứng dụng.
#
# Mỗi kịch bản có: tên, kind (scan|normal), ports (số cổng KHÁC NHAU bị đụng tới), rate_pps (tốc độ mục tiêu),
# port_state (open|closed|filtered|mixed) và thời lượng ước tính. Bốn trường đầu khớp đúng trường "scenario"
# của manifest `portscan-manifest-1`. experiments/lab_collect.py lặp lại cùng cấu trúc quy tắc này bằng Python
# và có test khóa để hai bên không lệch nhau.
#
# Danh mục có 33 kịch bản: 27 kịch bản quét + 6 kịch bản bình thường.
#
# Tập cổng cố định của lab (khớp target_prepare.sh):
#   - mở     : 22, 80, 8080 (các kịch bản QUÉT chỉ dùng 3 cổng mở này trong `mixed`)
#   - mở thêm: 8081-8089 (9 cổng http.server phụ, CHỈ dành cho normal-multi-slow và normal-multi-fast)
#   - lọc    : 9000-9199  (target DROP bằng iptables, không phản hồi)
#   - đóng   : 20000-20127 (không có dịch vụ, nhân hệ điều hành tự gửi RST)
#
# Kịch bản quét (nmap -sS), tên dạng scan-<state>-<N>p-<R>pps, state thuộc {closed, mixed, filtered},
# N thuộc {8, 32, 128}, R thuộc {0.5, 5, 50} -> 27 tổ hợp (không bắt buộc chạy hết).
# Quy tắc chọn cổng (tất định):
#   - closed   : N cổng đầu tiên từ 20000 (20000..20000+N-1)
#   - filtered : N cổng đầu tiên từ 9000
#   - mixed    : 3 cổng mở (22,80,8080) + phần còn lại R=N-3 chia đều: cổng đóng = ceil(R/2) từ 20000,
#                cổng lọc = R - cổng đóng, từ 9000. Ví dụ N=8: 3 mở, 3 đóng, 2 lọc.
#
# Kịch bản bình thường (traffic hợp lệ từ cùng scanner tới target): normal-web, normal-services,
# normal-burst, normal-retry-closed, normal-multi-slow, normal-multi-fast (xem từng hàm lab_run_normal_* bên dưới).
# rate_pps và thời lượng của chúng chỉ là ƯỚC TÍNH (ví dụ normal-burst: 200 kết nối, 10 curl song song, rate_pps=20
# là số ước lượng).
# normal-retry-closed chỉ thử lại MỘT cổng đóng (20000) để không giống một lượt quét dọc nhỏ.
# normal-multi-slow và normal-multi-fast là hai ca bình thường KHÓ: một client hợp lệ dùng 12 dịch vụ thật (cổng
# 22, 80, 8080, 8081-8089, MỖI cổng đều mở và kết nối thành công), mỗi cổng đúng một lần. Nhãn normal chỉ vì ý định
# của kịch bản (client dùng dịch vụ hợp lệ), KHÔNG được tinh chỉnh theo kết quả detector. Trong lưới tham số P14 hiện
# tại, bốn ca cũ không thể làm detector nào báo nhầm vì chỉ chạm 2-3 cổng. Hai ca normal-multi-* chạm 12 cổng khác
# nhau nên DỰ KIẾN làm SW và CUSUM báo nhầm tùy tham số; TRW theo cấu tạo không thể báo nhầm trên chuỗi mà mọi kết
# nối đều thành công. Đây là GIẢ THUYẾT thiết kế, KHÔNG phải kết quả đo.
# Hai ca normal-multi-* yêu cầu 0 kết nối thất bại (khác ngưỡng 10% của bốn ca cũ), vì mô tả của chúng nói mọi kết nối
# đều thành công; một cổng phụ chết sẽ làm PCAP có RST và phá giả định đó.
#
# Lưu ý an toàn: đích và nguồn là HẰNG SỐ (không đọc từ đối số hay biến môi trường). Nếu tệp này được
# source mà LAB_DST_IP mang giá trị khác 192.168.56.20 (ví dụ do biến môi trường) thì từ chối ngay.

set -euo pipefail

# Khi chạy riêng (không qua scanner_session.sh) thì tự đặt hằng số; khi qua scanner_session.sh chúng đã
# readonly sẵn. Giá trị mang từ môi trường bên ngoài sẽ bị bước kiểm tra ngay dưới bắt lại.
if [[ ! -v LAB_DST_IP ]]; then
  readonly LAB_SRC_IP="192.168.56.10"
  readonly LAB_DST_IP="192.168.56.20"
  readonly LAB_IFACE="eth1"
fi
if [[ "${LAB_SRC_IP:-}" != "192.168.56.10" || "${LAB_DST_IP:-}" != "192.168.56.20" || "${LAB_IFACE:-}" != "eth1" ]]; then
  printf 'LỖI: hằng số nguồn/đích/card mạng của lab bị đổi; chỉ cho phép 192.168.56.10 -> 192.168.56.20 qua eth1.\n' >&2
  return 1 2>/dev/null || exit 1
fi

# ---------------------------------------------------------------------------
# Hằng số của danh mục (dạng mảng/số nguyên "chữ" để lab_collect.py và test đọc lại được)
# ---------------------------------------------------------------------------
LAB_OPEN_PORTS_TEXT="22,80,8080"
LAB_OPEN_PORT_COUNT=3
LAB_FILTERED_FIRST=9000     # lọc: 9000-9199 (200 cổng, target DROP)
LAB_CLOSED_FIRST=20000      # đóng: 20000-20127 (128 cổng, nhân tự gửi RST)
LAB_SCAN_STATES=(closed mixed filtered)
LAB_SCAN_PORT_COUNTS=(8 32 128)
LAB_SCAN_RATES=(0.5 5 50)
# 9 cổng http phụ 8081..8089 (target_prepare.sh mở chúng); cùng 22, 80, 8080 tạo thành 12 cổng của normal-multi-*.
LAB_EXTRA_OPEN_FIRST=8081
LAB_EXTRA_OPEN_COUNT=9
LAB_NORMAL_SCENARIOS=(normal-web normal-services normal-burst normal-retry-closed normal-multi-slow normal-multi-fast)
# Nmap gửi lại SYN cho cổng lọc (smoke test: 4 cổng lọc ra 5 SYN thừa). Hệ số 3 là ƯỚC TÍNH BẢO THỦ để
# in cảnh báo thời gian chờ, không phải cam kết.
LAB_FILTERED_SEND_FACTOR=3
LAB_SCAN_OVERHEAD_S=15      # thời gian nmap khởi động và chờ gói cuối

# ---------------------------------------------------------------------------
# Hàm dùng chung phía scanner: chế độ khô và in lệnh an toàn
# ---------------------------------------------------------------------------
# Chế độ khô bật khi LAB_DRY_RUN có giá trị khác rỗng và khác "0" (thà hiểu nhầm là khô còn hơn chạy nhầm thật).
lab_dry() {
  [[ -n "${LAB_DRY_RUN:-}" && "${LAB_DRY_RUN:-}" != "0" ]]
}

# In lệnh thành một dòng có thể đọc: tham số "sạch" giữ nguyên, tham số khác được thoát bằng printf %q.
lab_quote() {
  local out="" arg esc q="'"
  local safe_re='^[A-Za-z0-9_@%+=:,./-]+$'
  for arg in "$@"; do
    if [[ "$arg" =~ $safe_re ]]; then
      out+="$arg "
    else
      esc="${arg//$q/$q\\$q$q}"        # dấu nháy đơn trong tham số được thoát theo cách chuẩn của sh
      out+="$q$esc$q "
    fi
  done
  printf '%s' "${out% }"
}

# Chạy một lệnh ngoài. Chế độ khô chỉ IN lệnh, không chạy gì. MỌI lệnh ngoài của kịch bản đều đi qua hàm này.
lab_exec() {
  if lab_dry; then
    printf '[CHẠY KHÔ] %s\n' "$(lab_quote "$@")"
    return 0
  fi
  "$@"
}

# Chờ N giây; chế độ khô chỉ in dòng thông báo (không chờ thật).
lab_sleep() {
  lab_exec sleep "$1"
}

# Ghi chú tiếng Việt chỉ hiện ở chế độ khô.
lab_note() {
  if lab_dry; then
    printf '[CHẠY KHÔ] %s\n' "$*"
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Thuộc tính của kịch bản được nạp bởi lab_scenario_load (biến toàn cục SC_*)
# ---------------------------------------------------------------------------
SC_NAME=""
SC_KIND=""
SC_PORTS=0
SC_RATE=""
SC_STATE=""
SC_DURATION_S=0
SC_PORT_LIST=""
SC_RUNNER=""           # tên hàm chạy kịch bản bình thường; rỗng với kịch bản quét
SC_CMD=()              # lệnh nmap (mảng) với kịch bản quét
SC_COMMAND_TEXT=""     # nguyên văn lệnh (hoặc mô tả kịch bản bình thường) để ghi vào scanner.json

# Dải cổng dạng nmap: count=1 -> "9000", count>1 -> "9000-9007".
lab_range_text() {
  local first="$1" count="$2"
  if (( count == 1 )); then
    printf '%s' "$first"
  else
    printf '%s-%s' "$first" "$(( first + count - 1 ))"
  fi
}

# Tốc độ x10 dạng số nguyên (0.5 -> 5, 5 -> 50, 50 -> 500) để tính thời lượng không cần số thực.
lab_rate_x10() {
  local rate="$1"
  if [[ "$rate" == *.* ]]; then
    printf '%s' "$(( 10#${rate/./} ))"
  else
    printf '%s' "$(( 10#$rate * 10 ))"
  fi
}

# Xác định kịch bản quét (state, số cổng, tốc độ) và đặt các biến SC_*.
lab_scan_define() {
  local state="$1" count="$2" rate="$3"
  local closed_n=0 filtered_n=0 rest list=""
  case "$state" in
    closed) closed_n="$count" ;;
    filtered) filtered_n="$count" ;;
    mixed)
      rest=$(( count - LAB_OPEN_PORT_COUNT ))
      closed_n=$(( (rest + 1) / 2 ))        # ceil(rest / 2)
      filtered_n=$(( rest - closed_n ))
      ;;
  esac
  if [[ "$state" == "mixed" ]]; then
    list="$LAB_OPEN_PORTS_TEXT"
  fi
  if (( filtered_n > 0 )); then
    list+="${list:+,}$(lab_range_text "$LAB_FILTERED_FIRST" "$filtered_n")"
  fi
  if (( closed_n > 0 )); then
    list+="${list:+,}$(lab_range_text "$LAB_CLOSED_FIRST" "$closed_n")"
  fi

  local sent rate_x10
  sent=$(( count - filtered_n + LAB_FILTERED_SEND_FACTOR * filtered_n ))
  rate_x10="$(lab_rate_x10 "$rate")"

  SC_NAME="scan-${state}-${count}p-${rate}pps"
  SC_KIND="scan"
  SC_PORTS="$count"
  SC_RATE="$rate"
  SC_STATE="$state"
  SC_PORT_LIST="$list"
  SC_RUNNER=""
  SC_DURATION_S=$(( (sent * 10 + rate_x10 - 1) / rate_x10 + LAB_SCAN_OVERHEAD_S ))
  SC_CMD=(sudo nmap -sS -Pn -n -e "$LAB_IFACE" --max-rate "$rate" -p "$list" "$LAB_DST_IP")
  SC_COMMAND_TEXT="$(lab_quote "${SC_CMD[@]}")"
}

# Xác định kịch bản bình thường. Tham số: tên, số cổng, rate_pps, port_state, thời lượng ước tính (giây),
# danh sách cổng đích (dạng 80,8080), mô tả. rate_pps và thời lượng của kịch bản bình thường chỉ là ƯỚC TÍNH.
lab_normal_define() {
  SC_NAME="$1"
  SC_KIND="normal"
  SC_PORTS="$2"
  SC_RATE="$3"
  SC_STATE="$4"
  SC_DURATION_S="$5"
  SC_PORT_LIST="$6"
  SC_RUNNER="lab_run_${1//-/_}"
  SC_CMD=()
  SC_COMMAND_TEXT="$7"
}

# Nạp kịch bản theo tên (so khớp CHÍNH XÁC với danh mục; tên lạ trả 1 và không đặt gì).
lab_scenario_load() {
  local name="$1" state count rate
  for state in "${LAB_SCAN_STATES[@]}"; do
    for count in "${LAB_SCAN_PORT_COUNTS[@]}"; do
      for rate in "${LAB_SCAN_RATES[@]}"; do
        if [[ "$name" == "scan-${state}-${count}p-${rate}pps" ]]; then
          lab_scan_define "$state" "$count" "$rate"
          return 0
        fi
      done
    done
  done
  case "$name" in
    normal-web)
      lab_normal_define normal-web 2 2 open 65 "80,8080"         "Kịch bản normal-web: lặp curl -sS -o /dev/null --interface ${LAB_SRC_IP} http://${LAB_DST_IP}:80/ và :8080/ trong 60 giây, khoảng 2 kết nối/giây (tải trang web thông thường)."
      ;;
    normal-services)
      lab_normal_define normal-services 3 1 open 65 "22,80,8080"         "Kịch bản normal-services: luân phiên kết nối 22 (bash /dev/tcp), 80 và 8080 (curl) mỗi giây một kết nối trong 60 giây."
      ;;
    normal-burst)
      lab_normal_define normal-burst 2 20 open 15 "80,8080"         "Kịch bản normal-burst: 200 kết nối curl nhanh tới cổng 80 và 8080 (xen kẽ), chạy 10 kết nối song song mỗi lượt. rate_pps=20 chỉ là ƯỚC TÍNH (200 kết nối trong khoảng 10 giây)."
      ;;
    normal-retry-closed)
      lab_normal_define normal-retry-closed 2 1 mixed 35 "80,20000"         "Kịch bản normal-retry-closed: dịch vụ ứng dụng ở cổng 20000 đã sập; client thử lại ĐÚNG MỘT cổng đóng cố định 20000, 15 lần cách nhau khoảng 2 giây, xen với tải trang web cổng 80 (15 lần). Nhãn normal vì đây là một client ứng dụng thử lại cùng một cổng chứ không dò nhiều cổng để tìm dịch vụ. Đây là lưu lượng bình thường dễ: thử lại một dịch vụ đã sập, chỉ chạm hai cổng khác nhau (80 và 20000), không phải một bài toán khó cho detector nào."
      ;;
    normal-multi-slow)
      lab_normal_define normal-multi-slow 12 1 open 17 "22,80,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089"         "Kịch bản normal-multi-slow: một client hợp lệ lần lượt kết nối MỘT lần tới mỗi trong 12 dịch vụ đang mở (cổng 22 bằng bash /dev/tcp, 11 cổng http 80, 8080, 8081-8089 bằng curl), cách nhau khoảng 1 giây, một lượt duy nhất khoảng 12 giây. Mọi cổng đều mở và kết nối thành công. rate_pps=1 và thời lượng chỉ là ƯỚC TÍNH. Nhãn normal vì ý định của kịch bản là một client dùng dịch vụ hợp lệ, không dò cổng và không tinh chỉnh theo kết quả detector."
      ;;
    normal-multi-fast)
      lab_normal_define normal-multi-fast 12 12 open 8 "22,80,8080,8081,8082,8083,8084,8085,8086,8087,8088,8089"         "Kịch bản normal-multi-fast: cùng 12 dịch vụ đang mở như normal-multi-slow (cổng 22 bằng bash /dev/tcp, 11 cổng http bằng curl) nhưng cả 12 kết nối chạy SONG SONG gần như đồng thời (nền rồi wait), một lượt duy nhất. Mọi cổng đều mở và kết nối thành công. rate_pps=12 và thời lượng chỉ là ƯỚC TÍNH (12 kết nối trong khoảng 1 giây). Nhãn normal vì ý định của kịch bản là một client mở cùng lúc nhiều dịch vụ hợp lệ, không dò cổng và không tinh chỉnh theo kết quả detector."
      ;;
    *)
      return 1
      ;;
  esac
  return 0
}

# In bảng danh mục (TSV): tên, kind, ports, rate_pps, port_state, thời lượng ước tính, danh sách cổng, lệnh.
lab_list_scenarios() {
  local state count rate name
  for state in "${LAB_SCAN_STATES[@]}"; do
    for count in "${LAB_SCAN_PORT_COUNTS[@]}"; do
      for rate in "${LAB_SCAN_RATES[@]}"; do
        lab_scenario_load "scan-${state}-${count}p-${rate}pps"
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$SC_NAME" "$SC_KIND" "$SC_PORTS" "$SC_RATE" "$SC_STATE" \
          "$SC_DURATION_S" "$SC_PORT_LIST" "$SC_COMMAND_TEXT"
      done
    done
  done
  for name in "${LAB_NORMAL_SCENARIOS[@]}"; do
    lab_scenario_load "$name"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$SC_NAME" "$SC_KIND" "$SC_PORTS" "$SC_RATE" "$SC_STATE" \
      "$SC_DURATION_S" "$SC_PORT_LIST" "$SC_COMMAND_TEXT"
  done
}

# ---------------------------------------------------------------------------
# Các kịch bản bình thường: chỉ kết nối TCP hợp lệ từ scanner tới target (curl, bash /dev/tcp)
# ---------------------------------------------------------------------------
# Tải một trang http tới cổng $1 của target (kết nối mới mỗi lần gọi vì mỗi lần là một tiến trình curl).
# --interface với ĐỊA CHỈ IP của eth1 (không dùng tên card để khỏi cần quyền đặc biệt) buộc curl gửi từ card thí nghiệm.
lab_http_get() {
  lab_exec curl -sS -o /dev/null --interface "$LAB_SRC_IP" --noproxy "$LAB_DST_IP" --connect-timeout 2 --max-time 3 "http://${LAB_DST_IP}:$1/"
}

# Mở rồi đóng ngay một kết nối TCP tới cổng $1 bằng bash /dev/tcp (dùng cho cổng 22 và cổng đóng).
lab_tcp_connect() {
  lab_exec timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3>&-' _ "$LAB_DST_IP" "$1"
}

# Kết thúc kịch bản bình thường: mặc định thất bại quá 10% (không tính cổng đóng cố ý) là lỗi, run sẽ bị loại.
# Tham số: tổng số kết nối cần thành công, số kết nối thất bại, và (TÙY CHỌN) số thất bại tối đa cho phép.
# Không truyền tham số thứ ba thì giữ đúng ngưỡng 10% cũ (bốn ca cũ); hai ca normal-multi-* truyền 0.
lab_normal_finish() {
  local total="$1" failures="$2" max_failures="${3:-}"
  if lab_dry; then
    return 0       # chế độ khô không chạy gì nên không có số liệu để tổng kết
  fi
  printf 'Tổng kết: %s kết nối cần thành công, %s thất bại.\n' "$total" "$failures"
  if [[ -n "$max_failures" ]]; then
    if (( failures > max_failures )); then
      printf 'LỖI: có %s kết nối thất bại, kịch bản này chỉ cho phép tối đa %s; run này không dùng được. Hãy chạy lại target_prepare.sh trên ps-target và kiểm tra bằng `ss -ltn` rằng các cổng 8081-8089 (cùng 22, 80, 8080) đều đang lắng nghe, rồi thu lại run.\n' \
        "$failures" "$max_failures" >&2
      return 3
    fi
    return 0
  fi
  if (( failures * 10 > total )); then
    printf 'LỖI: quá nhiều kết nối thất bại; target có thể đang lỗi, run này không dùng được.\n' >&2
    return 3
  fi
  return 0
}

lab_run_normal_web() {
  local end=$(( SECONDS + 60 )) total=0 failures=0 port
  while :; do
    for port in 80 8080; do
      total=$(( total + 1 ))
      lab_http_get "$port" || failures=$(( failures + 1 ))
    done
    lab_sleep 1
    if lab_dry; then
      lab_note "(vòng lặp trên được lặp lại trong 60 giây, khoảng 2 kết nối/giây)"
      break
    fi
    if (( SECONDS >= end )); then
      break
    fi
  done
  lab_normal_finish "$total" "$failures"
}

lab_run_normal_services() {
  local end=$(( SECONDS + 60 )) total=0 failures=0 port
  while :; do
    for port in 22 80 8080; do
      total=$(( total + 1 ))
      if [[ "$port" == "22" ]]; then
        lab_tcp_connect 22 || failures=$(( failures + 1 ))
      else
        lab_http_get "$port" || failures=$(( failures + 1 ))
      fi
      lab_sleep 1
      if lab_dry; then
        continue
      fi
      if (( SECONDS >= end )); then
        break 2
      fi
    done
    if lab_dry; then
      lab_note "(luân phiên 22/80/8080 mỗi giây một kết nối, lặp lại trong 60 giây)"
      break
    fi
  done
  lab_normal_finish "$total" "$failures"
}

lab_run_normal_burst() {
  local batch j port total=0 failures=0 pid
  local -a pids
  if lab_dry; then
    lab_http_get 80
    lab_http_get 8080
    lab_note "(lặp 20 lượt x 10 kết nối song song = 200 kết nối, xen kẽ cổng 80 và 8080)"
    lab_normal_finish 0 0
    return 0
  fi
  for (( batch = 0; batch < 20; batch++ )); do
    pids=()
    for (( j = 0; j < 10; j++ )); do
      if (( (batch * 10 + j) % 2 == 0 )); then port=80; else port=8080; fi
      lab_http_get "$port" &
      pids+=("$!")
      total=$(( total + 1 ))
    done
    for pid in "${pids[@]}"; do
      wait "$pid" || failures=$(( failures + 1 ))
    done
  done
  lab_normal_finish "$total" "$failures"
}

# Thử lại MỘT cổng đóng cố định (20000) 15 lần cách nhau ~2 giây, xen với tải trang cổng 80.
# Kết nối tới cổng đóng thất bại là CHỦ Ý (nhận RST) nên KHÔNG tính vào failures; chỉ tải trang 80 được tính.
lab_run_normal_retry_closed() {
  local attempt total=0 failures=0
  for (( attempt = 1; attempt <= 15; attempt++ )); do
    lab_tcp_connect "$LAB_CLOSED_FIRST" || true
    total=$(( total + 1 ))
    lab_http_get 80 || failures=$(( failures + 1 ))
    lab_sleep 2
    if lab_dry; then
      lab_note "(lặp lại 15 lần, mỗi lần cách nhau khoảng 2 giây, cùng một cổng đóng ${LAB_CLOSED_FIRST})"
      break
    fi
  done
  lab_normal_finish "$total" "$failures"
}

# Điền mảng LAB_MULTI_PORTS với 12 cổng mở của normal-multi-*: 22, 80, 8080 rồi 8081..8089 (tính từ hằng số ở đầu tệp).
lab_multi_ports() {
  local i
  LAB_MULTI_PORTS=(22 80 8080)
  for (( i = 0; i < LAB_EXTRA_OPEN_COUNT; i++ )); do
    LAB_MULTI_PORTS+=("$(( LAB_EXTRA_OPEN_FIRST + i ))")
  done
}

# Kết nối MỘT lần tới một cổng mở của normal-multi-*: cổng 22 dùng bash /dev/tcp, cổng còn lại dùng curl.
lab_multi_connect() {
  if [[ "$1" == "22" ]]; then
    lab_tcp_connect 22
  else
    lab_http_get "$1"
  fi
}

# Client hợp lệ dùng lần lượt 12 dịch vụ đang mở, mỗi cổng MỘT lần, cách nhau khoảng 1 giây (một lượt, khoảng 12 giây).
# Chế độ khô vẫn in đủ 12 lệnh và 12 dòng "sleep 1" nhưng không chạy hay chờ gì thật.
lab_run_normal_multi_slow() {
  local port total=0 failures=0
  lab_multi_ports
  for port in "${LAB_MULTI_PORTS[@]}"; do
    total=$(( total + 1 ))
    lab_multi_connect "$port" || failures=$(( failures + 1 ))
    lab_sleep 1
  done
  lab_note "(một lượt duy nhất: 12 cổng, mỗi cổng một kết nối, cách nhau khoảng 1 giây)"
  lab_normal_finish "$total" "$failures" 0       # mọi kết nối phải thành công: không chấp nhận dù chỉ 1 thất bại
}

# Cùng 12 dịch vụ nhưng cả 12 kết nối chạy SONG SONG (nền rồi wait từng PID), một lượt duy nhất.
# Chế độ khô chỉ in 12 lệnh lần lượt (không chạy nền, không chờ).
lab_run_normal_multi_fast() {
  local port pid total=0 failures=0
  local -a pids=()
  lab_multi_ports
  if lab_dry; then
    for port in "${LAB_MULTI_PORTS[@]}"; do
      lab_multi_connect "$port"
    done
    lab_note "(ở chế độ thật cả 12 kết nối chạy song song bằng tiến trình nền rồi wait từng PID, một lượt duy nhất)"
    lab_normal_finish 0 0
    return 0
  fi
  for port in "${LAB_MULTI_PORTS[@]}"; do
    lab_multi_connect "$port" &
    pids+=("$!")
    total=$(( total + 1 ))
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || failures=$(( failures + 1 ))
  done
  lab_normal_finish "$total" "$failures" 0       # mọi kết nối phải thành công: không chấp nhận dù chỉ 1 thất bại
}
