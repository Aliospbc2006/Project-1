#!/usr/bin/env bash
# Chuẩn bị ps-target cho thí nghiệm lab (P09). Công cụ lab trong terminal Kali, KHÔNG phải CLI của ứng dụng.
#
# Cách dùng:   target_prepare.sh        (không có đối số)
# Chạy được nhiều lần (idempotent): việc gì đã có sẵn thì bỏ qua.
#
# Việc làm:
#   1. Cảnh báo nếu card eth1 không có địa chỉ 192.168.56.20.
#   2. Chạy python http.server cổng 80 (sudo), 8080 và 8081-8089 (không cần sudo) từ ~/www nếu chưa có ai lắng nghe
#      (gắn vào địa chỉ lab). Chín cổng 8081-8089 chỉ phục vụ hai kịch bản normal-multi-slow và normal-multi-fast.
#   3. Dọn luật cũ của smoke test (DROP tcp dport 9000:9010) nếu còn.
#   4. Thêm luật `iptables -A INPUT -p tcp --dport 9000:9199 -j DROP` CHỈ khi `iptables -C` báo chưa có.
#   5. In `ss -ltn` và `iptables -L INPUT -n -v` để bạn kiểm tra.
# Tập cổng của lab: mở 22/80/8080 cộng 8081-8089 (cho normal-multi-*), lọc 9000-9199 (DROP), đóng 20000-20127
# (nhân tự gửi RST). Các kịch bản QUÉT vẫn chỉ dùng 3 cổng mở 22/80/8080 trong `mixed`.
# Chế độ khô: LAB_DRY_RUN=1 chỉ IN các lệnh sẽ chạy, không khởi chạy server, không đụng iptables.

set -euo pipefail

readonly LAB_DST_IP="192.168.56.20"
readonly LAB_IFACE="eth1"
readonly FILTERED_RANGE="9000:9199"
readonly OLD_SMOKE_RANGE="9000:9010"

# Chế độ khô bật khi LAB_DRY_RUN khác rỗng và khác "0" (thà hiểu nhầm là khô còn hơn chạy nhầm thật).
lab_dry() {
  [[ -n "${LAB_DRY_RUN:-}" && "${LAB_DRY_RUN:-}" != "0" ]]
}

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

# Chạy một lệnh ngoài; chế độ khô chỉ IN lệnh.
lab_exec() {
  if lab_dry; then
    printf '[CHẠY KHÔ] %s\n' "$(lab_quote "$@")"
    return 0
  fi
  "$@"
}

# Có tiến trình đang lắng nghe cổng TCP $1 không? (đọc từ `ss -ltn`)
lab_port_listening() {
  local out re
  out="$(ss -ltn 2>/dev/null || true)"
  re=":$1[[:space:]]"      # cổng luôn đứng sau dấu ':' trong cột địa chỉ (tránh khớp nhầm đuôi địa chỉ IP)
  [[ "$out" =~ $re ]]
}

# Cảnh báo (KHÔNG tự bật) nếu không có tiến trình nghe cổng 22. Thiếu cổng 22 làm kịch bản normal-services
# thất bại quá 10% và làm các kịch bản mixed mất giả định "3 cổng mở" (22, 80, 8080).
lab_check_ssh_listening() {
  if lab_port_listening 22; then
    return 0
  fi
  printf 'CẢNH BÁO: không thấy cổng 22 đang lắng nghe trên ps-target. Hãy tự bật bằng: sudo systemctl start ssh\n' >&2
  printf '         (nếu thiếu cổng 22 thì normal-services thất bại và các kịch bản mixed không còn đúng 3 cổng mở)\n' >&2
  return 0
}

# Chạy python http.server ở nền cho cổng $1 (và sudo nếu $2 = sudo), phục vụ thư mục ~/www.
lab_start_http() {
  local port="$1" use_sudo="$2" www="${HOME:?biến HOME chưa đặt}/www"
  local -a cmd=(python3 -m http.server "$port" --bind "$LAB_DST_IP" --directory "$www")
  if [[ "$use_sudo" == "sudo" ]]; then
    cmd=(sudo "${cmd[@]}")
  fi
  if lab_dry; then
    printf '[CHẠY KHÔ] nohup %s (chạy nền, bỏ qua nếu cổng %s đã có người lắng nghe)\n' "$(lab_quote "${cmd[@]}")" "$port"
    return 0
  fi
  if lab_port_listening "$port"; then
    printf 'Cổng %s đã có tiến trình lắng nghe, bỏ qua.\n' "$port"
    return 0
  fi
  [[ -d "$www" ]] || { printf 'LỖI: thư mục %s không tồn tại.\n' "$www" >&2; exit 2; }
  nohup "${cmd[@]}" >/dev/null 2>&1 &
  printf 'Đã chạy http.server cổng %s (PID %s).\n' "$port" "$!"
}

printf 'Chuẩn bị ps-target (%s) cho thí nghiệm lab.\n' "$LAB_DST_IP"
if lab_dry; then
  printf '[CHẠY KHÔ] Chỉ in lệnh, không khởi chạy server và không đụng iptables.\n'
  lab_exec ip -4 -o addr show dev "$LAB_IFACE"
else
  addr_out="$(ip -4 -o addr show dev "$LAB_IFACE" 2>/dev/null || true)"
  if [[ "$addr_out" != *" inet ${LAB_DST_IP}/"* ]]; then
    printf 'CẢNH BÁO: card %s không có địa chỉ %s; đây có thể không phải ps-target.\n' "$LAB_IFACE" "$LAB_DST_IP" >&2
  fi
fi

lab_start_http 80 sudo
lab_start_http 8080 nosudo
# Chín cổng http phụ 8081..8089 cho normal-multi-slow/normal-multi-fast (không cần sudo vì cổng lớn hơn 1024).
for extra_port in 8081 8082 8083 8084 8085 8086 8087 8088 8089; do
  lab_start_http "$extra_port" nosudo
done

# Dọn luật cũ của smoke test (9000:9010) nếu còn: luật mới 9000:9199 đã bao trùm.
if lab_dry; then
  lab_exec sudo iptables -C INPUT -p tcp --dport "$OLD_SMOKE_RANGE" -j DROP
  printf '[CHẠY KHÔ] (nếu luật trên tồn tại) sudo iptables -D INPUT -p tcp --dport %s -j DROP\n' "$OLD_SMOKE_RANGE"
elif sudo iptables -C INPUT -p tcp --dport "$OLD_SMOKE_RANGE" -j DROP 2>/dev/null; then
  sudo iptables -D INPUT -p tcp --dport "$OLD_SMOKE_RANGE" -j DROP
  printf 'Đã xóa luật cũ của smoke test: DROP tcp dport %s.\n' "$OLD_SMOKE_RANGE"
fi

# Thêm luật lọc cổng 9000-9199 CHỈ khi chưa có (idempotent).
if lab_dry; then
  lab_exec sudo iptables -C INPUT -p tcp --dport "$FILTERED_RANGE" -j DROP
  printf '[CHẠY KHÔ] (nếu luật trên chưa có) %s\n' \
    "$(lab_quote sudo iptables -A INPUT -p tcp --dport "$FILTERED_RANGE" -j DROP)"
elif sudo iptables -C INPUT -p tcp --dport "$FILTERED_RANGE" -j DROP 2>/dev/null; then
  printf 'Luật DROP tcp dport %s đã có, không thêm lần nữa.\n' "$FILTERED_RANGE"
else
  sudo iptables -A INPUT -p tcp --dport "$FILTERED_RANGE" -j DROP
  printf 'Đã thêm luật: DROP tcp dport %s (cổng lọc của lab).\n' "$FILTERED_RANGE"
fi

printf '\n--- Cổng đang lắng nghe (ss -ltn) ---\n'
lab_exec ss -ltn
if lab_dry; then
  printf '[CHẠY KHÔ] (nếu ss không thấy :22 sẽ cảnh báo và gợi ý: sudo systemctl start ssh; script không tự bật ssh)\n'
else
  lab_check_ssh_listening
fi
printf '\n--- Luật INPUT (iptables -L INPUT -n -v) ---\n'
lab_exec sudo iptables -L INPUT -n -v
printf '\nXong. Kiểm tra: cổng 22/80/8080 và 8081-8089 lắng nghe, luật DROP %s có mặt, rồi chạy target_capture.sh <run_id>.\n' "$FILTERED_RANGE"
