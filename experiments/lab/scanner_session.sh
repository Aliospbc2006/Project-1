#!/usr/bin/env bash
# Chạy MỘT phiên thu dữ liệu lab trên ps-scanner (P09). Công cụ lab trong terminal Kali, KHÔNG phải CLI của ứng dụng.
#
# Cách dùng:   scanner_session.sh <set> <scenario> <letter>
#   set      : dev hoặc test
#   scenario : tên trong danh mục scenarios.sh (ví dụ scan-closed-8p-5pps, normal-web)
#   letter   : MỘT chữ cái a-z để phân biệt các lần chạy lại cùng kịch bản
#   run_id   = <set>_<scenario>_<letter>
#
# Trước khi chạy: trên ps-target đã chạy target_prepare.sh và target_capture.sh <run_id> (đang bắt gói).
# Chế độ khô: LAB_DRY_RUN=1 chỉ IN các lệnh sẽ chạy, không gọi nmap/curl/iptables/..., không tạo thư mục phiên.
# Biến môi trường được phép: LAB_DRY_RUN, LAB_SESSIONS_DIR (mặc định ~/sessions), LAB_ALLOW_CLOCK_SKEW=1.
# Nguồn và đích KHÔNG nhận từ đối số hay biến môi trường: chúng là hằng số bên dưới.
#
# LƯU Ý VỀ RÀO CHẮN: luật `iptables -A OUTPUT -o eth0 -p tcp --syn -j DROP` chỉ là lớp bảo vệ BỔ SUNG, KHÔNG phải rào
# chắn tuyệt đối (nmap có thể gửi gói ở tầng Ethernet và đi vòng netfilter). Rào chắn thật là: đích cứng 192.168.56.20
# + `-e eth1` trong mọi lệnh nmap + kiểm tra eth1 đang giữ địa chỉ 192.168.56.10 + chỉ chạy kịch bản trong danh mục.
#
# Thứ tự: kiểm tra an toàn -> hỏi đã bắt gói bên target chưa -> sudo -v (để sudo không hỏi mật khẩu giữa chừng làm lệch
# scan_start_ns) -> ghi chrony -> chờ PRE_ROLL_S -> ghi scan_start_ns -> chạy lệnh kịch bản (log vào command.log) ->
# ghi scan_end_ns -> ghi scanner.json -> chờ QUIET_TAIL_S -> gửi MỘT gói ping đánh dấu -> chờ MARKER_FLUSH_S (3 giây, để
# tcpdump kịp ghi gói đó vào PCAP) -> nhắc dừng tcpdump bên target.
#
# Gói ping đánh dấu (ICMP, không phải TCP) rất quan trọng: detector TRW phân biệt TIMEOUT với CENSORED bằng thời điểm gói
# CUỐI CÙNG TRONG PCAP. Cổng lọc không có phản hồi; nếu sau SYN cuối không còn gói nào thì mọi lần thử bị coi là CENSORED
# và TRW mù hoàn toàn (SW/CUSUM thì không), làm so sánh giữa các thuật toán bất công. QUIET_TAIL_S (20 giây) lớn hơn nhiều
# mức tối thiểu 3,05 giây sau SYN cuối (timeout TRW lớn nhất 3 giây + dung sai 0,05 giây) nên ping nằm đủ muộn.
# experiments/lab_collect.py loại run nếu gói cuối của PCAP không muộn hơn SYN cuối ít nhất 3,05 giây.
#
# scanner.json (schema portscan-session-1, side "scanner") gồm các khóa: schema, side, run_id, set_name,
# scenario_name, scenario{kind,ports,rate_pps,port_state}, command, exit_code, scan_start_ns, scan_end_ns,
# pre_roll_s, quiet_tail_s, src, dst, interface, hostname, chrony_offset_s, chrony_system_time,
# chrony_leap_status, allow_clock_skew, command_log_sha256, tool_versions{nmap,curl}.
# Mốc thời gian là số nguyên nano-giây epoch theo đồng hồ của ps-scanner.

set -euo pipefail

# --- Hằng số an toàn: cố định, không đọc từ đối số/môi trường (gán đè cả biến môi trường bên ngoài) ---
readonly LAB_SRC_IP="192.168.56.10"      # chỉ ps-scanner được phép quét
readonly LAB_DST_IP="192.168.56.20"      # chỉ ps-target là đích
readonly LAB_IFACE="eth1"                # card host-only dùng cho thí nghiệm
readonly LAB_MGMT_IFACE="eth0"           # card NAT quản lý, KHÔNG được để SYN lọt ra đây
# Chờ trước khi quét để capture bên target có đoạn nền (traffic trước scan).
readonly PRE_ROLL_S=5
# Chờ sau khi quét xong để detector TRW có đủ thời gian đóng các lần thử còn treo. Phải LỚN HƠN timeout TRW lớn
# nhất của lưới tham số (3 giây) cộng dư cho độ lệch đồng hồ và độ trễ dừng tcpdump; 20 giây là dư rộng.
readonly QUIET_TAIL_S=20
# Chờ SAU gói ping đánh dấu rồi mới nhắc dừng tcpdump: libpcap/tcpdump giao gói theo khối (timeout đọc khoảng 1 giây) nên gói
# ICMP có thể chưa vào PCAP ngay khi ping trả về. 3 giây = hơn 1 giây flush của libpcap + dư cho độ trễ của người dùng.
readonly MARKER_FLUSH_S=3
# Độ lệch chrony tối đa cho phép: 0,05 giây, đổi sang nano-giây để so sánh bằng số nguyên.
readonly CLOCK_SKEW_MAX_NS=50000000
readonly SESSION_SCHEMA="portscan-session-1"
readonly MAX_RUN_ID_LENGTH=80

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scenarios.sh
source "$SCRIPT_DIR/scenarios.sh"

# ---------------------------------------------------------------------------
# Hàm phụ
# ---------------------------------------------------------------------------
die() {
  printf 'LỖI: %s\n' "$*" >&2
  exit 2
}

# Thoát chuỗi thành nội dung JSON hợp lệ (không gồm dấu nháy bao ngoài): \ " và ký tự điều khiển được thoát.
lab_json_str() {
  local s="$1" out="" ch code i
  local plain_re='^[A-Za-z0-9 _./:=,+@%()-]*$'
  if [[ "$s" =~ $plain_re ]]; then
    printf '%s' "$s"
    return 0
  fi
  for (( i = 0; i < ${#s}; i++ )); do
    ch="${s:i:1}"
    case "$ch" in
      '"') out+='\"' ;;
      '\') out+='\\' ;;
      $'\n') out+='\n' ;;
      $'\r') out+='\r' ;;
      $'\t') out+='\t' ;;
      *)
        printf -v code '%d' "'$ch"
        if (( code < 32 )); then
          printf -v ch '\\u%04x' "$code"
        fi
        out+="$ch"
        ;;
    esac
  done
  printf '%s' "$out"
}

# Số nguyên không âm cho JSON (từ chối mọi thứ khác để JSON luôn hợp lệ).
lab_json_int() {
  local re='^[0-9]+$'
  [[ "$1" =~ $re ]] || die "giá trị '$1' không phải số nguyên không âm."
  printf '%s' "$1"
}

# Số thập phân không âm cho JSON (ví dụ 0.5), hoặc null nếu rỗng.
lab_json_decimal_or_null() {
  local re='^[0-9]+(\.[0-9]+)?$'
  if [[ -z "$1" ]]; then
    printf 'null'
    return 0
  fi
  [[ "$1" =~ $re ]] || die "giá trị '$1' không phải số thập phân không âm."
  printf '%s' "$1"
}

# Đổi số thập phân "0.000012345" (giây) sang nano-giây nguyên.
lab_decimal_to_ns() {
  local text="$1" int_part frac_part
  int_part="${text%%.*}"
  frac_part=""
  if [[ "$text" == *.* ]]; then
    frac_part="${text#*.}"
  fi
  frac_part="${frac_part}000000000"
  frac_part="${frac_part:0:9}"
  printf '%s' "$(( 10#$int_part * 1000000000 + 10#$frac_part ))"
}

# Đọc `chronyc tracking` -> CHRONY_OFFSET_S (giây, tuyệt đối), CHRONY_SYSTEM_TIME (dòng gốc), CHRONY_LEAP.
CHRONY_OFFSET_S=""
CHRONY_SYSTEM_TIME=""
CHRONY_LEAP=""
lab_read_chrony() {
  local out line
  local offset_re='^System time[[:space:]]*:[[:space:]]*([0-9]+\.[0-9]+)[[:space:]]+seconds'
  local leap_re='^Leap status[[:space:]]*:[[:space:]]*(.+)$'
  CHRONY_OFFSET_S=""
  CHRONY_SYSTEM_TIME=""
  CHRONY_LEAP=""
  if lab_dry; then
    lab_exec chronyc tracking
    CHRONY_OFFSET_S="0.000000000"
    CHRONY_SYSTEM_TIME="(giá trị mẫu của chế độ khô)"
    CHRONY_LEAP="Normal"
    return 0
  fi
  out="$(chronyc tracking 2>/dev/null || true)"
  while IFS= read -r line; do
    if [[ "$line" =~ $offset_re ]]; then
      CHRONY_OFFSET_S="${BASH_REMATCH[1]}"
      CHRONY_SYSTEM_TIME="${line#*:}"
      CHRONY_SYSTEM_TIME="${CHRONY_SYSTEM_TIME#"${CHRONY_SYSTEM_TIME%%[![:space:]]*}"}"
    elif [[ "$line" =~ $leap_re ]]; then
      CHRONY_LEAP="${BASH_REMATCH[1]}"
    fi
  done <<< "$out"
}

# Kiểm tra an toàn của chế độ thật; bất kỳ điều kiện nào sai thì từ chối chạy (thoát khác 0).
lab_check_safety() {
  local addr_out offset_ns
  command -v ip >/dev/null 2>&1 || die "không có lệnh 'ip' để kiểm tra card mạng."
  # ping gửi gói ICMP đánh dấu cuối phiên (xem đầu tệp); thiếu ping thì run cổng lọc sẽ bị lab_collect loại, nên từ chối sớm.
  command -v ping >/dev/null 2>&1 || die "không có lệnh 'ping' để gửi gói đánh dấu cuối phiên (cài iputils-ping)."
  addr_out="$(ip -4 -o addr show dev "$LAB_IFACE" 2>/dev/null || true)"
  if [[ "$addr_out" != *" inet ${LAB_SRC_IP}/"* ]]; then
    die "card ${LAB_IFACE} không có địa chỉ ${LAB_SRC_IP}; đây có thể không phải ps-scanner. Từ chối chạy."
  fi
  # Lớp bảo vệ bổ sung (không phải rào tuyệt đối, xem ghi chú đầu tệp): SYN ra card quản lý phải bị chặn.
  if ! sudo iptables -C OUTPUT -o "$LAB_MGMT_IFACE" -p tcp --syn -j DROP 2>/dev/null; then
    die "thiếu luật chốt chặn bổ sung. Chạy: sudo iptables -A OUTPUT -o ${LAB_MGMT_IFACE} -p tcp --syn -j DROP rồi thử lại."
  fi
  lab_read_chrony
  if [[ -z "$CHRONY_OFFSET_S" || "$CHRONY_LEAP" != "Normal" ]]; then
    lab_skew_refuse "không đọc được độ lệch chrony hoặc Leap status khác Normal (đọc được: '${CHRONY_LEAP}')."
  else
    offset_ns="$(lab_decimal_to_ns "$CHRONY_OFFSET_S")"
    if (( offset_ns > CLOCK_SKEW_MAX_NS )); then
      lab_skew_refuse "độ lệch chrony ${CHRONY_OFFSET_S} giây lớn hơn 0,05 giây."
    fi
  fi
  case "$SC_KIND" in
    scan) command -v nmap >/dev/null 2>&1 || die "không có nmap trên máy này." ;;
    normal) command -v curl >/dev/null 2>&1 || die "không có curl trên máy này." ;;
  esac
}

ALLOW_CLOCK_SKEW=false
lab_skew_refuse() {
  if [[ "${LAB_ALLOW_CLOCK_SKEW:-0}" == "1" ]]; then
    ALLOW_CLOCK_SKEW=true
    printf 'CẢNH BÁO: %s Vẫn chạy vì LAB_ALLOW_CLOCK_SKEW=1; việc này được ghi vào scanner.json.\n' "$1" >&2
    return 0
  fi
  die "$1 Từ chối chạy (đồng bộ lại chrony, hoặc đặt LAB_ALLOW_CLOCK_SKEW=1 nếu chấp nhận rủi ro)."
}

# Phiên bản công cụ (dòng đầu của --version); không có thì trả "không có".
lab_tool_version() {
  local out
  if lab_dry; then
    printf '(chế độ khô)'
    return 0
  fi
  out="$("$1" --version 2>/dev/null | head -n 1 || true)"
  printf '%s' "${out:-không có}"
}

# In nội dung scanner.json ra stdout. Tham số theo thứ tự: exit_code scan_start_ns scan_end_ns log_sha256 nmap_ver curl_ver
lab_scanner_json() {
  local exit_code="$1" start_ns="$2" end_ns="$3" log_sha="$4" nmap_ver="$5" curl_ver="$6" host
  if lab_dry; then host="dry-run"; else host="$(uname -n)"; fi
  printf '{\n'
  printf '  "schema": "%s",\n' "$SESSION_SCHEMA"
  printf '  "side": "scanner",\n'
  printf '  "run_id": "%s",\n' "$(lab_json_str "$RUN_ID")"
  printf '  "set_name": "%s",\n' "$(lab_json_str "$SET_NAME")"
  printf '  "scenario_name": "%s",\n' "$(lab_json_str "$SC_NAME")"
  printf '  "scenario": {"kind": "%s", "ports": %s, "rate_pps": %s, "port_state": "%s"},\n' \
    "$(lab_json_str "$SC_KIND")" "$(lab_json_int "$SC_PORTS")" "$(lab_json_decimal_or_null "$SC_RATE")" \
    "$(lab_json_str "$SC_STATE")"
  printf '  "command": "%s",\n' "$(lab_json_str "$SC_COMMAND_TEXT")"
  printf '  "exit_code": %s,\n' "$(lab_json_int "$exit_code")"
  printf '  "scan_start_ns": %s,\n' "$(lab_json_int "$start_ns")"
  printf '  "scan_end_ns": %s,\n' "$(lab_json_int "$end_ns")"
  printf '  "pre_roll_s": %s,\n' "$(lab_json_int "$PRE_ROLL_S")"
  printf '  "quiet_tail_s": %s,\n' "$(lab_json_int "$QUIET_TAIL_S")"
  printf '  "src": "%s",\n' "$LAB_SRC_IP"
  printf '  "dst": "%s",\n' "$LAB_DST_IP"
  printf '  "interface": "%s",\n' "$LAB_IFACE"
  printf '  "hostname": "%s",\n' "$(lab_json_str "$host")"
  printf '  "chrony_offset_s": %s,\n' "$(lab_json_decimal_or_null "$CHRONY_OFFSET_S")"
  printf '  "chrony_system_time": "%s",\n' "$(lab_json_str "$CHRONY_SYSTEM_TIME")"
  printf '  "chrony_leap_status": "%s",\n' "$(lab_json_str "$CHRONY_LEAP")"
  printf '  "allow_clock_skew": %s,\n' "$ALLOW_CLOCK_SKEW"
  printf '  "command_log_sha256": "%s",\n' "$(lab_json_str "$log_sha")"
  printf '  "tool_versions": {"nmap": "%s", "curl": "%s"}\n' "$(lab_json_str "$nmap_ver")" \
    "$(lab_json_str "$curl_ver")"
  printf '}\n'
}

# Hỏi người dùng đã bật bắt gói bên target chưa; chỉ trả 0 khi gõ đúng "co" (chế độ thật).
lab_confirm_capture() {
  local answer=""
  read -r -p "Đã bắt gói bên target chưa? (gõ co để tiếp tục) " answer || answer=""
  [[ "$answer" == "co" ]]
}

# In đích chép các tệp về Windows (bố cục mà experiments/lab_collect.py đọc).
lab_print_copy_help() {
  printf '\nSau khi target_capture.sh báo xong, chép về Windows (thư mục dự án):\n'
  printf '  ps-scanner %s/scanner.json  -> data/raw/lab/sessions/%s/scanner.json\n' "$SESSION_DIR" "$RUN_ID"
  printf '  ps-scanner %s/command.log   -> data/raw/lab/sessions/%s/command.log\n' "$SESSION_DIR" "$RUN_ID"
  printf '  ps-target  ~/captures/%s.target.json -> data/raw/lab/sessions/%s/target.json  (ĐỔI TÊN, bỏ phần run_id)\n' "$RUN_ID" "$RUN_ID"
  printf '  ps-target  ~/captures/%s.pcap -> data/raw/lab/%s/%s.pcap\n' "$RUN_ID" "$SET_NAME" "$RUN_ID"
}

# Chạy lệnh/hàm của kịch bản (không dùng eval; chỉ mảng SC_CMD hoặc hàm có tên cố định trong danh mục).
lab_run_scenario() {
  if [[ -n "$SC_RUNNER" ]]; then
    "$SC_RUNNER"
  else
    lab_exec "${SC_CMD[@]}"
  fi
}

# ---------------------------------------------------------------------------
# Chương trình chính
# ---------------------------------------------------------------------------
if (( $# != 3 )); then
  die "cách dùng: scanner_session.sh <dev|test> <tên_kịch_bản> <chữ_cái a-z>"
fi
SET_NAME="$1"
SCENARIO="$2"
LETTER="$3"

[[ "$SET_NAME" == "dev" || "$SET_NAME" == "test" ]] || die "set phải là 'dev' hoặc 'test', nhận '${SET_NAME}'."
letter_re='^[a-z]$'
[[ "$LETTER" =~ $letter_re ]] || die "chữ cái phân biệt phải là đúng một ký tự a-z, nhận '${LETTER}'."
lab_scenario_load "$SCENARIO" || die "kịch bản '${SCENARIO}' không có trong danh mục (xem scenarios.sh)."

RUN_ID="${SET_NAME}_${SC_NAME}_${LETTER}"
run_id_re='^[A-Za-z0-9_][A-Za-z0-9_.-]*$'
if (( ${#RUN_ID} > MAX_RUN_ID_LENGTH )) || [[ ! "$RUN_ID" =~ $run_id_re ]]; then
  die "run_id '${RUN_ID}' không hợp lệ (chỉ chữ, số, '-', '_', '.', tối đa ${MAX_RUN_ID_LENGTH} ký tự, không bắt đầu bằng '.')."
fi

SESSIONS_DIR="${LAB_SESSIONS_DIR:-${HOME:?biến HOME chưa đặt}/sessions}"
SESSION_DIR="${SESSIONS_DIR}/${RUN_ID}"
if [[ -e "$SESSION_DIR" || -L "$SESSION_DIR" ]]; then
  die "thư mục phiên đã tồn tại, không ghi đè: ${SESSION_DIR} (đổi chữ cái cuối của run_id)."
fi
LOG_FILE="${SESSION_DIR}/command.log"

printf 'Phiên: %s\n' "$RUN_ID"
printf 'Kịch bản: %s (kind=%s, ports=%s, rate_pps=%s, port_state=%s)\n' "$SC_NAME" "$SC_KIND" "$SC_PORTS" \
  "$SC_RATE" "$SC_STATE"
printf 'Thời lượng ước tính của kịch bản: khoảng %s giây (+ %s giây chờ trước, + %s giây chờ sau). Đây là ƯỚC TÍNH, thực tế có thể lâu hơn.\n' \
  "$SC_DURATION_S" "$PRE_ROLL_S" "$QUIET_TAIL_S"
printf 'Nguồn %s -> đích %s qua %s (cố định).\n' "$LAB_SRC_IP" "$LAB_DST_IP" "$LAB_IFACE"

if lab_dry; then
  printf '[CHẠY KHÔ] Chỉ in lệnh, không chạy lệnh thật và KHÔNG tạo thư mục phiên.\n'
  lab_exec ip -4 -o addr show dev "$LAB_IFACE"
  lab_exec sudo iptables -C OUTPUT -o "$LAB_MGMT_IFACE" -p tcp --syn -j DROP
  lab_read_chrony
  lab_exec mkdir -p "$SESSIONS_DIR"
  lab_exec mkdir "$SESSION_DIR"
  printf '[CHẠY KHÔ] Chế độ thật sẽ hỏi: "Đã bắt gói bên target chưa? (gõ co để tiếp tục)". Hãy chuẩn bị sẵn target_capture.sh %s trên ps-target.\n' "$RUN_ID"
  lab_exec sudo -v
  lab_sleep "$PRE_ROLL_S"
  lab_exec date +%s%N
  lab_run_scenario
  lab_exec date +%s%N
  lab_exec sha256sum "$LOG_FILE"
  printf '[CHẠY KHÔ] Nội dung %s/scanner.json sẽ là (giá trị mẫu):\n' "$SESSION_DIR"
  printf '=== BẮT ĐẦU scanner.json ===\n'
  lab_scanner_json 0 0 0 "0000000000000000000000000000000000000000000000000000000000000000" "(chế độ khô)" "(chế độ khô)"
  printf '=== KẾT THÚC scanner.json ===\n'
  lab_sleep "$QUIET_TAIL_S"
  lab_exec ping -c 1 -W 2 -I "$LAB_SRC_IP" "$LAB_DST_IP"
  printf '[CHẠY KHÔ] Chế độ thật chờ %s giây sau ping để tcpdump kịp ghi gói đánh dấu rồi mới nhắc dừng.\n' "$MARKER_FLUSH_S"
  lab_sleep "$MARKER_FLUSH_S"
  printf 'BÂY GIỜ dừng tcpdump bên target (Ctrl+C)\n'
  lab_print_copy_help
  exit 0
fi

# --- Chế độ thật ---
lab_check_safety
lab_confirm_capture || die "chưa xác nhận bắt gói bên target; đã hủy, chưa tạo gì."
# Xin quyền sudo NGAY BÂY GIỜ (tiền cảnh): nếu sudo hỏi mật khẩu giữa chừng thì scan_start_ns bị lệch và nmap bị trễ.
sudo -v || die "không lấy được quyền sudo; đã hủy, chưa tạo gì."
mkdir -p "$SESSIONS_DIR"
mkdir "$SESSION_DIR"      # không dùng -p: nếu thư mục vừa xuất hiện thì lệnh này lỗi và script dừng
{
  printf '# run_id: %s\n' "$RUN_ID"
  printf '# lệnh: %s\n' "$SC_COMMAND_TEXT"
} > "$LOG_FILE"

NMAP_VERSION="$(lab_tool_version nmap)"
CURL_VERSION="$(lab_tool_version curl)"

printf 'Đang chờ %s giây (pre-roll) để target có đoạn nền...\n' "$PRE_ROLL_S"
sleep "$PRE_ROLL_S"

SCAN_START_NS="$(date +%s%N)"
set +e
lab_run_scenario 2>&1 | tee -a "$LOG_FILE"
EXIT_CODE="${PIPESTATUS[0]}"
set -e
SCAN_END_NS="$(date +%s%N)"

LOG_SHA256="$(sha256sum "$LOG_FILE")"
LOG_SHA256="${LOG_SHA256%% *}"

lab_scanner_json "$EXIT_CODE" "$SCAN_START_NS" "$SCAN_END_NS" "$LOG_SHA256" "$NMAP_VERSION" "$CURL_VERSION" \
  > "${SESSION_DIR}/scanner.json.tmp"
mv "${SESSION_DIR}/scanner.json.tmp" "${SESSION_DIR}/scanner.json"

if (( EXIT_CODE != 0 )); then
  printf 'CẢNH BÁO: lệnh kịch bản thoát với mã %s; run này sẽ bị lab_collect loại.\n' "$EXIT_CODE" >&2
fi
printf 'Đã ghi %s/scanner.json. Chờ thêm %s giây (quiet tail) trước khi dừng capture...\n' "$SESSION_DIR" "$QUIET_TAIL_S"
sleep "$QUIET_TAIL_S"
# Gói đánh dấu CUỐI quiet tail (đã chờ đủ >= 3,05 giây sau SYN cuối): ICMP không phải TCP nên parser bỏ qua nhưng nó vẫn
# là gói cuối của PCAP, giúp TRW phân biệt TIMEOUT với CENSORED. Đích và nguồn là hằng số cứng; chỉ MỘT gói.
if ! ping -c 1 -W 2 -I "$LAB_SRC_IP" "$LAB_DST_IP" >/dev/null 2>&1; then
  printf 'CẢNH BÁO: ping đánh dấu không thành công; PCAP có thể thiếu gói cuối và lab_collect sẽ loại run nếu cổng lọc không có gói nào sau SYN cuối.\n' >&2
fi
# Chờ tcpdump bên target ghi gói đánh dấu vào PCAP (xem MARKER_FLUSH_S) rồi mới bảo dừng; dừng quá sớm thì gói ICMP có thể
# chưa vào PCAP và run cổng lọc bị lab_collect loại.
printf 'Đã gửi gói đánh dấu; đợi %s giây để tcpdump bên target ghi nốt gói này...\n' "$MARKER_FLUSH_S"
sleep "$MARKER_FLUSH_S"
printf 'BÂY GIỜ dừng tcpdump bên target (Ctrl+C)\n'
lab_print_copy_help
exit "$(( EXIT_CODE != 0 ? 1 : 0 ))"
