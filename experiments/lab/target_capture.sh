#!/usr/bin/env bash
# Bắt gói cho MỘT phiên lab trên ps-target (P09). Công cụ lab trong terminal Kali, KHÔNG phải CLI của ứng dụng.
#
# Cách dùng:   target_capture.sh <run_id>
#   run_id phải trùng với run_id mà scanner_session.sh in ra (dạng <dev|test>_<scenario>_<chữ cái>).
#
# Việc làm: tạo ~/captures/<run_id>.pcap bằng `sudo tcpdump -i eth1 -s 0 -nn -Z root -w ...` (chạy nền có kiểm soát),
# đợi bạn nhấn Ctrl+C, đợi tcpdump ghi xong, rồi ghi ~/captures/<run_id>.target.json (schema portscan-session-1,
# side "target"). Từ chối nếu PCAP hoặc target.json đã tồn tại (không ghi đè).
# Chế độ khô: LAB_DRY_RUN=1 chỉ IN lệnh, không chạy tcpdump, không tạo tệp.
# Biến môi trường được phép: LAB_DRY_RUN, LAB_CAPTURES_DIR (mặc định ~/captures).
# Dừng tcpdump có giới hạn thời gian: SIGINT (chờ tối đa 15 giây) -> SIGTERM (10 giây) -> SIGKILL, gửi bằng `sudo kill` tới PID
# tcpdump thật; nếu phải ép dừng thì run bị đánh dấu KHÔNG hợp lệ (không ghi target.json, thoát mã 3). Các biến
# LAB_STOP_INT_WAIT_S / LAB_STOP_TERM_WAIT_S / LAB_STOP_SUDO_PROMPT_WAIT_S chỉ dùng để thử nghiệm (số nguyên 0-9999).
#
# target.json gồm các khóa: schema, side, run_id, interface, capture_start_ns, capture_stop_ns, tcpdump_version,
# hostname, chrony_offset_s, chrony_system_time, chrony_leap_status, pcap_file, pcap_sha256, pcap_size_bytes.
# Mốc thời gian là số nguyên nano-giây epoch theo đồng hồ của ps-target (cùng đồng hồ với mốc gói trong PCAP).
#
# Lưu ý: các hàm phụ (lab_dry, lab_quote, lab_exec, lab_json_*, chrony) được chép lại ở mỗi script vì ba script
# lab phải chạy độc lập trên máy của mình mà không cần tệp chung.

set -euo pipefail

readonly LAB_DST_IP="192.168.56.20"     # địa chỉ của ps-target trên card thí nghiệm
readonly LAB_IFACE="eth1"               # chỉ bắt trên card host-only, KHÔNG dùng -i any
readonly SESSION_SCHEMA="portscan-session-1"
readonly MAX_RUN_ID_LENGTH=80
readonly CLOCK_SKEW_MAX_NS=50000000     # 0,05 giây

die() {
  printf 'LỖI: %s\n' "$*" >&2
  exit 2
}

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

lab_json_int() {
  local re='^[0-9]+$'
  [[ "$1" =~ $re ]] || die "giá trị '$1' không phải số nguyên không âm."
  printf '%s' "$1"
}

lab_json_decimal_or_null() {
  local re='^[0-9]+(\.[0-9]+)?$'
  if [[ -z "$1" ]]; then
    printf 'null'
    return 0
  fi
  [[ "$1" =~ $re ]] || die "giá trị '$1' không phải số thập phân không âm."
  printf '%s' "$1"
}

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

# In nội dung target.json ra stdout. Tham số: start_ns stop_ns tcpdump_version pcap_sha256 pcap_size
lab_target_json() {
  local start_ns="$1" stop_ns="$2" version="$3" sha="$4" size="$5" host
  if lab_dry; then host="dry-run"; else host="$(uname -n)"; fi
  printf '{\n'
  printf '  "schema": "%s",\n' "$SESSION_SCHEMA"
  printf '  "side": "target",\n'
  printf '  "run_id": "%s",\n' "$(lab_json_str "$RUN_ID")"
  printf '  "interface": "%s",\n' "$LAB_IFACE"
  printf '  "capture_start_ns": %s,\n' "$(lab_json_int "$start_ns")"
  printf '  "capture_stop_ns": %s,\n' "$(lab_json_int "$stop_ns")"
  printf '  "tcpdump_version": "%s",\n' "$(lab_json_str "$version")"
  printf '  "hostname": "%s",\n' "$(lab_json_str "$host")"
  printf '  "chrony_offset_s": %s,\n' "$(lab_json_decimal_or_null "$CHRONY_OFFSET_S")"
  printf '  "chrony_system_time": "%s",\n' "$(lab_json_str "$CHRONY_SYSTEM_TIME")"
  printf '  "chrony_leap_status": "%s",\n' "$(lab_json_str "$CHRONY_LEAP")"
  printf '  "pcap_file": "%s",\n' "$(lab_json_str "${RUN_ID}.pcap")"
  printf '  "pcap_sha256": "%s",\n' "$(lab_json_str "$sha")"
  printf '  "pcap_size_bytes": %s\n' "$(lab_json_int "$size")"
  printf '}\n'
}

# ---------------------------------------------------------------------------
# Chương trình chính
# ---------------------------------------------------------------------------
if (( $# != 1 )); then
  die "cách dùng: target_capture.sh <run_id>   (run_id lấy từ scanner_session.sh)"
fi
RUN_ID="$1"
run_id_re='^(dev|test)_[A-Za-z0-9_][A-Za-z0-9_.-]*$'
if (( ${#RUN_ID} > MAX_RUN_ID_LENGTH )) || [[ ! "$RUN_ID" =~ $run_id_re ]]; then
  die "run_id '${RUN_ID}' không hợp lệ (dạng dev_... hoặc test_..., chỉ chữ, số, '-', '_', '.', tối đa ${MAX_RUN_ID_LENGTH} ký tự)."
fi

CAPTURES_DIR="${LAB_CAPTURES_DIR:-${HOME:?biến HOME chưa đặt}/captures}"
PCAP_FILE="${CAPTURES_DIR}/${RUN_ID}.pcap"
JSON_FILE="${CAPTURES_DIR}/${RUN_ID}.target.json"
# In đích chép các tệp về Windows (bố cục mà experiments/lab_collect.py đọc).
lab_print_copy_help() {
  printf '\nSau khi xong, chép về Windows (thư mục dự án):\n'
  printf '  ps-target  %s -> data/raw/lab/%s/%s.pcap\n' "$PCAP_FILE" "${RUN_ID%%_*}" "$RUN_ID"
  printf '  ps-target  %s -> data/raw/lab/sessions/%s/target.json  (ĐỔI TÊN, bỏ phần run_id)\n' "$JSON_FILE" "$RUN_ID"
  printf '  ps-scanner ~/sessions/%s/scanner.json và command.log -> data/raw/lab/sessions/%s/\n' "$RUN_ID" "$RUN_ID"
}

for existing in "$PCAP_FILE" "$JSON_FILE"; do
  if [[ -e "$existing" || -L "$existing" ]]; then
    die "tệp đã tồn tại, không ghi đè: ${existing} (đổi chữ cái cuối của run_id hoặc chuyển tệp cũ đi chỗ khác)."
  fi
done

printf 'Phiên: %s\n' "$RUN_ID"
printf 'Sẽ bắt gói trên %s của ps-target (%s) vào %s\n' "$LAB_IFACE" "$LAB_DST_IP" "$PCAP_FILE"
printf 'HƯỚNG DẪN: chạy scanner_session.sh bên ps-scanner. KHÔNG nhấn Ctrl+C ở đây cho tới khi scanner in dòng "BÂY GIỜ dừng tcpdump bên target (Ctrl+C)".\n'

if lab_dry; then
  printf '[CHẠY KHÔ] Chỉ in lệnh, không chạy tcpdump và KHÔNG tạo tệp nào.\n'
  lab_exec ip -4 -o addr show dev "$LAB_IFACE"
  lab_exec mkdir -p "$CAPTURES_DIR"
  lab_exec sudo -v
  lab_read_chrony
  lab_exec date +%s%N
  lab_exec sudo tcpdump -i "$LAB_IFACE" -s 0 -nn -Z root -w "$PCAP_FILE"
  printf '[CHẠY KHÔ] (đợi Ctrl+C, rồi tìm PID tcpdump thật và chạy: sudo kill -INT <pid>; sau 15 giây SIGTERM, sau 10 giây nữa SIGKILL và đánh dấu run KHÔNG hợp lệ)\n'
  lab_exec date +%s%N
  lab_exec sudo chmod 644 "$PCAP_FILE"
  lab_exec sha256sum "$PCAP_FILE"
  lab_exec stat -c %s "$PCAP_FILE"
  lab_exec tcpdump --version
  printf '[CHẠY KHÔ] Nội dung %s sẽ là (giá trị mẫu):\n' "$JSON_FILE"
  printf '=== BẮT ĐẦU target.json ===\n'
  lab_target_json 0 0 "(chế độ khô)" "0000000000000000000000000000000000000000000000000000000000000000" 0
  printf '=== KẾT THÚC target.json ===\n'
  lab_print_copy_help
  exit 0
fi

# --- Chế độ thật ---
command -v tcpdump >/dev/null 2>&1 || die "không có tcpdump trên máy này."
addr_out="$(ip -4 -o addr show dev "$LAB_IFACE" 2>/dev/null || true)"
if [[ "$addr_out" != *" inet ${LAB_DST_IP}/"* ]]; then
  die "card ${LAB_IFACE} không có địa chỉ ${LAB_DST_IP}; đây có thể không phải ps-target. Từ chối bắt gói."
fi
mkdir -p "$CAPTURES_DIR"

# Xin quyền sudo ở TIỀN CẢNH trước: nếu để `sudo tcpdump &` chạy nền thì lời nhắc mật khẩu có thể bị kẹt.
sudo -v || die "không lấy được quyền sudo; không thể chạy tcpdump."

lab_read_chrony
if [[ -n "$CHRONY_OFFSET_S" ]] && (( $(lab_decimal_to_ns "$CHRONY_OFFSET_S") > CLOCK_SKEW_MAX_NS )); then
  # lab_collect.py loại run khi một trong hai máy lệch > 0,05 giây hoặc Leap status khác Normal, TRỪ KHI scanner
  # chạy với LAB_ALLOW_CLOCK_SKEW=1: khi đó nó bỏ kiểm chrony của CẢ HAI máy (kể cả Leap status) và chỉ cảnh báo.
  printf 'CẢNH BÁO: độ lệch chrony của target là %s giây (> 0,05 giây). lab_collect sẽ loại run này, trừ khi scanner đặt LAB_ALLOW_CLOCK_SKEW=1 (khi đó chỉ cảnh báo, nhãn có thể lệch thời gian).\n' "$CHRONY_OFFSET_S" >&2
fi

STOP_REQUESTED=0
on_stop_signal() {
  STOP_REQUESTED=1
}
trap on_stop_signal INT TERM

# Thời gian chờ tối đa (giây) cho từng bước dừng tcpdump. Biến LAB_STOP_INT_WAIT_S / LAB_STOP_TERM_WAIT_S chỉ để THỬ
# NGHIỆM (rút ngắn thời gian chờ); đặt giá trị không phải số thì dùng mặc định. Không bao giờ chờ vô hạn.
# Đọc số giây từ biến môi trường có tên $1, mặc định $2. Chỉ nhận 1-4 chữ số thập phân; ép cơ số 10 (10#) vì bash coi số
# bắt đầu bằng 0 là BÁT PHÂN ("08" gây lỗi "value too great for base" và làm bash bỏ cả lệnh `if` bao quanh).
lab_seconds_from_env() {
  local value="${!1:-}" num_re='^[0-9]{1,4}$'
  if [[ "$value" =~ $num_re ]]; then
    printf '%s' "$(( 10#$value ))"
  else
    printf '%s' "$2"
  fi
}
STOP_INT_WAIT_S="$(lab_seconds_from_env LAB_STOP_INT_WAIT_S 15)"
STOP_TERM_WAIT_S="$(lab_seconds_from_env LAB_STOP_TERM_WAIT_S 10)"
STOP_KILL_WAIT_S=5
# Thời gian tối đa (giây) chờ người dùng gõ lại mật khẩu sudo khi quyền sudo đã hết hạn lúc cần gửi tín hiệu dừng.
SUDO_PROMPT_WAIT_S="$(lab_seconds_from_env LAB_STOP_SUDO_PROMPT_WAIT_S 10)"
SUDO_PROMPT_TRIED=0

# tcpdump (qua sudo) còn chạy không? Dùng bảng công việc của bash (`jobs -rp`) thay vì `kill -0`: sudo chạy với quyền root
# nên người dùng thường gửi `kill -0` tới nó bị từ chối (EPERM), khiến script tưởng tcpdump đã thoát.
lab_tcpdump_alive() {
  local running
  running="$(jobs -rp)"
  [[ $'\n'"$running"$'\n' == *$'\n'"$TCPDUMP_PID"$'\n'* ]]
}

# Tìm PID của tcpdump THẬT (con của sudo). $TCPDUMP_PID chỉ là PID của sudo; tín hiệu gửi tới sudo có thể không được chuyển
# tiếp. Không tìm được thì trả rỗng và dùng PID của sudo làm phương án dự phòng.
lab_find_tcpdump_pid() {
  local pid="" pattern num_re='^[0-9]+$'
  if command -v pgrep >/dev/null 2>&1; then
    # Đường 1: tcpdump là CON TRỰC TIẾP của sudo (sudo không bật use_pty).
    pid="$(pgrep -P "$TCPDUMP_PID" -x tcpdump 2>/dev/null | head -n 1 || true)"
    if [[ -z "$pid" ]]; then
      # Đường 2: sudo bật use_pty nên tcpdump là CHÁU của sudo (`pgrep -P` rỗng). Mẫu khớp ĐÚNG dòng lệnh của tcpdump của run
      # này: neo đầu dòng (loại `sudo tcpdump ...`), có đường dẫn PCAP đầy đủ của run và neo cuối dòng, nên không bao giờ
      # khớp tcpdump khác (run khác, card khác). Tuyệt đối không nới thành mẫu rộng như `tcpdump`.
      pattern="^([^ ]*/)?tcpdump -i ${LAB_IFACE} -s 0 -nn -Z root -w $(lab_ere_escape "$PCAP_FILE")\$"
      pid="$(pgrep -n -f -- "$pattern" 2>/dev/null | head -n 1 || true)"
    fi
  fi
  if [[ ! "$pid" =~ $num_re ]]; then
    pid=""
  fi
  printf '%s' "$pid"
}

# Thoát (escape) ký tự đặc biệt của biểu thức chính quy mở rộng (ERE) để dùng một chuỗi làm mẫu khớp nguyên văn.
lab_ere_escape() {
  local s="$1" out="" ch i
  for (( i = 0; i < ${#s}; i++ )); do
    ch="${s:i:1}"
    case "$ch" in
      '.'|'['|']'|'('|')'|'*'|'+'|'?'|'{'|'}'|'|'|'^'|'$'|'\') out+="\\$ch" ;;     # chỉ thoát đúng các ký tự đặc biệt của ERE
      *) out+="$ch" ;;
    esac
  done
  printf '%s' "$out"
}

# Gửi tín hiệu $1 (INT/TERM/KILL) tới PID $2 bằng sudo (tcpdump chạy bằng root nên người dùng thường không kill được).
# Trước hết dùng `sudo -n` (không hỏi mật khẩu). Nếu thất bại mà sudo cũng không còn hạn (timestamp hết hạn), hỏi lại mật
# khẩu ĐÚNG MỘT LẦN và có giới hạn SUDO_PROMPT_WAIT_S giây (`timeout --foreground` để lời nhắc vẫn đọc được từ bàn phím,
# rồi bỏ qua nếu không gõ kịp). Thiếu `timeout` thì không hỏi, chỉ hướng dẫn tự chạy tay. Không bao giờ chờ vô hạn; nếu tcpdump
# không thoát đúng hạn thì run bị đánh dấu KHÔNG hợp lệ như thường lệ (STOP_FORCED).
lab_signal() {
  sudo -n kill "-$1" "$2" 2>/dev/null && return 0
  sudo -n true 2>/dev/null && return 0          # sudo còn hạn: kill lỗi vì tiến trình đã thoát, không cần hỏi mật khẩu
  (( SUDO_PROMPT_TRIED == 0 )) || return 0
  SUDO_PROMPT_TRIED=1
  if command -v timeout >/dev/null 2>&1; then
    printf 'CẢNH BÁO: quyền sudo đã hết hạn. Hãy gõ lại mật khẩu trong %s giây để gửi tín hiệu dừng tcpdump (quá hạn sẽ bỏ qua và run bị đánh dấu KHÔNG hợp lệ).\n' \
      "$SUDO_PROMPT_WAIT_S" >&2
    timeout --foreground "$SUDO_PROMPT_WAIT_S" sudo kill "-$1" "$2" 2>/dev/null || true
  else
    printf 'CẢNH BÁO: quyền sudo đã hết hạn và máy không có lệnh timeout. Hãy tự chạy ở terminal khác: sudo kill -%s %s\n' "$1" "$2" >&2
  fi
}

# Chờ tối đa $1 giây cho tcpdump thoát. Trả 0 nếu đã thoát, 1 nếu quá hạn.
lab_wait_gone() {
  local deadline=$(( SECONDS + 10#$1 ))
  while lab_tcpdump_alive; do
    if (( SECONDS >= deadline )); then
      return 1
    fi
    sleep 1
  done
  return 0
}

# Dừng tcpdump có giới hạn thời gian: SIGINT (tcpdump ghi nốt rồi thoát) -> sau STOP_INT_WAIT_S giây SIGTERM ->
# sau STOP_TERM_WAIT_S giây SIGKILL. Cần tới TERM/KILL nghĩa là PCAP có thể cụt: đặt STOP_FORCED=1 (run KHÔNG hợp lệ).
STOP_FORCED=0
lab_stop_tcpdump() {
  printf '\nĐang dừng tcpdump (SIGINT) và chờ ghi nốt dữ liệu, tối đa %s giây...\n' "$STOP_INT_WAIT_S"
  lab_signal INT "$TCPDUMP_REAL_PID"
  if [[ "$TCPDUMP_REAL_PID" != "$TCPDUMP_PID" ]]; then
    lab_signal INT "$TCPDUMP_PID"
  fi
  if lab_wait_gone "$STOP_INT_WAIT_S"; then
    return 0
  fi
  STOP_FORCED=1
  printf 'CẢNH BÁO: tcpdump chưa thoát sau %s giây; gửi SIGTERM. PCAP có thể bị cụt nên run này sẽ KHÔNG hợp lệ.\n' "$STOP_INT_WAIT_S" >&2
  lab_signal TERM "$TCPDUMP_REAL_PID"
  if [[ "$TCPDUMP_REAL_PID" != "$TCPDUMP_PID" ]]; then
    lab_signal TERM "$TCPDUMP_PID"
  fi
  if lab_wait_gone "$STOP_TERM_WAIT_S"; then
    return 0
  fi
  printf 'CẢNH BÁO: tcpdump vẫn chưa thoát sau SIGTERM; gửi SIGKILL.\n' >&2
  lab_signal KILL "$TCPDUMP_REAL_PID"
  if [[ "$TCPDUMP_REAL_PID" != "$TCPDUMP_PID" ]]; then
    lab_signal KILL "$TCPDUMP_PID"
  fi
  lab_wait_gone "$STOP_KILL_WAIT_S"
}

CAPTURE_START_NS="$(date +%s%N)"          # lấy TRƯỚC khi chạy tcpdump, nên luôn sớm hơn gói đầu tiên
sudo tcpdump -i "$LAB_IFACE" -s 0 -nn -Z root -w "$PCAP_FILE" &
TCPDUMP_PID=$!

# Chờ một chút rồi kiểm tra tcpdump còn sống (lỗi quyền, sai card mạng... làm nó thoát ngay).
sleep 1
if ! lab_tcpdump_alive; then
  trap - INT TERM
  die "tcpdump đã thoát ngay sau khi chạy; xem thông báo lỗi phía trên."
fi
TCPDUMP_REAL_PID="$(lab_find_tcpdump_pid)"
TCPDUMP_REAL_PID="${TCPDUMP_REAL_PID:-$TCPDUMP_PID}"
printf 'Đang bắt gói (PID sudo %s, PID tcpdump %s). Nhấn Ctrl+C KHI scanner báo "BÂY GIỜ dừng tcpdump bên target (Ctrl+C)".\n' \
  "$TCPDUMP_PID" "$TCPDUMP_REAL_PID"

# Giai đoạn 1: chờ Ctrl+C (trap đặt STOP_REQUESTED=1 và làm `wait` trả về sớm) hoặc tcpdump tự thoát (lấy mã thoát).
# Ctrl+C KHÔNG tới được tcpdump (tiến trình nền của bash không nhận SIGINT bàn phím), nên giai đoạn 2 chủ động dừng nó.
TCPDUMP_EXIT=""
while [[ -z "$TCPDUMP_EXIT" ]] && (( STOP_REQUESTED == 0 )); do
  if wait "$TCPDUMP_PID"; then
    TCPDUMP_EXIT=0
  else
    wait_status=$?
    if ! lab_tcpdump_alive; then
      TCPDUMP_EXIT="$wait_status"
    fi
  fi
done

# Giai đoạn 2: người dùng đã yêu cầu dừng mà tcpdump còn chạy -> dừng có giới hạn thời gian (không bao giờ chờ vô hạn).
if [[ -z "$TCPDUMP_EXIT" ]]; then
  if lab_tcpdump_alive; then
    lab_stop_tcpdump || true
  fi
  if lab_tcpdump_alive; then
    trap - INT TERM
    printf 'LỖI: tcpdump vẫn chạy sau SIGKILL; không ghi target.json. Hãy tự kiểm tra bằng: sudo pkill tcpdump\n' >&2
    exit 3
  fi
  wait "$TCPDUMP_PID" && TCPDUMP_EXIT=0 || TCPDUMP_EXIT=$?        # đã thoát nên không chặn; chỉ để thu mã thoát
fi
# Lớp phòng thủ cuối: nếu vì BẤT KỲ lý do nào (kể cả lỗi bash làm bỏ qua cả khối ở trên) mà tcpdump còn chạy hoặc chưa thu được
# mã thoát, tuyệt đối KHÔNG chmod/sha256sum/ghi target.json (sẽ ghi PCAP đang bị ghi dở như thể đã hoàn tất).
if [[ -z "$TCPDUMP_EXIT" ]] || lab_tcpdump_alive; then
  trap - INT TERM
  printf 'LỖI: tcpdump chưa thoát hẳn hoặc chưa thu được mã thoát; không ghi target.json. Hãy kiểm tra bằng: sudo pkill tcpdump\n' >&2
  exit 3
fi
trap - INT TERM
CAPTURE_STOP_NS="$(date +%s%N)"
if (( STOP_FORCED == 1 )); then
  printf 'LỖI: tcpdump không thoát đúng hạn sau SIGINT nên phải ép dừng (mã thoát %s); PCAP có thể bị cụt. Run này KHÔNG hợp lệ: chưa ghi target.json. Hãy chuyển PCAP đi chỗ khác và chạy lại với chữ cái run_id khác.\n' "$TCPDUMP_EXIT" >&2
  exit 3
fi
if (( TCPDUMP_EXIT != 0 && TCPDUMP_EXIT != 130 && TCPDUMP_EXIT != 143 )); then
  printf 'CẢNH BÁO: tcpdump thoát với mã %s; hãy kiểm tra PCAP có mở được không trước khi dùng.\n' "$TCPDUMP_EXIT" >&2
fi

sudo chmod 644 "$PCAP_FILE"
PCAP_SIZE="$(stat -c %s "$PCAP_FILE")"
PCAP_SHA256="$(sha256sum "$PCAP_FILE")"
PCAP_SHA256="${PCAP_SHA256%% *}"
TCPDUMP_VERSION="$(tcpdump --version 2>&1 | head -n 1 || true)"
if (( PCAP_SIZE < 24 )); then
  die "PCAP quá nhỏ (${PCAP_SIZE} byte), có thể tcpdump chưa ghi gì. Không ghi target.json."
fi

lab_target_json "$CAPTURE_START_NS" "$CAPTURE_STOP_NS" "$TCPDUMP_VERSION" "$PCAP_SHA256" "$PCAP_SIZE" \
  > "${JSON_FILE}.tmp"
mv "${JSON_FILE}.tmp" "$JSON_FILE"

printf 'Đã ghi %s (%s byte) và %s\n' "$PCAP_FILE" "$PCAP_SIZE" "$JSON_FILE"
lab_print_copy_help
