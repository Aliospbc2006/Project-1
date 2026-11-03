"""P15: tự động hóa thu 45 run TEST qua ssh/scp (script nghiên cứu, KHÔNG phải CLI).

Cách dùng: chạy ``python experiments/lab_drive.py`` (không đọc tham số dòng lệnh). Cấu hình CHỈ bằng các hằng số đầu
tệp và HAI biến môi trường:

* ``LAB_DRIVE_EXECUTE``: ``1`` mới chạy thật; không đặt hoặc ``0`` là CHẾ ĐỘ KHÔ (in kế hoạch và các lệnh ssh/scp sẽ
  chạy, KHÔNG gọi ssh/scp, KHÔNG tạo tệp hay thư mục nào).
* ``LAB_DRIVE_LIMIT``: số nguyên dương N; chỉ xét N run đầu của kế hoạch (để chạy thử 1 run). N run đầu tính cả các
  run đã hoàn tất sẽ bị bỏ qua (resume).

AN TOÀN: công cụ chỉ chạy trên mạng host-only đã duyệt (xem ``data/raw/lab/PHAM_VI.txt``): ps-scanner 192.168.56.10
quét ps-target 192.168.56.20. Địa chỉ, cổng ssh và lệnh là HẰNG SỐ, không nhận từ đối số hay biến môi trường. Công cụ
chỉ gọi đúng hai script lab đã có trên VM (``~/scanner_session.sh`` và ``~/target_capture.sh``), không chạy nmap,
curl hay tcpdump trực tiếp, không bao giờ ghi/sửa iptables và không bao giờ truyền mật khẩu. Các lệnh ``sudo`` duy nhất
là lệnh KIỂM ở bước preflight (luôn kèm ``-n`` để không hỏi mật khẩu).

Mỗi run (tuần tự, không song song)::

    1. kiểm tra cục bộ (resume / dở dang)  2. kiểm tra VM chưa dùng run_id này
    3. target: ``ssh -tt`` dài chạy target_capture.sh (có pty để Ctrl+C là SIGINT thật)
    4. scanner: ssh chạy scanner_session.sh (trả lời "co" qua stdin)
    5. gửi Ctrl+C (byte 0x03) cho target, đợi tcpdump kết thúc êm, mã thoát phải là 0
    6. scp 4 tệp về ``data/raw/lab/.drive_tmp/<run_id>/``, kiểm sha256 và nội dung JSON
    7. ``os.replace`` vào ``data/raw/lab/sessions/<run_id>/`` và ``data/raw/lab/test/<run_id>.pcap`` (không ghi đè)
    8. ghi một dòng vào ``data/raw/lab/drive_log.jsonl``

Dừng ngay ở lỗi đầu tiên (fail-fast), không tự thử lại, không xóa tệp. Nhãn và manifest KHÔNG do công cụ này tạo;
sau khi thu xong hãy chạy ``experiments/lab_collect.py`` với tập ``test`` và tự kiểm tra kết quả.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import string
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, NamedTuple, Sequence
import unicodedata

_EXPERIMENTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _EXPERIMENTS_DIR.parent
if str(_EXPERIMENTS_DIR) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENTS_DIR))

_old_dont_write_bytecode = sys.dont_write_bytecode
sys.dont_write_bytecode = True      # import anh em không được để lại experiments/__pycache__
try:
    import lab_collect
finally:
    sys.dont_write_bytecode = _old_dont_write_bytecode

# --------------------------------------------------------------------------
# Hằng số cấu hình (sửa ở đây, không có dòng lệnh)
# --------------------------------------------------------------------------
ENV_EXECUTE = "LAB_DRIVE_EXECUTE"       # "1" = chạy thật; không đặt hoặc "0" = chế độ khô
ENV_LIMIT = "LAB_DRIVE_LIMIT"           # số nguyên dương: chỉ xét N run đầu của kế hoạch

PLAN_SET = "test"
PLAN_SEED = 20261103                    # hạt giống cố định: thứ tự xáo trộn luôn giống nhau giữa các lần chạy
SCAN_REPEATS = 1                        # mỗi kịch bản quét 1 run (chữ cái a)
NORMAL_REPEATS = 3                      # mỗi kịch bản bình thường 3 run (chữ cái a, b, c)
EXPECTED_RUNS = 27 * SCAN_REPEATS + 6 * NORMAL_REPEATS      # 45
MAX_RUN_ID_LENGTH = 80

# Ước lượng thời gian một run (giây): pre_roll + ports/rate + đuôi yên lặng + chờ ping + dư.
PRE_ROLL_S = 5
QUIET_TAIL_S = 20
MARKER_FLUSH_S = 3
SLACK_S = 30
# nmap gửi lại SYN cho cổng lọc: scenarios.sh dùng hệ số 3 (LAB_FILTERED_SEND_FACTOR) cho các cổng lọc 9000-9199.
FILTERED_SEND_FACTOR = 3
FILTERED_PORT_FIRST = 9000
FILTERED_PORT_LAST = 9199

SSH_EXE = "ssh"
SCP_EXE = "scp"
SSH_USER = "kali"
SSH_HOST = "127.0.0.1"                  # cổng chuyển tiếp của VirtualBox NAT (không lọt vào PCAP)
LAB_IFACE = "eth1"


class Vm(NamedTuple):
    """Một máy ảo của lab: tên, hostname mong đợi, IP trên eth1 và cổng ssh chuyển tiếp trên 127.0.0.1."""

    name: str
    hostname: str
    ip: str
    ssh_port: int


SCANNER = Vm("ps-scanner", "ps-scanner", "192.168.56.10", 2210)
TARGET = Vm("ps-target", "ps-target", "192.168.56.20", 2220)

# Script lab trên VM được gọi bằng `bash ~/<tên>` (scp không mang theo quyền thực thi). Dấu ~ KHÔNG được quote để
# shell của VM mở rộng nó; chỉ run_id/kịch bản/chữ cái được quote bằng shlex.quote.
TARGET_CAPTURE_SCRIPT = "~/target_capture.sh"
SCANNER_SESSION_SCRIPT = "~/scanner_session.sh"

# Cổng target phải đang nghe (target_prepare.sh): ssh, http 80/8080 và 8081-8089 cho normal-multi-*.
REQUIRED_TARGET_PORTS = frozenset({22, 80, 8080, *range(8081, 8090)})
SCANNER_IPTABLES_CHECK = "sudo -n iptables -C OUTPUT -o eth0 -p tcp --syn -j DROP"
SCANNER_IPTABLES_ENABLE_HINT = "sudo iptables -A OUTPUT -o eth0 -p tcp --syn -j DROP"
TARGET_IPTABLES_CHECK = "sudo -n iptables -C INPUT -p tcp --dport 9000:9199 -j DROP"
SCANNER_SCRIPTS = ("scenarios.sh", "scanner_session.sh")        # phải khớp bản trong experiments/lab/
TARGET_SCRIPTS = ("target_capture.sh", "target_prepare.sh")

# Chuỗi nhận diện trong đầu ra thật của hai script lab (test khóa chúng với nội dung các tệp .sh).
READY_MARKER = "Đang bắt gói"                       # target_capture.sh in khi tcpdump đã chạy
DONE_MARKER = "BÂY GIỜ dừng tcpdump bên target"      # scanner_session.sh in khi xong, nhắc dừng tcpdump
SCANNER_CONFIRM_INPUT = b"co\n"                      # trả lời câu hỏi "Đã bắt gói bên target chưa?"
CTRL_C = b"\x03"                                     # ký tự Ctrl+C ghi vào stdin của ssh -tt

# Thời gian chờ (giây)
SSH_CHECK_TIMEOUT_S = 30
READY_TIMEOUT_S = 60
STOP_TIMEOUT_S = 60
CTRL_C_RETRY_S = 10                                  # sau 10 s chưa phản hồi thì gửi Ctrl+C thêm đúng một lần
ABORT_WAIT_S = 30
SCP_TIMEOUT_S = 300
SCANNER_TIMEOUT_FACTOR = 2                           # timeout scanner = 2 x ước lượng + 120 giây (ước lượng đã chứa 30 giây dư)
SCANNER_TIMEOUT_EXTRA_S = 120

# Đường dẫn (đọc LÚC GỌI, test thay bằng monkeypatch)
LAB_SCRIPTS_DIR = _REPO_ROOT / "experiments" / "lab"
DATA_LAB_DIR = _REPO_ROOT / "data" / "raw" / "lab"
SESSIONS_DIR = DATA_LAB_DIR / "sessions"
PCAP_DIR = DATA_LAB_DIR / PLAN_SET
TMP_DIR = DATA_LAB_DIR / ".drive_tmp"
DRIVE_LOG = DATA_LAB_DIR / "drive_log.jsonl"

# OpenSSH của Windows (runbook dùng bản này trong PowerShell). Bản ssh/scp trong Git for Windows (msys) hiểu đường dẫn
# `D:\...` khác (scp coi `D:` là tên máy), nên trên Windows ưu tiên bản của Windows nếu có.
WINDOWS_OPENSSH_DIR = Path(r"C:\Windows\System32\OpenSSH")

SSH_OPTIONS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_LETTER_RE = re.compile(r"^[a-z]$")
# Bộ ký tự run_id giống scanner_session.sh/target_capture.sh; đường dẫn scp không được quote nên phải chặn từ gốc.
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
_SHA_LINE_RE = re.compile(r"^([0-9a-f]{64})\s+\*?(.+?)\s*$")
SESSION_FILES = ("scanner.json", "command.log", "target.json")


# --------------------------------------------------------------------------
# Lỗi
# --------------------------------------------------------------------------
class DriveError(Exception):
    """Lỗi có cấu trúc: ``step`` (bước nào), ``message`` (lý do), ``action`` (việc người dùng cần làm), ``note`` (ghi thêm)."""

    def __init__(self, step: str, message: str, action: str = "") -> None:
        super().__init__(message)
        self.step = step
        self.message = message
        self.action = action
        self.note = ""


# --------------------------------------------------------------------------
# Kế hoạch (hàm thuần)
# --------------------------------------------------------------------------
class PlannedRun(NamedTuple):
    """Một mục của kế hoạch: run_id, kịch bản, chữ cái, ước lượng thời gian (giây)."""

    run_id: str
    scenario: str
    letter: str
    est_seconds: int


def estimate_seconds(ports: int, rate_pps: int | float, filtered_ports: int = 0) -> int:
    """Ước lượng thời gian một run = pre_roll 5 + số_gói/rate + đuôi 20 + marker 3 + dư 30 (làm tròn lên).

    ``số_gói`` = ports + (hệ số - 1) x cổng_lọc, cùng công thức với scenarios.sh (mỗi cổng lọc bị nmap gửi tới 3 lần);
    phần "dư 30 giây" bao luôn 15 giây khởi động của nmap. Đây vẫn chỉ là ƯỚC TÍNH."""
    sent = ports + (FILTERED_SEND_FACTOR - 1) * filtered_ports
    return math.ceil(PRE_ROLL_S + sent / rate_pps + QUIET_TAIL_S + MARKER_FLUSH_S + SLACK_S)


def count_filtered_ports(spec: Any) -> int:
    """Số cổng lọc (9000-9199) trong tập cổng đích của một kịch bản."""
    return sum(1 for port in spec.port_set if FILTERED_PORT_FIRST <= port <= FILTERED_PORT_LAST)


def validate_run_id_text(run_id: str) -> None:
    """Chặn run_id có ký tự lạ (đường dẫn scp/ssh dùng run_id không quote); ném ``DriveError`` nếu sai."""
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id) or len(run_id) > MAX_RUN_ID_LENGTH:
        raise DriveError("kiểm tra run_id", f"run_id {run_id!r} không hợp lệ (chỉ chữ, số, '-', '_', '.', tối đa "
                                            f"{MAX_RUN_ID_LENGTH} ký tự, không bắt đầu bằng '-' hoặc '.').")


def validate_plan(plan: Sequence[PlannedRun], catalog: Mapping[str, Any]) -> None:
    """Kiểm kế hoạch: đủ 45 run, 27 quét x1 + 6 bình thường x3, tên trong danh mục, không trùng, run_id hợp lệ."""
    step = "lập kế hoạch"
    if len(plan) != EXPECTED_RUNS:
        raise DriveError(step, f"kế hoạch có {len(plan)} run, cần đúng {EXPECTED_RUNS}.")
    ids = [item.run_id for item in plan]
    if len(set(ids)) != len(ids):
        raise DriveError(step, "kế hoạch có run_id trùng nhau.")
    per_scenario: dict[str, int] = {}
    for item in plan:
        if item.scenario not in catalog:
            raise DriveError(step, f"kịch bản '{item.scenario}' không có trong danh mục.")
        if not _LETTER_RE.match(item.letter):
            raise DriveError(step, f"chữ cái của {item.run_id} phải là một ký tự a-z, nhận {item.letter!r}.")
        if item.run_id != f"{PLAN_SET}_{item.scenario}_{item.letter}":
            raise DriveError(step, f"run_id {item.run_id!r} không đúng dạng {PLAN_SET}_<kịch bản>_<chữ cái>.")
        if len(item.run_id) > MAX_RUN_ID_LENGTH:
            raise DriveError(step, f"run_id {item.run_id!r} dài hơn {MAX_RUN_ID_LENGTH} ký tự.")
        if not RUN_ID_RE.match(item.run_id):
            raise DriveError(step, f"run_id {item.run_id!r} có ký tự ngoài bộ chữ, số, '-', '_', '.'.")
        per_scenario[item.scenario] = per_scenario.get(item.scenario, 0) + 1
    for name, spec in catalog.items():
        expected = SCAN_REPEATS if spec.kind == "scan" else NORMAL_REPEATS
        if per_scenario.get(name, 0) != expected:
            raise DriveError(step, f"kịch bản '{name}' có {per_scenario.get(name, 0)} run, cần {expected}.")


def plan_runs(catalog: Mapping[str, Any]) -> list[PlannedRun]:
    """Kế hoạch 45 run XÁC ĐỊNH: danh mục -> (kịch bản, chữ cái) -> xáo trộn bằng ``random.Random(PLAN_SEED)``.

    Xáo trộn để các run cùng nhóm kịch bản không đứng liền nhau (giảm thiên lệch theo thời gian). Cùng danh mục thì
    luôn ra cùng thứ tự."""
    items: list[tuple[str, str]] = []
    for name, spec in catalog.items():
        repeats = SCAN_REPEATS if spec.kind == "scan" else NORMAL_REPEATS
        for letter in string.ascii_lowercase[:repeats]:
            items.append((name, letter))
    random.Random(PLAN_SEED).shuffle(items)
    plan = [PlannedRun(f"{PLAN_SET}_{name}_{letter}", name, letter,
                       estimate_seconds(catalog[name].ports, catalog[name].rate_pps,
                                        count_filtered_ports(catalog[name]))) for name, letter in items]
    validate_plan(plan, catalog)
    return plan


# --------------------------------------------------------------------------
# Cài đặt từ biến môi trường
# --------------------------------------------------------------------------
def read_settings(env: Mapping[str, str]) -> tuple[bool, int | None]:
    """Đọc đúng hai biến ``LAB_DRIVE_EXECUTE`` và ``LAB_DRIVE_LIMIT``; trả ``(chạy_thật, giới_hạn)``."""
    raw_execute = (env.get(ENV_EXECUTE) or "").strip()
    if raw_execute in ("", "0"):
        execute = False
    elif raw_execute == "1":
        execute = True
    else:
        raise DriveError("cấu hình", f"{ENV_EXECUTE} chỉ nhận 0 hoặc 1, nhận {raw_execute!r}.",
                         f"Đặt {ENV_EXECUTE}=1 để chạy thật, hoặc bỏ biến này để chạy khô.")
    raw_limit = env.get(ENV_LIMIT)
    limit: int | None = None
    if raw_limit is not None:
        text = raw_limit.strip()
        if not (text.isascii() and text.isdigit()) or int(text) < 1:
            raise DriveError("cấu hình", f"{ENV_LIMIT} phải là số nguyên dương (ví dụ 1), nhận {raw_limit!r}.",
                             f"Đặt {ENV_LIMIT} thành số nguyên dương, hoặc bỏ biến này để xét cả kế hoạch.")
        limit = int(text)
    return execute, limit


# --------------------------------------------------------------------------
# Dựng đối số lệnh (nguồn sự thật DUY NHẤT: chế độ khô in đúng các danh sách này)
# --------------------------------------------------------------------------
def resolve_executable(name: str) -> str:
    """Đường dẫn chương trình ssh/scp: trên Windows ưu tiên OpenSSH của Windows, rồi tới PATH, cuối cùng giữ nguyên tên."""
    if sys.platform == "win32":
        candidate = WINDOWS_OPENSSH_DIR / f"{name}.exe"
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name) or name


def ssh_args(vm: Vm, remote_command: str, *, force_tty: bool = False) -> list[str]:
    """``ssh [-tt] -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -p <cổng> kali@127.0.0.1 <lệnh>``."""
    args = [resolve_executable(SSH_EXE)]
    if force_tty:
        args.append("-tt")
    args += [*SSH_OPTIONS, "-p", str(vm.ssh_port), f"{SSH_USER}@{SSH_HOST}", remote_command]
    return args


def scp_args(vm: Vm, remote_paths: Sequence[str], destination: str) -> list[str]:
    """``scp -P <cổng> <tùy chọn> kali@127.0.0.1:<đường dẫn>... <đích>``; đường dẫn Windows được truyền nguyên."""
    sources = [f"{SSH_USER}@{SSH_HOST}:{path}" for path in remote_paths]
    return [resolve_executable(SCP_EXE), "-P", str(vm.ssh_port), *SSH_OPTIONS, *sources, destination]


def target_capture_command(run_id: str) -> str:
    """Lệnh chạy trên target: ``bash ~/target_capture.sh <run_id>`` (run_id được quote, ``~`` thì không)."""
    return f"bash {TARGET_CAPTURE_SCRIPT} {shlex.quote(run_id)}"


def scanner_session_command(scenario: str, letter: str) -> str:
    """Lệnh chạy trên scanner: ``bash ~/scanner_session.sh test <kịch bản> <chữ cái>`` (đối số được quote)."""
    return f"bash {SCANNER_SESSION_SCRIPT} {shlex.quote(PLAN_SET)} {shlex.quote(scenario)} {shlex.quote(letter)}"


def remote_exists_command(paths: Sequence[str]) -> str:
    """``test -e P1 -o -L P1 -o -e P2 -o -L P2``: mã thoát 0 nếu MỘT trong các đường dẫn đã tồn tại (kể cả liên kết gãy)."""
    parts: list[str] = []
    for path in paths:
        parts += [f"-e {path}", f"-L {path}"]
    return "test " + " -o ".join(parts)


def scanner_paths(run_id: str) -> list[str]:
    return [f"~/sessions/{shlex.quote(run_id)}"]


def target_paths(run_id: str) -> list[str]:
    return [f"~/captures/{shlex.quote(run_id)}.pcap", f"~/captures/{shlex.quote(run_id)}.target.json"]


def run_timeout_s(item: PlannedRun) -> int:
    """Timeout của lệnh scanner: 3 x ước lượng + 120 giây."""
    return SCANNER_TIMEOUT_FACTOR * item.est_seconds + SCANNER_TIMEOUT_EXTRA_S


def display_command(args: Sequence[str]) -> str:
    """Chuỗi để IN lệnh (không dùng để chạy): ghép bằng quy tắc quote của Windows."""
    return subprocess.list2cmdline(list(args))


# --------------------------------------------------------------------------
# Bộ chạy lệnh (tách rời để test truyền bộ giả)
# --------------------------------------------------------------------------
class CommandResult(NamedTuple):
    """Kết quả một lệnh: mã thoát, stdout, stderr (đã giải mã UTF-8, lỗi thay bằng ký tự thay thế)."""

    returncode: int
    stdout: str
    stderr: str


def _decode(data: bytes | None) -> str:
    return (data or b"").decode("utf-8", errors="replace")


def _popen_kwargs() -> dict[str, Any]:
    """Trên Windows tạo nhóm tiến trình mới cho ssh: Ctrl+C của người dùng trong console sẽ KHÔNG giết ssh trước khi
    mã của ta kịp gửi byte 0x03 (nếu ssh chết trước, VM nhận SIGHUP thay vì SIGINT và trap không chạy)."""
    if sys.platform == "win32":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {}


def normalize_text(text: str) -> str:
    """Chuẩn hóa NFC để so khớp chuỗi tiếng Việt không bị lệch dạng tổ hợp/dựng sẵn."""
    return unicodedata.normalize("NFC", text)


def contains_marker(text: str, marker: str) -> bool:
    """``marker`` có là chuỗi con của ``text`` không (sau chuẩn hóa NFC); đầu ra pty có thể lẫn mã điều khiển/CRLF."""
    return normalize_text(marker) in normalize_text(text)


class SshSession:
    """Một tiến trình ``ssh -tt`` dài (bọc Popen): đọc đầu ra bằng luồng nền, ghi Ctrl+C vào stdin.

    Đầu ra được gom vào bộ đệm BYTE rồi mới giải mã UTF-8, nên chuỗi nhận diện bị cắt đôi giữa hai lần đọc vẫn khớp.
    stdin được giữ mở cho tới khi tiến trình thoát (đóng sớm làm ssh gửi EOF)."""

    def __init__(self, args: Sequence[str]) -> None:
        self._proc = subprocess.Popen(list(args), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, bufsize=0, shell=False, **_popen_kwargs())
        self._buffer = bytearray()
        self._lock = threading.Lock()
        self._pump_done = threading.Event()
        self._thread = threading.Thread(target=self._pump, daemon=True)
        self._thread.start()

    def _pump(self) -> None:
        """Luồng nền: đọc stdout liên tục vào bộ đệm cho tới khi ssh đóng ống."""
        try:
            while True:
                chunk = self._proc.stdout.read(4096)        # type: ignore[union-attr]
                if not chunk:
                    break
                with self._lock:
                    self._buffer.extend(chunk)
        except (OSError, ValueError):
            pass
        finally:
            self._pump_done.set()

    def output(self) -> str:
        with self._lock:
            return _decode(bytes(self._buffer))

    def wait_for_text(self, marker: str, timeout: float) -> bool:
        """Đợi tới khi đầu ra chứa ``marker`` (True) hoặc hết giờ / ssh thoát mà không thấy (False)."""
        deadline = time.monotonic() + timeout
        while True:
            if contains_marker(self.output(), marker):
                return True
            if self._pump_done.is_set() or time.monotonic() >= deadline:
                return contains_marker(self.output(), marker)
            time.sleep(0.1)

    def send_ctrl_c(self) -> None:
        """Ghi byte 0x03 vào stdin của ssh -tt: pty phía VM biến nó thành SIGINT như người dùng nhấn tay."""
        try:
            self._proc.stdin.write(CTRL_C)                  # type: ignore[union-attr]
            self._proc.stdin.flush()                        # type: ignore[union-attr]
        except (OSError, ValueError):
            pass

    def poll(self) -> int | None:
        return self._proc.poll()

    def wait(self, timeout: float) -> int | None:
        """Mã thoát nếu ssh thoát trong ``timeout`` giây, ngược lại ``None``."""
        try:
            code = self._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None
        self._pump_done.wait(5)
        try:
            self._proc.stdin.close()                        # type: ignore[union-attr]
        except (OSError, ValueError):
            pass
        return code

    def kill(self) -> None:
        """Giết tiến trình ssh LOCAL (VM sẽ nhận SIGHUP); chỉ dùng khi ssh không chịu thoát."""
        try:
            self._proc.kill()
            self._proc.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass


class Runner:
    """Bộ chạy lệnh THẬT: danh sách đối số, không dùng shell, có timeout."""

    def run(self, args: Sequence[str], timeout: float, input_bytes: bytes | None = None) -> CommandResult:
        """Chạy một lệnh ngắn tới khi xong. Trả ``(mã thoát, stdout, stderr)``; hết giờ trả mã 124."""
        kwargs: dict[str, Any] = {"input": input_bytes} if input_bytes is not None else {"stdin": subprocess.DEVNULL}
        try:
            done = subprocess.run(list(args), capture_output=True, timeout=timeout, shell=False, check=False,
                                  **kwargs, **_popen_kwargs())
        except subprocess.TimeoutExpired as exc:
            return CommandResult(124, _decode(exc.stdout), _decode(exc.stderr) + f"\n[hết giờ sau {timeout:g} giây]")
        except OSError as exc:
            return CommandResult(127, "", f"không chạy được lệnh {args[0]!r}: {exc}")
        return CommandResult(done.returncode, _decode(done.stdout), _decode(done.stderr))

    def start(self, args: Sequence[str]) -> SshSession:
        """Khởi chạy tiến trình dài (``ssh -tt``) và trả về đối tượng điều khiển."""
        return SshSession(args)


# --------------------------------------------------------------------------
# Tiện ích tệp cục bộ
# --------------------------------------------------------------------------
def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _exists(path: Path) -> bool:
    """Tồn tại kể cả là liên kết gãy."""
    return os.path.lexists(path)


def _load_json_object(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_bytes().decode("utf-8"))
    if not isinstance(document, dict):
        raise ValueError("không phải đối tượng JSON")
    return document


def verify_run_files(run_id: str, scanner_json: Path, command_log: Path, target_json: Path, pcap: Path) -> str:
    """Kiểm toàn vẹn của bốn tệp một run; trả sha256 của PCAP, sai thì ném ``ValueError`` (thông báo tiếng Việt)."""
    scanner = _load_json_object(scanner_json)
    target = _load_json_object(target_json)
    if scanner.get("run_id") != run_id:
        raise ValueError(f"scanner.json ghi run_id={scanner.get('run_id')!r}, cần {run_id!r}.")
    if target.get("run_id") != run_id:
        raise ValueError(f"target.json ghi run_id={target.get('run_id')!r}, cần {run_id!r}.")
    exit_code = scanner.get("exit_code")
    if isinstance(exit_code, bool) or exit_code != 0:
        raise ValueError(f"scanner.json ghi exit_code={exit_code!r}, cần 0.")
    pcap_sha = file_sha256(pcap)
    recorded_pcap = target.get("pcap_sha256")
    if not isinstance(recorded_pcap, str) or not _SHA256_RE.match(recorded_pcap) or recorded_pcap != pcap_sha:
        raise ValueError(f"sha256 PCAP ({pcap_sha}) khác pcap_sha256 trong target.json ({recorded_pcap!r}).")
    log_sha = file_sha256(command_log)
    if scanner.get("command_log_sha256") != log_sha:
        raise ValueError(f"sha256 command.log ({log_sha}) khác command_log_sha256 trong scanner.json "
                         f"({scanner.get('command_log_sha256')!r}).")
    return pcap_sha


def local_run_state(run_id: str) -> tuple[str, str]:
    """Trạng thái cục bộ của một run: ``("absent", "")``, ``("complete", "")`` hoặc ``("partial", lý do)``.

    ``complete`` = đủ scanner.json, command.log, target.json, PCAP và mọi sha256/run_id/exit_code khớp.
    Có tệp/thư mục nhưng chưa đủ hoặc không khớp, hoặc còn thư mục tạm ``.drive_tmp/<run_id>``, là ``partial``."""
    session_dir = SESSIONS_DIR / run_id
    pcap = PCAP_DIR / f"{run_id}.pcap"
    tmp_dir = TMP_DIR / run_id
    if _exists(tmp_dir):
        return "partial", f"còn thư mục tạm {tmp_dir} (lần chạy trước bị ngắt hoặc lỗi khi tải/kiểm tra)"
    session_files = [session_dir / name for name in SESSION_FILES]
    if not _exists(session_dir) and not _exists(pcap):
        return "absent", ""
    missing = [str(p.relative_to(DATA_LAB_DIR)) if p.is_relative_to(DATA_LAB_DIR) else str(p)
               for p in (*session_files, pcap) if not p.is_file()]
    if missing:
        return "partial", "thiếu tệp: " + ", ".join(missing)
    try:
        verify_run_files(run_id, session_dir / "scanner.json", session_dir / "command.log",
                         session_dir / "target.json", pcap)
    except (ValueError, OSError) as exc:
        return "partial", f"tệp có sẵn nhưng không đạt kiểm tra: {exc}"
    return "complete", ""


def local_run_ids_present() -> list[str]:
    """Mọi run_id ``test_*`` có dấu vết cục bộ (thư mục phiên, PCAP hoặc thư mục tạm), theo thứ tự tên."""
    found: set[str] = set()
    if SESSIONS_DIR.is_dir():
        found.update(p.name for p in SESSIONS_DIR.glob(f"{PLAN_SET}_*"))
    if PCAP_DIR.is_dir():
        found.update(p.stem for p in PCAP_DIR.glob(f"{PLAN_SET}_*.pcap"))
    if TMP_DIR.is_dir():
        found.update(p.name for p in TMP_DIR.glob(f"{PLAN_SET}_*"))
    return sorted(found)


# --------------------------------------------------------------------------
# Preflight
# --------------------------------------------------------------------------
class PreflightError(DriveError):
    """Một kiểm tra preflight thất bại; công cụ KHÔNG tự sửa gì trên VM."""


@dataclass(frozen=True)
class PreflightStep:
    """Một kiểm tra preflight: chạy ``command`` trên ``vm`` rồi ``check`` trả ``None`` nếu đạt, chuỗi lý do nếu hỏng."""

    vm: Vm
    label: str
    command: str
    check: Callable[[CommandResult], str | None]
    fix: str


def _tail(text: str, limit: int = 600) -> str:
    text = text.strip()
    return text if len(text) <= limit else "..." + text[-limit:]


def _rc_zero(result: CommandResult) -> str | None:
    if result.returncode == 0:
        return None
    return f"mã thoát {result.returncode}: {_tail(result.stderr or result.stdout, 300)}"


def _ssh_ok(result: CommandResult) -> str | None:
    if result.returncode == 0 and "lab-drive-ok" in result.stdout:
        return None
    return f"mã thoát {result.returncode}: {_tail(result.stderr or result.stdout, 300)}"


def _identity_check(vm: Vm) -> Callable[[CommandResult], str | None]:
    def check(result: CommandResult) -> str | None:
        lines = result.stdout.splitlines()
        hostname = lines[0].strip() if lines else ""
        addresses = "\n".join(lines[1:])
        if hostname == vm.hostname or f" inet {vm.ip}/" in addresses:
            return None
        return f"hostname là {hostname!r} và {LAB_IFACE} không có {vm.ip} (cần hostname {vm.hostname} hoặc IP {vm.ip})"
    return check


def parse_listening_ports(ss_output: str) -> set[int]:
    """Các cổng TCP đang nghe trong đầu ra của ``ss -ltn`` (lấy từ cột địa chỉ cục bộ)."""
    ports: set[int] = set()
    for line in ss_output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0] != "LISTEN":
            continue
        port_text = fields[3].rsplit(":", 1)[-1]
        if port_text.isdigit():
            ports.add(int(port_text))
    return ports


def _ports_check(result: CommandResult) -> str | None:
    missing = sorted(REQUIRED_TARGET_PORTS - parse_listening_ports(result.stdout))
    if result.returncode != 0 and not result.stdout.strip():
        return f"`ss -ltn` lỗi (mã {result.returncode}): {_tail(result.stderr, 300)}"
    return f"cổng chưa nghe: {', '.join(map(str, missing))}" if missing else None


def parse_sha256sum(output: str) -> dict[str, str]:
    """``{tên tệp (basename): sha256}`` từ đầu ra ``sha256sum``."""
    result: dict[str, str] = {}
    for line in output.splitlines():
        match = _SHA_LINE_RE.match(line)
        if match:
            result[match.group(2).replace("\\", "/").rsplit("/", 1)[-1]] = match.group(1)
    return result


def _scripts_check(names: Sequence[str]) -> Callable[[CommandResult], str | None]:
    def check(result: CommandResult) -> str | None:
        remote = parse_sha256sum(result.stdout)
        problems: list[str] = []
        for name in names:
            try:
                local = file_sha256(LAB_SCRIPTS_DIR / name)
            except OSError as exc:
                return f"không đọc được bản cục bộ {LAB_SCRIPTS_DIR / name}: {exc}"
            if name not in remote:
                problems.append(f"{name} chưa có trên VM")
            elif remote[name] != local:
                problems.append(f"{name} trên VM khác bản trong experiments/lab/")
        return "; ".join(problems) if problems else None
    return check


def _scp_fix(vm: Vm, names: Sequence[str]) -> str:
    files = " ".join(f'"{LAB_SCRIPTS_DIR / name}"' for name in names)
    return f"Chép lại script lên VM (PowerShell): scp -P {vm.ssh_port} {files} {SSH_USER}@{SSH_HOST}:~/"


def _no_process_check(what: str) -> Callable[[CommandResult], str | None]:
    """``pgrep`` trả mã 1 = không có tiến trình (đạt); mã 0 = còn tiến trình (hỏng); mã khác = lỗi khi kiểm."""
    def check(result: CommandResult) -> str | None:
        if result.returncode == 1:
            return None
        if result.returncode == 0:
            return f"đang có tiến trình {what} (PID {' '.join(result.stdout.split()) or '?'})"
        return f"không kiểm được tiến trình {what} (mã {result.returncode}): {_tail(result.stderr or result.stdout, 200)}"
    return check


def process_steps() -> list[PreflightStep]:
    """Kiểm KHÔNG còn nmap/scanner_session.sh trên scanner và tcpdump trên target (chạy ở preflight VÀ trước mỗi run).

    Lý do: scanner chạy không pty nên khi ssh bị ngắt (hết giờ, Ctrl+C) script KHÔNG nhận SIGHUP và ``sudo nmap`` có thể
    quét tiếp tới ~13 phút, làm SYN mồ côi lẫn vào PCAP của run kế. Mẫu ``[s]canner_session.sh`` không khớp chính dòng lệnh
    của lệnh kiểm (dòng đó chứa chữ ``[s]canner``), nên ``pgrep -f`` không tự khớp mình."""
    scanner_fix = ("Trên ps-scanner chạy `pgrep -a nmap` rồi, nếu đúng là tiến trình sót lại của lần chạy trước, "
                   "`sudo pkill nmap`; `pgrep -af scanner_session` để xem script còn chạy không. Driver KHÔNG tự dừng tiến trình.")
    return [
        PreflightStep(SCANNER, "không còn nmap đang chạy trên ps-scanner", "pgrep -x nmap",
                      _no_process_check("nmap"), scanner_fix),
        PreflightStep(SCANNER, "không còn scanner_session.sh đang chạy trên ps-scanner", "pgrep -f '[s]canner_session.sh'",
                      _no_process_check("scanner_session.sh"), scanner_fix),
        PreflightStep(TARGET, "không còn tcpdump đang chạy trên ps-target", "pgrep -x tcpdump",
                      _no_process_check("tcpdump"),
                      "Trên ps-target chạy `pgrep -a tcpdump` rồi, nếu là tiến trình sót lại, `sudo pkill tcpdump`. "
                      "Driver KHÔNG tự dừng tiến trình."),
    ]


def preflight_steps() -> list[PreflightStep]:
    """Danh sách kiểm tra preflight theo thứ tự chạy (cũng là danh sách lệnh mà chế độ khô in ra)."""
    steps: list[PreflightStep] = []
    for vm in (SCANNER, TARGET):
        steps.append(PreflightStep(
            vm, f"ssh vào {vm.name} bằng khóa", "echo lab-drive-ok", _ssh_ok,
            f"Cần VM đang chạy, đăng nhập bằng KHÓA ssh (không mật khẩu) và khóa host đã nằm trong known_hosts. "
            f"Thử tay một lần: ssh -p {vm.ssh_port} {SSH_USER}@{SSH_HOST}"))
    sudo_fix = ("Driver chạy ssh không tương tác nên không thể nhập mật khẩu và KHÔNG BAO GIỜ truyền mật khẩu. "
                "Cần sudo không mật khẩu (NOPASSWD, ví dụ trong /etc/sudoers.d) cho người dùng kali trên VM này; "
                "chạy `sudo -v` bằng tay là KHÔNG đủ cho phiên không tương tác.")
    sudo_v_fix = (sudo_fix + " Lưu ý riêng cho `sudo -v`: nó vẫn hỏi mật khẩu trừ khi MỌI rule sudoers khớp với người dùng "
                  "đều là NOPASSWD (ví dụ dòng mặc định `%sudo ALL=(ALL:ALL) ALL` cũng khớp và đòi mật khẩu, dù đã có một "
                  "dòng NOPASSWD khác). Đây là thay đổi cấu hình VM do CHỦ DỰ ÁN tự quyết (ví dụ tạo tệp trong /etc/sudoers.d/ "
                  "bằng `visudo -f`, hoặc `Defaults:kali !authenticate`; xem `man sudoers`). Driver KHÔNG tự sửa sudoers.")
    for vm in (SCANNER, TARGET):
        steps.append(PreflightStep(vm, f"sudo không mật khẩu trên {vm.name} (sudo -n true)", "sudo -n true",
                                   _rc_zero, sudo_fix))
        steps.append(PreflightStep(vm, f"sudo -v không mật khẩu trên {vm.name} (script lab gọi sudo -v)", "sudo -n -v",
                                   _rc_zero, sudo_v_fix))
    for vm in (SCANNER, TARGET):
        steps.append(PreflightStep(
            vm, f"đúng máy {vm.name} (hostname hoặc IP {LAB_IFACE})", f"hostname; ip -4 -o addr show dev {LAB_IFACE}",
            _identity_check(vm), f"Kiểm tra cổng ssh {vm.ssh_port} có trỏ đúng VM {vm.name} không (VirtualBox port forwarding)."))
    steps.extend(process_steps())
    steps.append(PreflightStep(
        SCANNER, "luật chặn SYN ra eth0 trên ps-scanner (chỉ kiểm)", SCANNER_IPTABLES_CHECK, _rc_zero,
        f"Tự bật trên ps-scanner (driver không sửa iptables): {SCANNER_IPTABLES_ENABLE_HINT}"))
    steps.append(PreflightStep(
        TARGET, "cổng 22, 80, 8080, 8081-8089 đang nghe trên ps-target", "ss -ltn", _ports_check,
        "Chạy `bash target_prepare.sh` trên ps-target rồi kiểm lại bằng `ss -ltn`."))
    steps.append(PreflightStep(
        TARGET, "luật DROP cổng 9000:9199 trên ps-target (chỉ kiểm)", TARGET_IPTABLES_CHECK, _rc_zero,
        "Chạy `bash target_prepare.sh` trên ps-target (script này thêm luật khi chưa có)."))
    steps.append(PreflightStep(
        SCANNER, "sha256 scenarios.sh và scanner_session.sh khớp bản cục bộ",
        "sha256sum " + " ".join(f"~/{name}" for name in SCANNER_SCRIPTS), _scripts_check(SCANNER_SCRIPTS),
        _scp_fix(SCANNER, SCANNER_SCRIPTS)))
    steps.append(PreflightStep(
        TARGET, "sha256 target_capture.sh và target_prepare.sh khớp bản cục bộ",
        "sha256sum " + " ".join(f"~/{name}" for name in TARGET_SCRIPTS), _scripts_check(TARGET_SCRIPTS),
        _scp_fix(TARGET, TARGET_SCRIPTS)))
    return steps


def check_local_leftovers() -> None:
    """Preflight (g): không được có run ``test_*`` dở dang trong ``data/raw/lab`` (run đã hoàn tất thì được)."""
    problems = []
    for run_id in local_run_ids_present():
        state, detail = local_run_state(run_id)
        if state == "partial":
            problems.append(f"{run_id}: {detail}")
    if problems:
        raise PreflightError(
            "kiểm tra cục bộ", "có run test dở dang: " + " | ".join(problems),
            "Xem từng run trên. Công cụ KHÔNG xóa hay ghi đè: hãy tự chuyển (di chuyển/đổi tên) thư mục "
            f"{SESSIONS_DIR}/<run_id>, {PCAP_DIR}/<run_id>.pcap và {TMP_DIR}/<run_id> sang chỗ khác, rồi chạy lại. "
            "Run đó đã dùng run_id trên VM nên cũng phải chuyển ~/captures/<run_id>.* và ~/sessions/<run_id> trên VM.")


def run_preflight(runner: Any) -> None:
    """Chạy toàn bộ preflight; thất bại ở kiểm tra đầu tiên thì ném ``PreflightError`` (không sửa gì trên VM)."""
    _say("=== Kiểm tra trước khi chạy (preflight) ===")
    for step in preflight_steps():
        result = runner.run(ssh_args(step.vm, step.command), SSH_CHECK_TIMEOUT_S)
        detail = step.check(result)
        if detail is not None:
            raise PreflightError("preflight", f"{step.label}: THẤT BẠI ({detail})", step.fix)
        _say(f"  [đạt] {step.label}")
    check_local_leftovers()
    _say("  [đạt] không có run test dở dang trong data/raw/lab")


# --------------------------------------------------------------------------
# Một run
# --------------------------------------------------------------------------
_AFTER_VM_NOTE = (" Run_id này đã bị dùng trên VM nên không dùng lại được: hãy tự chuyển (mv) ~/captures/{rid}.* trên "
                  "ps-target và ~/sessions/{rid} trên ps-scanner sang chỗ khác. Kế hoạch cố định chữ cái nên không thể "
                  "'chọn chữ cái khác'; sau khi dọn tay hãy chạy lại, các run đã hoàn tất sẽ được bỏ qua. "
                  "Trên ps-scanner kiểm tra nmap còn chạy không: `pgrep -a nmap`, nếu có thì `sudo pkill nmap` (ssh bị ngắt "
                  "không dừng được script scanner vì nó chạy không pty); lần chạy sau sẽ từ chối bắt đầu nếu còn nmap, "
                  "scanner_session.sh hoặc tcpdump.")
DONT_CTRL_C_TWICE = ("ĐỪNG nhấn Ctrl+C lần hai trong lúc driver đang dừng target (có thể mất tới vài chục giây): "
                     "ngắt tiếp sẽ để tcpdump chạy mồ côi trên ps-target.")


def check_no_leftover_processes(runner: Any) -> None:
    """Trước MỖI run: không còn nmap/scanner_session.sh (scanner) hoặc tcpdump (target) sót từ run trước."""
    for step in process_steps():
        result = runner.run(ssh_args(step.vm, step.command), SSH_CHECK_TIMEOUT_S)
        detail = step.check(result)
        if detail is not None:
            raise DriveError("kiểm tra tiến trình còn sót", f"{step.label}: THẤT BẠI ({detail})", step.fix)


def _remote_check_unused(runner: Any, vm: Vm, run_id: str, paths: Sequence[str]) -> None:
    """Báo lỗi nếu một trong ``paths`` đã tồn tại trên ``vm`` (mã thoát 0 của ``test``)."""
    result = runner.run(ssh_args(vm, remote_exists_command(paths)), SSH_CHECK_TIMEOUT_S)
    if result.returncode == 0:
        raise DriveError("kiểm tra VM", f"run_id {run_id} đã có dấu vết trên {vm.name} ({', '.join(paths)}).",
                         "Hãy tự chuyển các tệp/thư mục đó sang chỗ khác (mv) hoặc xóa tay; công cụ không xóa hay ghi đè. "
                         "Kế hoạch cố định chữ cái nên không thể 'chọn chữ cái khác'.")
    if result.returncode != 1:
        raise DriveError("kiểm tra VM", f"không kiểm tra được {vm.name} (mã thoát {result.returncode}): "
                                        f"{_tail(result.stderr, 300)}", "Kiểm tra VM và kết nối ssh rồi chạy lại.")


def abort_target(proc: Any) -> str:
    """Cố dừng êm target: gửi Ctrl+C, đợi tcpdump kết thúc; không được thì giết ssh local và cảnh báo. Trả chuỗi ghi chú."""
    if proc.poll() is not None:
        return ""
    _say(f"Đang dừng target (gửi Ctrl+C). {DONT_CTRL_C_TWICE}")
    proc.send_ctrl_c()
    if proc.wait(ABORT_WAIT_S) is None:
        proc.send_ctrl_c()
        if proc.wait(CTRL_C_RETRY_S) is None:
            proc.kill()
            return (" CẢNH BÁO: target_capture.sh không thoát sau Ctrl+C nên đã giết ssh local; tcpdump trên ps-target có thể "
                    "vẫn chạy. Kiểm tra bằng `pgrep -a tcpdump` và dừng tay bằng `sudo pkill tcpdump`.")
    return " Đã gửi Ctrl+C để target dừng tcpdump."


def stop_target(proc: Any) -> int:
    """Gửi Ctrl+C cho target và đợi nó thoát (tối đa 60 giây; sau 10 giây chưa phản hồi thì gửi lại đúng một lần)."""
    proc.send_ctrl_c()
    code = proc.wait(CTRL_C_RETRY_S)
    if code is None:
        proc.send_ctrl_c()
        code = proc.wait(STOP_TIMEOUT_S - CTRL_C_RETRY_S)
    if code is None:
        raise DriveError("dừng bắt gói", f"target_capture.sh không thoát sau Ctrl+C trong {STOP_TIMEOUT_S} giây.",
                         "Kiểm tra ps-target bằng `pgrep -a tcpdump`; dừng tay bằng `sudo pkill tcpdump`.")
    return code


def download_run(runner: Any, run_id: str, tmp_dir: Path) -> None:
    """scp bốn tệp vào ``tmp_dir`` (thư mục mới, cùng ổ với đích cuối để ``os.replace`` là đổi tên trong cùng ổ)."""
    try:
        TMP_DIR.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir()
    except FileExistsError:
        raise DriveError("tải tệp về", f"thư mục tạm {tmp_dir} đã tồn tại.",
                         "Tự chuyển thư mục đó sang chỗ khác rồi chạy lại (công cụ không xóa).") from None
    except OSError as exc:
        raise DriveError("tải tệp về", f"không tạo được thư mục tạm cho run {run_id}: {exc}",
                         "Kiểm tra quyền ghi và dung lượng ổ đĩa rồi chạy lại.") from None
    jobs = (
        (SCANNER, [f"sessions/{run_id}/scanner.json", f"sessions/{run_id}/command.log"]),
        (TARGET, [f"captures/{run_id}.target.json", f"captures/{run_id}.pcap"]),
    )
    for vm, remote_paths in jobs:
        result = runner.run(scp_args(vm, remote_paths, str(tmp_dir)), SCP_TIMEOUT_S)
        if result.returncode != 0:
            raise DriveError("tải tệp về", f"scp từ {vm.name} lỗi (mã {result.returncode}): {_tail(result.stderr, 400)}",
                             f"Các tệp đã tải (nếu có) nằm ở {tmp_dir}, được giữ nguyên.")


def publish_run(run_id: str, tmp_dir: Path) -> list[str]:
    """Đặt tệp vào chỗ cuối bằng ``os.replace`` khi đích CHƯA tồn tại; trả danh sách cảnh báo dọn dẹp."""
    session_dir = SESSIONS_DIR / run_id
    pcap_dest = PCAP_DIR / f"{run_id}.pcap"
    for dest in (session_dir, pcap_dest):
        if _exists(dest):
            raise DriveError("đặt tệp vào chỗ cuối", f"đích đã tồn tại, không ghi đè: {dest}",
                             f"Các tệp đã tải và kiểm tra nằm ở {tmp_dir}, được giữ nguyên. Tự xử lý đích rồi chạy lại.")
    moves = [
        (tmp_dir / "scanner.json", session_dir / "scanner.json"),
        (tmp_dir / "command.log", session_dir / "command.log"),
        (tmp_dir / f"{run_id}.target.json", session_dir / "target.json"),      # đổi tên: bỏ phần run_id
        (tmp_dir / f"{run_id}.pcap", pcap_dest),
    ]
    try:
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        PCAP_DIR.mkdir(parents=True, exist_ok=True)
        session_dir.mkdir()
        for source, dest in moves:
            os.replace(source, dest)
    except OSError as exc:
        raise DriveError("đặt tệp vào chỗ cuối", f"lỗi hệ thống khi đặt tệp của run {run_id}: {exc}",
                         f"Có thể một phần tệp đã nằm ở {session_dir} hoặc {pcap_dest}; các tệp còn lại ở {tmp_dir}. "
                         "Công cụ không xóa gì: hãy tự kiểm tra và chuyển các tệp dở dang sang chỗ khác rồi chạy lại.") from None
    warnings: list[str] = []
    for folder in (tmp_dir, TMP_DIR):               # chỉ rmdir khi thư mục RỖNG
        try:
            os.rmdir(folder)
        except OSError:
            if folder == tmp_dir:
                warnings.append(f"không dọn được thư mục tạm {tmp_dir} (không rỗng?)")
    return warnings


def execute_run(runner: Any, item: PlannedRun) -> tuple[str, list[str]]:
    """Thực hiện MỘT run từ đầu đến cuối; trả ``(sha256 PCAP, cảnh báo)``. Lỗi thì ném ``DriveError``.

    Nếu lỗi xảy ra khi target đang bắt gói, target được dừng êm (Ctrl+C) trước khi ném lỗi tiếp."""
    run_id = item.run_id
    validate_run_id_text(run_id)
    check_no_leftover_processes(runner)
    _remote_check_unused(runner, SCANNER, run_id, scanner_paths(run_id))
    _remote_check_unused(runner, TARGET, run_id, target_paths(run_id))

    proc: Any = None
    stopped = False
    try:
        try:
            proc = runner.start(ssh_args(TARGET, target_capture_command(run_id), force_tty=True))
        except OSError as exc:
            raise DriveError("khởi động bắt gói trên target", f"không chạy được ssh: {exc}", "Kiểm tra ssh có trong PATH.") from None
        if not proc.wait_for_text(READY_MARKER, READY_TIMEOUT_S):
            raise DriveError("khởi động bắt gói trên target",
                             f"không thấy dòng '{READY_MARKER}' sau {READY_TIMEOUT_S} giây. Đầu ra target: {_tail(proc.output())}",
                             "Chạy tay `bash target_capture.sh` trên ps-target để xem lỗi." + _AFTER_VM_NOTE.format(rid=run_id))

        scanner = runner.run(ssh_args(SCANNER, scanner_session_command(item.scenario, item.letter)), run_timeout_s(item),
                             SCANNER_CONFIRM_INPUT)
        if scanner.returncode != 0 or not contains_marker(scanner.stdout, DONE_MARKER):
            raise DriveError("chạy phiên trên scanner",
                             f"scanner_session.sh lỗi (mã thoát {scanner.returncode}, "
                             f"{'có' if contains_marker(scanner.stdout, DONE_MARKER) else 'không có'} dòng '{DONE_MARKER}'). "
                             f"Stdout: {_tail(scanner.stdout)} | Stderr: {_tail(scanner.stderr)}",
                             "Run này KHÔNG hợp lệ và công cụ không tự thử lại." + _AFTER_VM_NOTE.format(rid=run_id))

        code = stop_target(proc)
        stopped = True
        if code != 0:
            raise DriveError("dừng bắt gói",
                             f"target_capture.sh thoát với mã {code} (khác 0; mã 3 nghĩa là phải ép dừng tcpdump). "
                             f"Đầu ra target: {_tail(proc.output())}",
                             "Run này KHÔNG hợp lệ." + _AFTER_VM_NOTE.format(rid=run_id))
    except DriveError as exc:
        if proc is not None and not stopped:
            exc.note = abort_target(proc)
        raise
    except KeyboardInterrupt:
        if proc is not None and not stopped:
            abort_target(proc)
        raise

    tmp_dir = TMP_DIR / run_id
    download_run(runner, run_id, tmp_dir)
    try:
        pcap_sha = verify_run_files(run_id, tmp_dir / "scanner.json", tmp_dir / "command.log",
                                    tmp_dir / f"{run_id}.target.json", tmp_dir / f"{run_id}.pcap")
    except (ValueError, OSError) as exc:
        raise DriveError("kiểm tra toàn vẹn", str(exc), f"Các tệp đã tải nằm ở {tmp_dir}, được giữ nguyên để bạn xem.") from None
    return pcap_sha, publish_run(run_id, tmp_dir)


# --------------------------------------------------------------------------
# Nhật ký, in ấn, vòng lặp chính
# --------------------------------------------------------------------------
def _say(message: str = "") -> None:
    print(message, flush=True)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_log(run_id: str, status: str, started: str, finished: str, pcap_sha: str | None, note: str) -> None:
    """Thêm MỘT dòng JSON vào ``drive_log.jsonl`` (chỉ append). Lỗi ghi nhật ký chỉ cảnh báo, không làm hỏng run."""
    entry = {"run_id": run_id, "status": status, "started_utc": started, "finished_utc": finished,
             "pcap_sha256": pcap_sha, "note": note}
    try:
        DRIVE_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(DRIVE_LOG, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as exc:
        _say(f"CẢNH BÁO: không ghi được nhật ký {DRIVE_LOG}: {exc}")


def _minutes_left(plan: Sequence[PlannedRun], done_count: int) -> int:
    return math.ceil(sum(item.est_seconds for item in plan[done_count:]) / 60)


def print_plan(plan: Sequence[PlannedRun], limit: int | None, selected: Sequence[PlannedRun]) -> None:
    total_s = sum(item.est_seconds for item in selected)
    _say(f"Kế hoạch tập '{PLAN_SET}': {len(plan)} run (27 kịch bản quét x1 + 6 kịch bản bình thường x3), "
         f"thứ tự xáo trộn xác định bằng PLAN_SEED={PLAN_SEED}.")
    if limit is not None:
        _say(f"{ENV_LIMIT}={limit}: chỉ xét {len(selected)} run đầu của kế hoạch (tính cả run đã hoàn tất sẽ bị bỏ qua).")
    for index, item in enumerate(selected, start=1):
        _say(f"  {index:2d}. {item.run_id}  (ước lượng {item.est_seconds} giây)")
    _say(f"Ước lượng tổng: khoảng {math.ceil(total_s / 60)} phút (chỉ là ƯỚC TÍNH, cổng lọc thường lâu hơn).")


def print_dry_run(selected: Sequence[PlannedRun]) -> None:
    """Chế độ khô: in các lệnh sẽ chạy (cùng hàm dựng đối số với chế độ thật) mà KHÔNG gọi ssh/scp."""
    _say()
    _say("[CHẠY KHÔ] Không gọi ssh/scp, không tạo tệp hay thư mục. Đặt LAB_DRIVE_EXECUTE=1 để chạy thật.")
    _say(f"ssh sẽ dùng: {resolve_executable(SSH_EXE)}")
    _say(f"scp sẽ dùng: {resolve_executable(SCP_EXE)}")
    _say("--- Preflight (mỗi lệnh chạy qua ssh) ---")
    for step in preflight_steps():
        _say(f"  {step.label}")
        _say(f"    {display_command(ssh_args(step.vm, step.command))}")
    _say("  Kiểm tra cục bộ: không có run test_* dở dang trong data/raw/lab")
    if not selected:
        return
    first = selected[0]
    _say(f"--- Các lệnh của MỘT run (ví dụ run đầu: {first.run_id}); run khác chỉ khác run_id/kịch bản/chữ cái ---")
    _say("  Trước MỖI run lặp lại 3 lệnh pgrep ở phần preflight (không còn nmap/scanner_session.sh/tcpdump sót lại).")
    commands = [
        ("Kiểm scanner chưa dùng run_id", ssh_args(SCANNER, remote_exists_command(scanner_paths(first.run_id)))),
        ("Kiểm target chưa dùng run_id", ssh_args(TARGET, remote_exists_command(target_paths(first.run_id)))),
        ("Target: bắt gói (tiến trình ssh -tt dài; ghi Ctrl+C = byte 0x03 vào stdin để dừng)",
         ssh_args(TARGET, target_capture_command(first.run_id), force_tty=True)),
        (f"Scanner: chạy phiên (stdin = 'co\\n', timeout {run_timeout_s(first)} giây)",
         ssh_args(SCANNER, scanner_session_command(first.scenario, first.letter))),
        ("Tải từ scanner", scp_args(SCANNER, [f"sessions/{first.run_id}/scanner.json",
                                              f"sessions/{first.run_id}/command.log"], str(TMP_DIR / first.run_id))),
        ("Tải từ target", scp_args(TARGET, [f"captures/{first.run_id}.target.json",
                                            f"captures/{first.run_id}.pcap"], str(TMP_DIR / first.run_id))),
    ]
    for label, args in commands:
        _say(f"  {label}")
        _say(f"    {display_command(args)}")
    _say(f"Sau khi kiểm sha256: os.replace vào {SESSIONS_DIR / first.run_id}{os.sep} và {PCAP_DIR / (first.run_id + '.pcap')}; "
         f"ghi nhật ký {DRIVE_LOG}.")


def _print_failure(item: PlannedRun | None, error: DriveError) -> None:
    _say()
    _say("=== DỪNG (lỗi đầu tiên, không tự thử lại) ===")
    if item is not None:
        _say(f"Run bị hỏng: {item.run_id}")
    _say(f"Bước: {error.step}")
    _say(f"Lý do: {error.message}{error.note}")
    if error.action:
        _say(f"Việc cần làm: {error.action}")


def drive(env: Mapping[str, str], runner: Any = None) -> int:
    """Điều phối toàn bộ; trả mã thoát (0 = thành công). ``runner`` chỉ dùng khi ``LAB_DRIVE_EXECUTE=1``."""
    _say("Thu 45 run TEST tự động. CHỈ chạy trên mạng host-only đã duyệt (xem data/raw/lab/PHAM_VI.txt): "
         "ps-scanner 192.168.56.10 quét ps-target 192.168.56.20; không địa chỉ nào khác.")
    try:
        execute, limit = read_settings(env)
        plan = plan_runs(lab_collect.scenario_catalog())
    except DriveError as exc:
        _print_failure(None, exc)
        return 2
    selected = plan[:limit] if limit is not None else plan
    print_plan(plan, limit, selected)
    if not execute:
        print_dry_run(selected)
        return 0

    runner = runner or Runner()
    _say()
    _say(f"CHẠY THẬT ({ENV_EXECUTE}=1). Lệnh sudo duy nhất là các lệnh KIỂM ở preflight; không nhập/ truyền mật khẩu.")
    try:
        run_preflight(runner)
    except PreflightError as exc:
        _print_failure(None, exc)
        return 1
    except KeyboardInterrupt:
        _say("Đã ngắt trong lúc preflight; chưa chạy run nào.")
        return 130

    total = len(selected)
    collected = skipped = 0
    for index, item in enumerate(selected, start=1):
        state, detail = local_run_state(item.run_id)
        if state == "complete":
            skipped += 1
            _say(f"[{index}/{total}] {item.run_id} ... BỎ QUA (đã hoàn tất, sha256 khớp)")
            continue
        if state == "partial":
            _print_failure(item, DriveError(
                "kiểm tra cục bộ", f"run dở dang: {detail}",
                "Công cụ không ghi đè hay xóa. Hãy tự chuyển các tệp của run này sang chỗ khác (cả trên VM nếu đã chạy: "
                "~/captures/<run_id>.* và ~/sessions/<run_id>) rồi chạy lại."))
            return 1
        started = _utc_now()
        _say(f"[{index}/{total}] {item.run_id} ... đang chạy (ước lượng {item.est_seconds} giây)")
        try:
            pcap_sha, warnings = execute_run(runner, item)
        except DriveError as exc:
            write_log(item.run_id, "failed", started, _utc_now(), None, f"{exc.step}: {exc.message}{exc.note}")
            _print_failure(item, exc)
            return 1
        except KeyboardInterrupt:
            write_log(item.run_id, "failed", started, _utc_now(), None, "bị người dùng ngắt (Ctrl+C)")
            _say()
            _say(f"=== DỪNG: người dùng ngắt (Ctrl+C) khi đang chạy {item.run_id}. Đã cố gửi Ctrl+C cho target để "
                 "tcpdump kết thúc. Run này dở dang và KHÔNG hợp lệ: kiểm tra ps-target bằng `pgrep -a tcpdump`, "
                 "chuyển tay ~/captures/<run_id>.* và ~/sessions/<run_id> trên VM cũng như .drive_tmp/<run_id> cục bộ "
                 "(nếu có) sang chỗ khác rồi chạy lại. Trên ps-scanner cũng kiểm tra nmap còn chạy không: `pgrep -a nmap`, "
                 "nếu có thì `sudo pkill nmap` (ngắt ssh không dừng được script scanner vì nó chạy không pty). "
                 "Lần chạy sau sẽ từ chối bắt đầu nếu còn nmap, scanner_session.sh hoặc tcpdump. "
                 f"{DONT_CTRL_C_TWICE} ===")
            return 130
        collected += 1
        note = "; ".join(warnings) if warnings else "đạt: sha256 PCAP và command.log khớp"
        write_log(item.run_id, "ok", started, _utc_now(), pcap_sha, note)
        for warning in warnings:
            _say(f"  CẢNH BÁO: {warning}")
        _say(f"[{index}/{total}] {item.run_id} ... OK (còn khoảng {_minutes_left(selected, index)} phút)")

    _say()
    _say(f"Hoàn tất: thu mới {collected} run, bỏ qua {skipped} run đã có, trong {total} run đã xét.")
    _say("Bước tiếp theo (bạn tự làm): chạy experiments/lab_collect.py với tập 'test' và tự kiểm tra manifest/báo cáo; "
         "công cụ này không đóng gói và không xác nhận dữ liệu thay bạn.")
    return 0


def main() -> None:
    """Điểm vào khi chạy trực tiếp: chỉ đọc hai biến môi trường, không đọc dòng lệnh."""
    lab_collect.configure_output_encoding()
    raise SystemExit(drive(os.environ))


if __name__ == "__main__":
    main()
