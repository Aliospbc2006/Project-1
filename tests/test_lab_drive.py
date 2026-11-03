"""Kiểm tra ``experiments/lab_drive.py`` (P15: tự động hóa thu 45 run TEST qua ssh/scp).

AN TOÀN: KHÔNG test nào chạy ssh/scp/subprocess thật hay chạm mạng. Toàn bộ VM được thay bằng bộ chạy GIẢ
(``FakeLab``) và phiên ``ssh -tt`` GIẢ (``FakeSession``) ghi mọi bước vào một danh sách sự kiện chung. Mọi tệp ghi vào
``tmp_path`` (các đường dẫn gốc của ``lab_drive`` được monkeypatch), không test nào chạm ``data/`` của repo. Các tệp
phiên, PCAP dùng trong test là dữ liệu TỔNG HỢP, KHÔNG phải PCAP lab thật.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

import _exp_helpers as h

lc = h.load_experiment("lab_collect")
ld = h.load_experiment("lab_drive")

CATALOG = lc.scenario_catalog()
PLAN = ld.plan_runs(CATALOG)
FIRST = PLAN[0]


# --------------------------------------------------------------------------
# Bộ giả
# --------------------------------------------------------------------------
class FakeSession:
    """Thay ``SshSession``: ghi sự kiện, chỉ thoát khi đã nhận đủ số Ctrl+C cần thiết."""

    def __init__(self, events: list, *, ready: bool = True, exit_code: int = 0, ctrl_c_needed: int | None = 1) -> None:
        self.events = events
        self.ready = ready
        self.exit_code = exit_code
        self.ctrl_c_needed = ctrl_c_needed          # None = không bao giờ thoát
        self.ctrl_c_count = 0
        self.exited = False
        self.killed = False

    def wait_for_text(self, marker: str, timeout: float) -> bool:
        self.events.append(("ready", marker, timeout))
        return self.ready

    def send_ctrl_c(self) -> None:
        self.ctrl_c_count += 1
        self.events.append(("ctrl_c", self.ctrl_c_count))

    def poll(self):
        return self.exit_code if self.exited else None

    def wait(self, timeout: float):
        if self.ctrl_c_needed is not None and self.ctrl_c_count >= self.ctrl_c_needed:
            self.exited = True
            self.events.append(("target_exit", self.exit_code))
            return self.exit_code
        return None

    def kill(self) -> None:
        self.killed = True
        self.events.append(("kill",))

    def output(self) -> str:
        return "Đang bắt gói (PID sudo 1, PID tcpdump 2)"


def ss_output(ports) -> str:
    lines = ["State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process"]
    lines += [f"LISTEN 0      5      192.168.56.20:{port}     0.0.0.0:*" for port in sorted(ports)]
    return "\n".join(lines) + "\n"


class FakeLab:
    """Thay ``Runner``: mô phỏng hai VM. Mọi lệnh được ghi vào ``events``; lệnh lạ làm test hỏng."""

    def __init__(self, events: list | None = None) -> None:
        self.events = [] if events is None else events
        self.calls: list[tuple[list[str], bytes | None]] = []
        self.responses: dict[str, ld.CommandResult] = {}
        self.exists_rc = {2210: 1, 2220: 1}
        self.scanner_result = ld.CommandResult(0, f"Phiên ...\n{ld.DONE_MARKER} (Ctrl+C)\n", "")
        self.scanner_exception: BaseException | None = None
        self.session_kwargs: dict = {}
        self.sessions: list[FakeSession] = []
        self.bad_pcap_sha = False
        self.scanner_exit_code = 0
        self.scp_fail_port: int | None = None
        self.current_rid: str | None = None
        self.target_run_id_wrong = False
        self.scanner_run_id_wrong = False
        self.rc_queue: dict[str, list[int]] = {}          # mã thoát lần lượt cho một lệnh (rồi quay về mặc định)
        for command in PGREP_COMMANDS:
            self.responses[command] = ld.CommandResult(1, "", "")
        self.responses["echo lab-drive-ok"] = ld.CommandResult(0, "lab-drive-ok\n", "")
        self.responses["sudo -n true"] = ld.CommandResult(0, "", "")
        self.responses["sudo -n -v"] = ld.CommandResult(0, "", "")
        self.responses[ld.SCANNER_IPTABLES_CHECK] = ld.CommandResult(0, "", "")
        self.responses[ld.TARGET_IPTABLES_CHECK] = ld.CommandResult(0, "", "")
        self.responses["ss -ltn"] = ld.CommandResult(0, ss_output(ld.REQUIRED_TARGET_PORTS | {631}), "")
        for names in (ld.SCANNER_SCRIPTS, ld.TARGET_SCRIPTS):
            command = "sha256sum " + " ".join(f"~/{name}" for name in names)
            self.responses[command] = ld.CommandResult(0, self.sha_text(names), "")
        self.identity_by_port: dict[int, ld.CommandResult] = {}

    @staticmethod
    def sha_text(names, override: dict | None = None) -> str:
        override = override or {}
        return "".join(f"{override.get(n, ld.file_sha256(ld.LAB_SCRIPTS_DIR / n))}  /home/kali/{n}\n" for n in names)

    # --- giao diện Runner ---
    def run(self, args, timeout, input_bytes=None):
        args = list(args)
        assert all(isinstance(a, str) for a in args), "đối số phải là chuỗi"
        self.calls.append((args, input_bytes))
        exe = Path(args[0]).stem.lower()
        if exe == "scp":
            return self._scp(args)
        assert exe == "ssh", f"chương trình lạ: {args[0]}"
        port = int(args[args.index("-p") + 1])
        command = args[-1]
        if command == "hostname; ip -4 -o addr show dev eth1":
            vm = ld.SCANNER if port == ld.SCANNER.ssh_port else ld.TARGET
            self.events.append(("pre", command))
            return self.identity_by_port.get(port, ld.CommandResult(0, f"{vm.hostname}\n2: eth1 inet {vm.ip}/24 x\n", ""))
        if command in PGREP_COMMANDS:
            self.events.append(("proc", command))
            if self.rc_queue.get(command):
                return ld.CommandResult(self.rc_queue[command].pop(0), "4242\n", "")
            return self.responses[command]
        if command in self.responses:
            self.events.append(("pre", command))
            return self.responses[command]
        if command.startswith("test "):
            self.events.append(("exists", port))
            return ld.CommandResult(self.exists_rc[port], "", "")
        if command.startswith("bash ~/scanner_session.sh"):
            self.events.append(("scanner", command, input_bytes))
            if self.scanner_exception is not None:
                raise self.scanner_exception
            return self.scanner_result
        raise AssertionError(f"lệnh không mong đợi: {args}")

    def start(self, args):
        args = list(args)
        assert args[1] == "-tt", "tiến trình dài phải dùng ssh -tt (pty)"
        self.calls.append((args, None))
        self.events.append(("start", args[-1]))
        self.current_rid = args[-1].rsplit(" ", 1)[-1]
        session = FakeSession(self.events, **self.session_kwargs)
        self.sessions.append(session)
        return session

    def _scp(self, args):
        port = int(args[args.index("-P") + 1])
        self.events.append(("scp", port))
        if self.scp_fail_port == port:
            return ld.CommandResult(1, "", "scp: lỗi giả")
        dest = Path(args[-1])
        assert dest.is_dir(), "thư mục tạm phải tồn tại trước khi scp"
        remote = [a.split(":", 1)[1] for a in args if a.startswith("kali@127.0.0.1:")]
        rid = self.current_rid
        assert rid is not None, "scp trước khi khởi động target"
        expected = {2210: {f"sessions/{rid}/scanner.json", f"sessions/{rid}/command.log"},
                    2220: {f"captures/{rid}.target.json", f"captures/{rid}.pcap"}}[port]
        assert set(remote) == expected and len(remote) == 2, f"đường dẫn remote sai: {remote}"
        pcap = f"PCAP tổng hợp của {rid}".encode("utf-8")
        log = f"log của {rid}\n".encode("utf-8")
        if port == 2210:
            log_sha = hashlib.sha256(log).hexdigest()
            document = {"run_id": "test_khac_a" if self.scanner_run_id_wrong else rid, "exit_code": self.scanner_exit_code,
                        "command_log_sha256": log_sha}
            (dest / "scanner.json").write_text(json.dumps(document), encoding="utf-8")
            (dest / "command.log").write_bytes(log)
        else:
            sha = "0" * 64 if self.bad_pcap_sha else hashlib.sha256(pcap).hexdigest()
            document = {"run_id": "test_khac_a" if self.target_run_id_wrong else rid, "pcap_sha256": sha,
                        "pcap_file": f"{rid}.pcap"}
            (dest / f"{rid}.target.json").write_text(json.dumps(document), encoding="utf-8")
            (dest / f"{rid}.pcap").write_bytes(pcap)
        return ld.CommandResult(0, "", "")

    # --- tiện ích cho test ---
    def commands(self) -> list[str]:
        return [args[-1] for args, _ in self.calls if Path(args[0]).stem.lower() == "ssh"]


class ExplodingRunner:
    """Bộ chạy không được phép bị gọi (chế độ khô)."""

    def run(self, *args, **kwargs):
        raise AssertionError("chế độ khô không được gọi Runner.run")

    def start(self, *args, **kwargs):
        raise AssertionError("chế độ khô không được gọi Runner.start")


@pytest.fixture
def lab_dirs(tmp_path, monkeypatch):
    """Đổi mọi đường dẫn gốc của lab_drive vào tmp_path (đường dẫn có khoảng trắng như 'D:\\Project 1')."""
    base = tmp_path / "Project 1" / "data" / "raw" / "lab"
    monkeypatch.setattr(ld, "DATA_LAB_DIR", base)
    monkeypatch.setattr(ld, "SESSIONS_DIR", base / "sessions")
    monkeypatch.setattr(ld, "PCAP_DIR", base / "test")
    monkeypatch.setattr(ld, "TMP_DIR", base / ".drive_tmp")
    monkeypatch.setattr(ld, "DRIVE_LOG", base / "drive_log.jsonl")
    return base


@pytest.fixture(autouse=True)
def no_real_processes(monkeypatch):
    """Lưới an toàn: mọi lần gọi subprocess thật trong test này đều hỏng."""
    def boom(*args, **kwargs):
        raise AssertionError("test không được chạy subprocess thật")
    monkeypatch.setattr(ld.subprocess, "run", boom)
    monkeypatch.setattr(ld.subprocess, "Popen", boom)


def make_complete_run(base: Path, run_id: str, *, pcap_sha_ok: bool = True) -> None:
    """Dựng đủ bốn tệp hợp lệ của một run (tổng hợp) vào đúng chỗ cuối."""
    session_dir = base / "sessions" / run_id
    session_dir.mkdir(parents=True)
    (base / "test").mkdir(parents=True, exist_ok=True)
    log = b"log\n"
    pcap = b"pcap tong hop"
    (session_dir / "command.log").write_bytes(log)
    (base / "test" / f"{run_id}.pcap").write_bytes(pcap)
    (session_dir / "scanner.json").write_text(json.dumps(
        {"run_id": run_id, "exit_code": 0, "command_log_sha256": hashlib.sha256(log).hexdigest()}), encoding="utf-8")
    sha = hashlib.sha256(pcap).hexdigest() if pcap_sha_ok else "f" * 64
    (session_dir / "target.json").write_text(json.dumps({"run_id": run_id, "pcap_sha256": sha}), encoding="utf-8")


def read_log(base: Path) -> list[dict]:
    path = base / "drive_log.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


PGREP_COMMANDS = ("pgrep -x nmap", "pgrep -f '[s]canner_session.sh'", "pgrep -x tcpdump")
EXECUTE_ONE = {"LAB_DRIVE_EXECUTE": "1", "LAB_DRIVE_LIMIT": "1"}


# --------------------------------------------------------------------------
# Kế hoạch
# --------------------------------------------------------------------------
def test_plan_has_45_runs_with_expected_structure():
    assert len(PLAN) == 45
    scan = [i for i in PLAN if CATALOG[i.scenario].kind == "scan"]
    normal = [i for i in PLAN if CATALOG[i.scenario].kind == "normal"]
    assert len(scan) == 27 and len(normal) == 18
    assert {i.letter for i in scan} == {"a"} and len({i.scenario for i in scan}) == 27
    assert len({i.scenario for i in normal}) == 6
    for name in {i.scenario for i in normal}:
        assert sorted(i.letter for i in normal if i.scenario == name) == ["a", "b", "c"]
    ids = [i.run_id for i in PLAN]
    assert len(set(ids)) == 45
    for item in PLAN:
        assert item.run_id == f"test_{item.scenario}_{item.letter}"
        assert item.scenario in CATALOG and len(item.run_id) <= 80 and item.letter in "abc"


def test_plan_is_deterministic_and_seed_based():
    assert ld.PLAN_SEED == 20261103 and ld.PLAN_SET == "test"
    assert ld.plan_runs(lc.scenario_catalog()) == ld.plan_runs(lc.scenario_catalog()) == PLAN


def test_plan_order_is_shuffled_not_catalog_order():
    unshuffled = [(name, letter) for name, spec in CATALOG.items()
                  for letter in ("abc" if spec.kind == "normal" else "a")]
    assert [(i.scenario, i.letter) for i in PLAN] != unshuffled
    assert [i.scenario for i in PLAN][:5] != list(CATALOG)[:5]


def test_estimate_formula():
    assert ld.estimate_seconds(8, 5) == 60            # 5 + 1,6 + 20 + 3 + 30 = 59,6 -> 60
    assert ld.estimate_seconds(128, 0.5) == 314       # 5 + 256 + 20 + 3 + 30
    item = next(i for i in PLAN if i.scenario == "scan-closed-8p-5pps")
    assert item.est_seconds == 60
    assert ld.run_timeout_s(item) == 2 * 60 + 120
    assert ld.estimate_seconds(128, 0.5, 128) == 826  # cổng lọc bị gửi 3 lần: 5 + 384/0.5 + 20 + 3 + 30


def test_filtered_scenarios_use_send_factor_and_timeout_has_margin():
    """scan-filtered-128p-0.5pps: nmap gửi 3 SYN/cổng lọc nên thực tế ~811 s; timeout phải dư rộng (m1)."""
    worst = next(i for i in PLAN if i.scenario == "scan-filtered-128p-0.5pps")
    real_expected = 3 * 128 / 0.5 + 5 + 20 + 3
    assert worst.est_seconds == 826 and worst.est_seconds >= real_expected
    assert ld.run_timeout_s(worst) >= 1.5 * real_expected
    assert ld.run_timeout_s(worst) >= 2 * real_expected + 120                  # biên >= 2x thời lượng thực dự kiến + 120 s
    mixed = next(i for i in PLAN if i.scenario == "scan-mixed-128p-0.5pps")     # 62 cổng lọc: gói = 128 + 2 x 62
    assert mixed.est_seconds == 5 + 252 / 0.5 + 20 + 3 + 30
    closed = next(i for i in PLAN if i.scenario == "scan-closed-128p-0.5pps")
    assert closed.est_seconds == 314
    for item in PLAN:                                                             # không ca nào bị ước lượng thấp hơn công thức scenarios.sh
        spec = CATALOG[item.scenario]
        sent = spec.ports + 2 * ld.count_filtered_ports(spec)
        assert item.est_seconds >= 5 + sent / spec.rate_pps + 20 + 3


@pytest.mark.parametrize("mutate", ["short", "duplicate", "long_id", "bad_letter", "unknown", "wrong_repeat", "bad_chars"])
def test_validate_plan_rejects_bad_plans(mutate):
    plan = list(PLAN)
    if mutate == "short":
        plan = plan[:-1]
    elif mutate == "duplicate":
        plan[1] = plan[0]
    elif mutate == "long_id":
        plan[0] = ld.PlannedRun("test_" + "x" * 80 + "_a", plan[0].scenario, "a", 60)
    elif mutate == "bad_letter":
        plan[0] = ld.PlannedRun(f"test_{plan[0].scenario}_A", plan[0].scenario, "A", 60)
    elif mutate == "unknown":
        plan[0] = ld.PlannedRun("test_khong-co_a", "khong-co", "a", 60)
    elif mutate == "bad_chars":
        bad = ld.PlannedRun("test_normal web;x_a", "normal web;x", "a", 60)
        plan[0] = bad
        catalog = dict(CATALOG)
        catalog["normal web;x"] = next(iter(CATALOG.values()))
        with pytest.raises(ld.DriveError, match="ký tự ngoài bộ"):
            ld.validate_plan(plan, catalog)
        return
    elif mutate == "wrong_repeat":
        victim = next(i for i in plan if CATALOG[i.scenario].kind == "normal" and i.letter == "c")
        idx = plan.index(victim)
        scan = next(i for i in plan if CATALOG[i.scenario].kind == "scan")
        plan[idx] = ld.PlannedRun(f"test_{scan.scenario}_b", scan.scenario, "b", 60)
    with pytest.raises(ld.DriveError):
        ld.validate_plan(plan, CATALOG)


# --------------------------------------------------------------------------
# Cài đặt, chế độ khô, LIMIT
# --------------------------------------------------------------------------
@pytest.mark.parametrize("env,expected", [
    ({}, (False, None)),
    ({"LAB_DRIVE_EXECUTE": "0"}, (False, None)),
    ({"LAB_DRIVE_EXECUTE": "1"}, (True, None)),
    ({"LAB_DRIVE_EXECUTE": "1", "LAB_DRIVE_LIMIT": "3"}, (True, 3)),
    ({"LAB_DRIVE_LIMIT": " 12 "}, (False, 12)),
])
def test_read_settings_valid(env, expected):
    assert ld.read_settings(env) == expected


@pytest.mark.parametrize("env", [
    {"LAB_DRIVE_LIMIT": "0"}, {"LAB_DRIVE_LIMIT": "-1"}, {"LAB_DRIVE_LIMIT": "abc"}, {"LAB_DRIVE_LIMIT": "1.5"},
    {"LAB_DRIVE_LIMIT": ""}, {"LAB_DRIVE_LIMIT": "+2"}, {"LAB_DRIVE_LIMIT": "٣"}, {"LAB_DRIVE_EXECUTE": "yes"},
    {"LAB_DRIVE_EXECUTE": "2"},
])
def test_read_settings_invalid(env):
    with pytest.raises(ld.DriveError):
        ld.read_settings(env)


def test_dry_run_prints_plan_and_commands_without_runner_or_files(lab_dirs, capsys):
    code = ld.drive({"SSH_HOST": "10.0.0.1", "LAB_DRIVE_TARGET": "8.8.8.8"}, runner=ExplodingRunner())
    out = capsys.readouterr().out
    assert code == 0
    assert "[CHẠY KHÔ]" in out and "host-only" in out and "PHAM_VI.txt" in out
    assert out.count("test_") >= 45 and PLAN[0].run_id in out and PLAN[-1].run_id in out
    first = PLAN[0].run_id
    assert "-tt" in out and "StrictHostKeyChecking=yes" in out and f"bash ~/target_capture.sh {first}" in out
    scp_lines = [line for line in out.splitlines() if "-P 2220" in line and "scp" in line.lower()]
    assert len(scp_lines) == 1
    assert f"kali@127.0.0.1:captures/{first}.target.json kali@127.0.0.1:captures/{first}.pcap" in scp_lines[0]
    assert any("-P 2210" in line and f"kali@127.0.0.1:sessions/{first}/scanner.json" in line for line in out.splitlines())
    assert "pgrep -x nmap" in out and "pgrep -x tcpdump" in out
    assert "10.0.0.1" not in out and "8.8.8.8" not in out            # chỉ hai biến môi trường được đọc
    assert not lab_dirs.exists() and not lab_dirs.parent.exists()      # chế độ khô không tạo gì


def test_dry_run_with_explicit_zero_and_limit(lab_dirs, capsys):
    code = ld.drive({"LAB_DRIVE_EXECUTE": "0", "LAB_DRIVE_LIMIT": "2"}, runner=ExplodingRunner())
    out = capsys.readouterr().out
    assert code == 0
    assert PLAN[0].run_id in out and PLAN[1].run_id in out and PLAN[2].run_id not in out
    assert "LAB_DRIVE_LIMIT=2" in out and "bỏ qua" in out


@pytest.mark.parametrize("env", [{"LAB_DRIVE_LIMIT": "0"}, {"LAB_DRIVE_LIMIT": "x"}, {"LAB_DRIVE_EXECUTE": "yes"}])
def test_invalid_settings_stop_with_vietnamese_message(env, lab_dirs, capsys):
    code = ld.drive(env, runner=ExplodingRunner())
    out = capsys.readouterr().out
    assert code == 2 and "DỪNG" in out and "Lý do" in out and not lab_dirs.exists()


# --------------------------------------------------------------------------
# Dựng lệnh và an toàn
# --------------------------------------------------------------------------
def test_ssh_and_scp_arguments():
    args = ld.ssh_args(ld.SCANNER, "echo x")
    assert Path(args[0]).stem.lower() == "ssh"
    assert args[1:] == ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes",
                        "-p", "2210", "kali@127.0.0.1", "echo x"]
    tty = ld.ssh_args(ld.TARGET, "y", force_tty=True)
    assert tty[1] == "-tt" and "-p" in tty and tty[tty.index("-p") + 1] == "2220"
    windows_path = "D:\\Project 1\\data\\raw\\lab\\.drive_tmp\\run"
    scp = ld.scp_args(ld.TARGET, ["captures/a.pcap", "captures/a.target.json"], windows_path)
    assert Path(scp[0]).stem.lower() == "scp"
    assert scp[1:3] == ["-P", "2220"] and scp[-1] == windows_path
    assert "kali@127.0.0.1:captures/a.pcap" in scp and "StrictHostKeyChecking=yes" in scp
    for command in (args, tty, scp):
        assert not any("StrictHostKeyChecking=no" in part or "UserKnownHostsFile" in part for part in command)


def test_remote_commands_use_bash_tilde_and_quote_arguments():
    assert ld.target_capture_command("test_x_a") == "bash ~/target_capture.sh test_x_a"
    assert ld.scanner_session_command("scan-closed-8p-5pps", "a") == "bash ~/scanner_session.sh test scan-closed-8p-5pps a"
    nasty = ld.target_capture_command("a b;rm -rf ~")
    assert nasty == "bash ~/target_capture.sh 'a b;rm -rf ~'"
    nasty_scanner = ld.scanner_session_command("x; reboot", "$(id)")
    assert nasty_scanner == "bash ~/scanner_session.sh test 'x; reboot' '$(id)'"
    for text in (ld.target_capture_command("r"), ld.scanner_session_command("s", "a")):
        assert "'~" not in text and '"~' not in text            # ~ không được quote để shell VM mở rộng nó
    exists = ld.remote_exists_command(ld.target_paths("test_x_a"))
    assert exists.startswith("test -e ~/captures/test_x_a.pcap") and "test_x_a.target.json" in exists and "'~" not in exists
    assert ld.remote_exists_command(ld.scanner_paths("test_x_a")) == "test -e ~/sessions/test_x_a -o -L ~/sessions/test_x_a"


def test_markers_match_real_lab_scripts():
    target_text = ld.normalize_text((ld.LAB_SCRIPTS_DIR / "target_capture.sh").read_text(encoding="utf-8"))
    scanner_text = ld.normalize_text((ld.LAB_SCRIPTS_DIR / "scanner_session.sh").read_text(encoding="utf-8"))
    assert ld.normalize_text(ld.READY_MARKER) in target_text
    assert ld.normalize_text(ld.DONE_MARKER) in scanner_text
    assert ld.normalize_text("Đã bắt gói bên target chưa? (gõ co") in scanner_text and ld.SCANNER_CONFIRM_INPUT == b"co\n"


def test_contains_marker_tolerates_pty_noise_and_unicode_forms():
    noisy = "\x1b[?2004h\r\n\x1b[0mĐang bắt gói (PID sudo 12, PID tcpdump 13).\r\n"
    assert ld.contains_marker(noisy, ld.READY_MARKER)
    decomposed = __import__("unicodedata").normalize("NFD", noisy)
    assert ld.contains_marker(decomposed, ld.READY_MARKER)
    assert not ld.contains_marker("Dang bat goi", ld.READY_MARKER)


def test_module_source_has_no_forbidden_constructs():
    source = Path(ld.__file__).read_text(encoding="utf-8")
    for forbidden in ("argparse", "shell=True", "rmtree", "os.remove", "os.unlink", ".unlink(", "sys.argv", "Remove-Item",
                      "os.system", "StrictHostKeyChecking=no"):
        assert forbidden not in source, forbidden
    assert source.count("os.environ") == 1 and "drive(os.environ)" in source
    assert "\r" not in source


def test_popen_flags_new_process_group_on_windows(monkeypatch):
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)     # giá trị thật của Windows
    monkeypatch.setattr(sys, "platform", "win32")
    assert ld._popen_kwargs() == {"creationflags": 0x200}
    monkeypatch.setattr(sys, "platform", "linux")
    assert ld._popen_kwargs() == {}


# --------------------------------------------------------------------------
# Runner thật (với subprocess giả) và SshSession
# --------------------------------------------------------------------------
def test_real_runner_passes_list_without_shell(monkeypatch):
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"], captured["kwargs"] = args, kwargs
        return SimpleNamespace(returncode=0, stdout="xin chào".encode("utf-8"), stderr=b"")

    monkeypatch.setattr(ld.subprocess, "run", fake_run)
    result = ld.Runner().run(["ssh", "a b", "c;d"], 5, b"co\n")
    assert result == ld.CommandResult(0, "xin chào", "")
    assert captured["args"] == ["ssh", "a b", "c;d"] and isinstance(captured["args"], list)
    assert captured["kwargs"]["shell"] is False and captured["kwargs"]["input"] == b"co\n"
    assert captured["kwargs"]["timeout"] == 5
    ld.Runner().run(["ssh"], 5)
    assert captured["kwargs"]["stdin"] == subprocess.DEVNULL and "input" not in captured["kwargs"]


def test_real_runner_maps_timeout_and_missing_program(monkeypatch):
    def timeout_run(args, **kwargs):
        raise subprocess.TimeoutExpired(args, 1, output="phần đầu".encode("utf-8"))

    monkeypatch.setattr(ld.subprocess, "run", timeout_run)
    result = ld.Runner().run(["ssh"], 1)
    assert result.returncode == 124 and "phần đầu" in result.stdout and "hết giờ" in result.stderr

    def missing(args, **kwargs):
        raise FileNotFoundError("không có ssh")

    monkeypatch.setattr(ld.subprocess, "run", missing)
    assert ld.Runner().run(["ssh"], 1).returncode == 127


class FakePipe:
    """Ống stdout giả: trả lần lượt các khối byte rồi EOF."""

    def __init__(self, chunks):
        self.chunks = list(chunks)

    def read(self, size):
        return self.chunks.pop(0) if self.chunks else b""


class FakePopen:
    last: "FakePopen"

    def __init__(self, args, **kwargs):
        FakePopen.last = self
        self.args, self.kwargs = args, kwargs
        self.stdin = SimpleNamespace(written=[], write=lambda data: self.stdin.written.append(data),
                                     flush=lambda: None, close=lambda: None)
        self.stdout = FakePipe(self.chunks)
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def kill(self):
        self.returncode = -9


def test_ssh_session_finds_marker_split_across_chunks_and_sends_ctrl_c(monkeypatch):
    full = "\r\n\x1b[?2004h Đang bắt gói (PID sudo 1, PID tcpdump 2).\r\n".encode("utf-8")
    cut = full.index("ắ".encode("utf-8")) + 1                    # cắt GIỮA một ký tự UTF-8 nhiều byte
    FakePopen.chunks = [full[:cut], full[cut:]]
    monkeypatch.setattr(ld.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200, raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    session = ld.SshSession(["ssh", "-tt", "host", "bash ~/target_capture.sh r"])
    assert session.wait_for_text(ld.READY_MARKER, 5)
    session.send_ctrl_c()
    assert FakePopen.last.stdin.written == [b"\x03"]
    assert session.wait(1) == 0
    popen = FakePopen.last
    assert popen.kwargs["stdin"] == subprocess.PIPE and popen.kwargs["stderr"] == subprocess.STDOUT
    assert popen.kwargs.get("shell") is False and isinstance(popen.args, list)
    assert popen.kwargs["creationflags"] == 0x200                  # ssh nằm trong nhóm tiến trình riêng trên Windows


def test_ssh_session_marker_absent_returns_false_when_ssh_closes(monkeypatch):
    FakePopen.chunks = [b"Permission denied (publickey).\r\n"]
    monkeypatch.setattr(ld.subprocess, "Popen", FakePopen)
    session = ld.SshSession(["ssh"])
    assert session.wait_for_text(ld.READY_MARKER, 5) is False


# --------------------------------------------------------------------------
# Preflight
# --------------------------------------------------------------------------
def test_preflight_passes_on_healthy_vms_and_only_checks(lab_dirs):
    lab = FakeLab()
    ld.run_preflight(lab)
    commands = lab.commands()
    assert commands == [step.command for step in ld.preflight_steps()]       # chế độ khô in đúng danh sách này
    for command in commands:
        if "sudo" in command:
            assert "sudo -n" in command                                      # không bao giờ hỏi mật khẩu
        assert "iptables -A" not in command and "iptables -I" not in command
        assert not command.startswith(("nmap", "sudo nmap", "curl", "tcpdump", "sudo tcpdump"))
        if "nmap" in command or "tcpdump" in command:
            assert command in ("pgrep -x nmap", "pgrep -x tcpdump")             # chỉ pgrep KIỂM, không chạy nmap/tcpdump
    assert any("iptables -C OUTPUT" in c for c in commands) and any("iptables -C INPUT" in c for c in commands)


@pytest.mark.parametrize("name,key,port,result,needle", [
    ("ssh scanner", "echo lab-drive-ok", 2210, ld.CommandResult(255, "", "Permission denied (publickey)"), "ssh vào ps-scanner"),
    ("sudo true", "sudo -n true", None, ld.CommandResult(1, "", "a password is required"), "sudo không mật khẩu"),
    ("sudo -v", "sudo -n -v", None, ld.CommandResult(1, "", "a password is required"), "sudo -v không mật khẩu"),
    ("scanner iptables", ld.SCANNER_IPTABLES_CHECK, None, ld.CommandResult(1, "", "no rule"), "luật chặn SYN"),
    ("target iptables", ld.TARGET_IPTABLES_CHECK, None, ld.CommandResult(1, "", "no rule"), "luật DROP cổng 9000:9199"),
    ("ports", "ss -ltn", None, ld.CommandResult(0, ss_output(ld.REQUIRED_TARGET_PORTS - {8085}), ""), "8085"),
])
def test_preflight_each_failure_stops_with_message(name, key, port, result, needle, lab_dirs):
    lab = FakeLab()
    lab.responses[key] = result
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    text = f"{caught.value.message} {caught.value.action}"
    assert needle in text and "THẤT BẠI" in caught.value.message
    assert not any("iptables -A" in c for c in lab.commands())


def test_preflight_hint_for_missing_scanner_rule_prints_command_but_never_runs_it(lab_dirs):
    lab = FakeLab()
    lab.responses[ld.SCANNER_IPTABLES_CHECK] = ld.CommandResult(1, "", "")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "sudo iptables -A OUTPUT -o eth0 -p tcp --syn -j DROP" in caught.value.action
    assert not any("-A OUTPUT" in c for c in lab.commands())


def test_preflight_sudo_hint_says_no_password_is_ever_sent(lab_dirs):
    lab = FakeLab()
    lab.responses["sudo -n true"] = ld.CommandResult(1, "", "")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "KHÔNG BAO GIỜ truyền mật khẩu" in caught.value.action and "NOPASSWD" in caught.value.action


def test_preflight_identity_requires_hostname_or_ip(lab_dirs):
    lab = FakeLab()
    lab.identity_by_port[2210] = ld.CommandResult(0, "kali\n2: eth1 inet 192.168.56.10/24 x\n", "")     # sai hostname, đúng IP
    lab.identity_by_port[2220] = ld.CommandResult(0, "ps-target\n", "")                                    # đúng hostname, thiếu IP
    ld.run_preflight(lab)
    lab.identity_by_port[2220] = ld.CommandResult(0, "kali\n2: eth1 inet 192.168.56.77/24 x\n", "")       # sai cả hai
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "đúng máy ps-target" in caught.value.message


def test_preflight_script_hash_mismatch_and_missing(lab_dirs):
    lab = FakeLab()
    names = ld.SCANNER_SCRIPTS
    lab.responses["sha256sum " + " ".join(f"~/{n}" for n in names)] = ld.CommandResult(
        0, FakeLab.sha_text(names, {"scanner_session.sh": "0" * 64}), "")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "scanner_session.sh trên VM khác" in caught.value.message and "scp -P 2210" in caught.value.action
    lab = FakeLab()
    names = ld.TARGET_SCRIPTS
    lab.responses["sha256sum " + " ".join(f"~/{n}" for n in names)] = ld.CommandResult(
        1, FakeLab.sha_text(["target_prepare.sh"]), "sha256sum: ~/target_capture.sh: No such file")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "target_capture.sh chưa có trên VM" in caught.value.message and "scp -P 2220" in caught.value.action


def test_preflight_local_leftover_partial_run_stops(lab_dirs):
    (lab_dirs / "sessions" / "test_normal-web_a").mkdir(parents=True)
    (lab_dirs / "sessions" / "test_normal-web_a" / "scanner.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(FakeLab())
    assert "test_normal-web_a" in caught.value.message and "KHÔNG xóa" in caught.value.action


def test_preflight_allows_complete_runs_and_flags_tmp_leftover(lab_dirs):
    make_complete_run(lab_dirs, "test_normal-web_a")
    ld.run_preflight(FakeLab())                                # run hoàn tất: không phải dở dang
    (lab_dirs / ".drive_tmp" / "test_normal-web_b").mkdir(parents=True)
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(FakeLab())
    assert "test_normal-web_b" in caught.value.message and ".drive_tmp" in caught.value.message


def test_drive_stops_when_preflight_fails_and_runs_nothing(lab_dirs, capsys):
    lab = FakeLab()
    lab.responses["sudo -n true"] = ld.CommandResult(1, "", "")
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 1 and "DỪNG" in out and "Việc cần làm" in out
    assert not any(c.startswith("bash ") for c in lab.commands())
    assert not lab_dirs.exists()


# --------------------------------------------------------------------------
# Trạng thái cục bộ của run
# --------------------------------------------------------------------------
def test_local_run_state_classification(lab_dirs):
    rid = "test_normal-web_a"
    assert ld.local_run_state(rid) == ("absent", "")
    make_complete_run(lab_dirs, rid)
    assert ld.local_run_state(rid) == ("complete", "")
    (lab_dirs / "test" / f"{rid}.pcap").write_bytes(b"khac")                  # sha PCAP lệch
    state, detail = ld.local_run_state(rid)
    assert state == "partial" and "sha256" in detail
    rid2 = "test_normal-web_b"
    make_complete_run(lab_dirs, rid2)
    (lab_dirs / "sessions" / rid2 / "command.log").write_bytes(b"sua")        # sha command.log lệch
    assert ld.local_run_state(rid2)[0] == "partial"
    rid3 = "test_normal-web_c"
    make_complete_run(lab_dirs, rid3)
    (lab_dirs / "test" / f"{rid3}.pcap").unlink()                              # thiếu PCAP (chỉ trong test, tmp_path)
    state, detail = ld.local_run_state(rid3)
    assert state == "partial" and f"{rid3}.pcap" in detail
    make_complete_run(lab_dirs, "test_normal-burst_a", pcap_sha_ok=False)
    assert ld.local_run_state("test_normal-burst_a")[0] == "partial"


# --------------------------------------------------------------------------
# Luồng một run
# --------------------------------------------------------------------------
def spy_replace_and_log(monkeypatch, events):
    real_replace = ld.os.replace
    real_log = ld.write_log

    def replace(src, dst):
        events.append(("replace", Path(dst).name))
        return real_replace(src, dst)

    def log(run_id, status, started, finished, sha, note):
        events.append(("log", status))
        return real_log(run_id, status, started, finished, sha, note)

    monkeypatch.setattr(ld.os, "replace", replace)
    monkeypatch.setattr(ld, "write_log", log)


def test_successful_run_orders_steps_and_places_files(lab_dirs, monkeypatch, capsys):
    events: list = []
    lab = FakeLab(events)
    spy_replace_and_log(monkeypatch, events)
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 0, out
    rid = FIRST.run_id
    names = [e[0] for e in events]
    body = names[names.index("exists"):]
    assert body == ["exists", "exists", "start", "ready", "scanner", "ctrl_c", "target_exit", "scp", "scp",
                    "replace", "replace", "replace", "replace", "log"]
    assert [e[1] for e in events if e[0] == "exists"] == [2210, 2220]
    assert [e[1] for e in events if e[0] == "scp"] == [2210, 2220]
    assert [e[1] for e in events if e[0] == "replace"] == ["scanner.json", "command.log", "target.json", f"{rid}.pcap"]
    scanner_event = next(e for e in events if e[0] == "scanner")
    assert scanner_event[1] == f"bash ~/scanner_session.sh test {FIRST.scenario} {FIRST.letter}" and scanner_event[2] == b"co\n"
    assert next(e for e in events if e[0] == "start")[1] == f"bash ~/target_capture.sh {rid}"
    assert next(e for e in events if e[0] == "ready")[1:] == (ld.READY_MARKER, ld.READY_TIMEOUT_S)
    # tệp ở chỗ cuối, target.json đã đổi tên, thư mục tạm đã dọn
    session_dir = lab_dirs / "sessions" / rid
    assert sorted(p.name for p in session_dir.iterdir()) == ["command.log", "scanner.json", "target.json"]
    assert (lab_dirs / "test" / f"{rid}.pcap").is_file()
    assert not (lab_dirs / ".drive_tmp").exists()
    assert ld.local_run_state(rid) == ("complete", "")
    log = read_log(lab_dirs)
    assert len(log) == 1 and log[0]["run_id"] == rid and log[0]["status"] == "ok"
    assert set(log[0]) == {"run_id", "status", "started_utc", "finished_utc", "pcap_sha256", "note"}
    assert log[0]["pcap_sha256"] == ld.file_sha256(lab_dirs / "test" / f"{rid}.pcap")
    assert f"[1/1] {rid} ... OK (còn khoảng 0 phút)" in out


def test_progress_line_reports_remaining_minutes(lab_dirs, monkeypatch, capsys):
    lab = FakeLab()
    code = ld.drive({"LAB_DRIVE_EXECUTE": "1", "LAB_DRIVE_LIMIT": "2"}, runner=lab)
    out = capsys.readouterr().out
    assert code == 0
    expected = -(-PLAN[1].est_seconds // 60)
    assert f"[1/2] {PLAN[0].run_id} ... OK (còn khoảng {expected} phút)" in out
    assert f"[2/2] {PLAN[1].run_id} ... OK (còn khoảng 0 phút)" in out
    assert len(read_log(lab_dirs)) == 2


def test_wrong_pcap_sha_stops_and_places_nothing(lab_dirs, capsys):
    lab = FakeLab()
    lab.bad_pcap_sha = True
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    rid = FIRST.run_id
    assert code == 1 and "kiểm tra toàn vẹn" in out and rid in out
    assert not (lab_dirs / "sessions" / rid).exists() and not (lab_dirs / "test" / f"{rid}.pcap").exists()
    assert (lab_dirs / ".drive_tmp" / rid / f"{rid}.pcap").is_file()                 # giữ nguyên tệp tạm
    log = read_log(lab_dirs)
    assert len(log) == 1 and log[0]["status"] == "failed" and log[0]["pcap_sha256"] is None
    assert "sha256" in log[0]["note"]


def test_scanner_json_nonzero_exit_code_stops(lab_dirs, capsys):
    lab = FakeLab()
    lab.scanner_exit_code = 1
    assert ld.drive(EXECUTE_ONE, runner=lab) == 1
    assert "exit_code" in capsys.readouterr().out
    assert not (lab_dirs / "sessions" / FIRST.run_id).exists()


def test_scp_failure_stops_keeps_tmp(lab_dirs, capsys):
    lab = FakeLab()
    lab.scp_fail_port = 2220
    assert ld.drive(EXECUTE_ONE, runner=lab) == 1
    assert "tải tệp về" in capsys.readouterr().out
    assert (lab_dirs / ".drive_tmp" / FIRST.run_id).is_dir()
    assert read_log(lab_dirs)[0]["status"] == "failed"


def test_existing_destination_is_never_overwritten(lab_dirs):
    rid = FIRST.run_id
    keep = lab_dirs / "sessions" / rid
    keep.mkdir(parents=True)
    (keep / "scanner.json").write_text("CỦA NGƯỜI DÙNG", encoding="utf-8")
    with pytest.raises(ld.DriveError) as caught:
        ld.execute_run(FakeLab(), FIRST)
    assert caught.value.step == "đặt tệp vào chỗ cuối"
    assert (keep / "scanner.json").read_text(encoding="utf-8") == "CỦA NGƯỜI DÙNG"
    assert not (lab_dirs / "test" / f"{rid}.pcap").exists()
    assert (lab_dirs / ".drive_tmp" / rid / f"{rid}.pcap").is_file()               # tệp tải về vẫn còn


def test_existing_pcap_destination_is_never_overwritten(lab_dirs):
    rid = FIRST.run_id
    (lab_dirs / "test").mkdir(parents=True)
    (lab_dirs / "test" / f"{rid}.pcap").write_bytes(b"CU")
    with pytest.raises(ld.DriveError):
        ld.execute_run(FakeLab(), FIRST)
    assert (lab_dirs / "test" / f"{rid}.pcap").read_bytes() == b"CU"
    assert not (lab_dirs / "sessions" / rid).exists()


def test_completed_run_is_skipped(lab_dirs, capsys):
    make_complete_run(lab_dirs, FIRST.run_id)
    lab = FakeLab()
    before = {p: p.read_bytes() for p in lab_dirs.rglob("*") if p.is_file()}
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 0 and f"[1/1] {FIRST.run_id} ... BỎ QUA" in out
    assert not any(c.startswith("bash ") or c.startswith("test ") for c in lab.commands())
    assert not lab.sessions
    assert {p: p.read_bytes() for p in lab_dirs.rglob("*") if p.is_file()} == before
    assert read_log(lab_dirs) == []


def test_vm_already_used_run_id_stops_before_capture(lab_dirs, capsys):
    lab = FakeLab()
    lab.exists_rc[2220] = 0                                         # target đã có ~/captures/<run_id>.*
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 1 and "kiểm tra VM" in out and "ps-target" in out
    assert not lab.sessions and not any(c.startswith("bash ") for c in lab.commands())
    lab2 = FakeLab()
    lab2.exists_rc[2210] = 0
    assert ld.drive(EXECUTE_ONE, runner=lab2) == 1 and not lab2.sessions


def test_target_not_ready_stops_and_sends_ctrl_c(lab_dirs, capsys):
    lab = FakeLab()
    lab.session_kwargs = {"ready": False}
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 1 and "khởi động bắt gói trên target" in out
    assert lab.sessions[0].ctrl_c_count >= 1
    assert not any(c.startswith("bash ~/scanner_session") for c in lab.commands())


@pytest.mark.parametrize("result", [
    ld.CommandResult(1, f"{ld.DONE_MARKER}\n", "CẢNH BÁO: lệnh kịch bản thoát với mã 1"),    # mã thoát lỗi
    ld.CommandResult(0, "xong nhưng thiếu dòng nhắc\n", ""),                                    # thiếu marker
    ld.CommandResult(124, "", "[hết giờ sau 297 giây]"),                                        # hết giờ
])
def test_scanner_failure_sends_ctrl_c_to_target_and_stops_without_retry(result, lab_dirs, capsys):
    events: list = []
    lab = FakeLab(events)
    lab.scanner_result = result
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 1 and "chạy phiên trên scanner" in out and "KHÔNG hợp lệ" in out
    scanner_runs = [e for e in events if e[0] == "scanner"]
    assert len(scanner_runs) == 1                                       # không tự thử lại
    names = [e[0] for e in events]
    assert names.index("ctrl_c") > names.index("scanner") and "target_exit" in names
    assert not any(e[0] in ("scp", "replace") for e in events)
    assert not (lab_dirs / "sessions").exists() and not (lab_dirs / ".drive_tmp").exists()
    assert read_log(lab_dirs)[0]["status"] == "failed"


def test_target_nonzero_exit_stops(lab_dirs, capsys):
    events: list = []
    lab = FakeLab(events)
    lab.session_kwargs = {"exit_code": 3}
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 1 and "dừng bắt gói" in out and "mã 3" in out
    assert not any(e[0] in ("scp", "replace") for e in events)


def test_stop_target_resends_ctrl_c_at_most_once_then_fails():
    events: list = []
    session = FakeSession(events, ctrl_c_needed=None)
    with pytest.raises(ld.DriveError):
        ld.stop_target(session)
    assert session.ctrl_c_count == 2
    session2 = FakeSession(events, ctrl_c_needed=2)                     # chỉ thoát sau lần Ctrl+C thứ hai
    assert ld.stop_target(session2) == 0 and session2.ctrl_c_count == 2


def test_abort_target_kills_local_ssh_with_warning_when_stuck():
    session = FakeSession([], ctrl_c_needed=None)
    note = ld.abort_target(session)
    assert session.killed and "pkill tcpdump" in note and session.ctrl_c_count == 2
    assert ld.abort_target(FakeSession([], ctrl_c_needed=1)) .startswith(" Đã gửi Ctrl+C")


def test_keyboard_interrupt_sends_ctrl_c_to_target_and_exits_nonzero(lab_dirs, capsys):
    events: list = []
    lab = FakeLab(events)
    lab.scanner_exception = KeyboardInterrupt()
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 130 and "người dùng ngắt" in out and FIRST.run_id in out
    assert lab.sessions[0].ctrl_c_count >= 1
    assert read_log(lab_dirs)[0]["status"] == "failed" and "Ctrl+C" in read_log(lab_dirs)[0]["note"]


def test_second_invocation_skips_completed_runs(lab_dirs, capsys):
    """Lần 1 thu run đầu; lần 2 (LIMIT=2) bỏ qua run đã xong và chỉ thu run thứ hai (resume)."""
    lab = FakeLab()
    lab.scp_fail_port = None
    assert ld.drive({"LAB_DRIVE_EXECUTE": "1", "LAB_DRIVE_LIMIT": "1"}, runner=lab) == 0
    capsys.readouterr()
    lab2 = FakeLab()
    code = ld.drive({"LAB_DRIVE_EXECUTE": "1", "LAB_DRIVE_LIMIT": "2"}, runner=lab2)
    out = capsys.readouterr().out
    assert code == 0 and f"[1/2] {PLAN[0].run_id} ... BỎ QUA" in out and f"[2/2] {PLAN[1].run_id} ... OK" in out
    assert len(lab2.sessions) == 1


def test_every_ssh_command_is_list_args_with_strict_host_checking(lab_dirs):
    lab = FakeLab()
    assert ld.drive(EXECUTE_ONE, runner=lab) == 0
    assert lab.calls
    for args, _input in lab.calls:
        assert isinstance(args, list) and all(isinstance(a, str) for a in args)
        assert "StrictHostKeyChecking=yes" in args and "BatchMode=yes" in args and "ConnectTimeout=10" in args
        assert not any("=no" in a for a in args)
        if Path(args[0]).stem.lower() == "ssh":
            assert "kali@127.0.0.1" in args
            command = args[-1]
            assert "curl" not in command and "iptables -A" not in command
            assert not command.startswith(("nmap", "sudo nmap", "tcpdump", "sudo tcpdump"))
            if "nmap" in command:
                assert command == "pgrep -x nmap"
            if "tcpdump" in command:
                assert command == "pgrep -x tcpdump"                       # tcpdump chỉ xuất hiện trong lệnh KIỂM pgrep
        else:
            assert args[1] == "-P"


def test_write_log_appends_json_lines(lab_dirs):
    ld.write_log("test_a_a", "ok", "t0", "t1", "a" * 64, "ghi chú")
    ld.write_log("test_b_a", "failed", "t0", "t1", None, "lý do")
    rows = read_log(lab_dirs)
    assert [r["run_id"] for r in rows] == ["test_a_a", "test_b_a"] and rows[1]["pcap_sha256"] is None
    raw = (lab_dirs / "drive_log.jsonl").read_bytes()
    assert raw.endswith(b"\n") and b"\r" not in raw


# --------------------------------------------------------------------------
# Vòng review 1: tiến trình sót (M1), gợi ý sudo (m2), lỗi OSError (m3), Ctrl+C lần hai (m4), lỗ hổng test (m5)
# --------------------------------------------------------------------------
def test_process_check_commands_are_self_matching_safe():
    steps = ld.process_steps()
    assert [(st.vm.name, st.command) for st in steps] == [
        ("ps-scanner", "pgrep -x nmap"), ("ps-scanner", "pgrep -f '[s]canner_session.sh'"), ("ps-target", "pgrep -x tcpdump")]
    # mẫu có ngoặc vuông không khớp chính dòng lệnh chứa nó, nên pgrep -f không tự bắt mình
    pattern = "[s]canner_session.sh"
    assert re.search(pattern, "scanner_session.sh") and not re.search(pattern, steps[1].command)
    assert set(PGREP_COMMANDS) == {st.command for st in steps}


@pytest.mark.parametrize("command", PGREP_COMMANDS)
def test_preflight_stops_when_leftover_process_found(command, lab_dirs, capsys):
    lab = FakeLab()
    lab.responses[command] = ld.CommandResult(0, "4242\n", "")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "THẤT BẠI" in caught.value.message and "4242" in caught.value.message
    assert "pkill" in caught.value.action and "KHÔNG tự dừng" in caught.value.action
    # qua drive: dừng trước khi bắt đầu bất kỳ run nào
    lab = FakeLab()
    lab.responses[command] = ld.CommandResult(0, "4242\n", "")
    assert ld.drive(EXECUTE_ONE, runner=lab) == 1
    assert not lab.sessions and not any(c.startswith(("bash ", "test ")) for c in lab.commands())
    assert "pkill" in capsys.readouterr().out


def test_leftover_process_check_error_code_is_failure_not_pass(lab_dirs):
    lab = FakeLab()
    lab.responses["pgrep -x nmap"] = ld.CommandResult(2, "", "pgrep: lỗi")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    assert "không kiểm được" in caught.value.message


def test_leftover_process_is_rechecked_before_every_run(lab_dirs, capsys):
    lab = FakeLab()
    lab.rc_queue["pgrep -x nmap"] = [1, 1, 0]            # preflight, trước run 1: sạch; trước run 2: nmap sót lại
    code = ld.drive({"LAB_DRIVE_EXECUTE": "1", "LAB_DRIVE_LIMIT": "2"}, runner=lab)
    out = capsys.readouterr().out
    assert code == 1
    assert f"[1/2] {PLAN[0].run_id} ... OK" in out
    assert "kiểm tra tiến trình còn sót" in out and PLAN[1].run_id in out and "sudo pkill nmap" in out
    assert len(lab.sessions) == 1                                   # run 2 không được bắt đầu
    log = read_log(lab_dirs)
    assert [(r["run_id"], r["status"]) for r in log] == [(PLAN[0].run_id, "ok"), (PLAN[1].run_id, "failed")]


def test_execute_run_checks_processes_before_anything_else(lab_dirs):
    lab = FakeLab()
    lab.responses["pgrep -x tcpdump"] = ld.CommandResult(0, "77\n", "")
    with pytest.raises(ld.DriveError) as caught:
        ld.execute_run(lab, FIRST)
    assert caught.value.step == "kiểm tra tiến trình còn sót"
    assert not lab.sessions and not any(e[0] in ("exists", "start", "scanner") for e in lab.events)


def test_failure_messages_mention_nmap_and_ctrl_c_warning(lab_dirs, capsys):
    lab = FakeLab()
    lab.scanner_result = ld.CommandResult(124, "", "[hết giờ sau 297 giây]")
    assert ld.drive(EXECUTE_ONE, runner=lab) == 1
    out = capsys.readouterr().out
    assert "pgrep -a nmap" in out and "sudo pkill nmap" in out
    assert "ĐỪNG nhấn Ctrl+C lần hai" in out


def test_keyboard_interrupt_message_mentions_nmap_and_ctrl_c_warning(lab_dirs, capsys):
    lab = FakeLab()
    lab.scanner_exception = KeyboardInterrupt()
    assert ld.drive(EXECUTE_ONE, runner=lab) == 130
    out = capsys.readouterr().out
    assert "pgrep -a nmap" in out and "sudo pkill nmap" in out and out.count("ĐỪNG nhấn Ctrl+C lần hai") >= 2


def test_sudo_v_hint_explains_all_matching_rules_must_be_nopasswd(lab_dirs):
    lab = FakeLab()
    lab.responses["sudo -n -v"] = ld.CommandResult(1, "", "a password is required")
    with pytest.raises(ld.PreflightError) as caught:
        ld.run_preflight(lab)
    action = caught.value.action
    for needle in ("MỌI rule sudoers", "%sudo ALL=(ALL:ALL) ALL", "visudo -f", "!authenticate", "man sudoers",
                   "CHỦ DỰ ÁN", "KHÔNG tự sửa"):
        assert needle in action, needle


def test_os_error_while_placing_files_becomes_drive_error_and_is_logged(lab_dirs, monkeypatch, capsys):
    real_replace = ld.os.replace
    calls = []

    def flaky_replace(src, dst):
        calls.append(dst)
        if len(calls) == 3:
            raise PermissionError(13, "bị chặn giả")
        return real_replace(src, dst)

    monkeypatch.setattr(ld.os, "replace", flaky_replace)
    code = ld.drive(EXECUTE_ONE, runner=FakeLab())
    out = capsys.readouterr().out
    assert code == 1 and "đặt tệp vào chỗ cuối" in out and FIRST.run_id in out and "lỗi hệ thống" in out
    log = read_log(lab_dirs)
    assert len(log) == 1 and log[0]["status"] == "failed" and "đặt tệp vào chỗ cuối" in log[0]["note"]
    assert (lab_dirs / ".drive_tmp" / FIRST.run_id).is_dir()           # tệp chưa chuyển vẫn nằm trong thư mục tạm


def test_os_error_on_mkdir_while_placing_is_wrapped(lab_dirs, capsys):
    lab_dirs.mkdir(parents=True)
    (lab_dirs / "sessions").write_text("tệp chắn đường", encoding="utf-8")      # sessions là TỆP nên mkdir lỗi
    code = ld.drive(EXECUTE_ONE, runner=FakeLab())
    out = capsys.readouterr().out
    assert code == 1 and "đặt tệp vào chỗ cuối" in out and FIRST.run_id in out
    assert read_log(lab_dirs)[0]["status"] == "failed"


@pytest.mark.parametrize("port,vm", [(2210, "ps-scanner"), (2220, "ps-target")])
def test_ssh_error_in_exists_check_is_error_not_unused(port, vm, lab_dirs, capsys):
    lab = FakeLab()
    lab.exists_rc[port] = 255                                          # ssh lỗi, KHÔNG phải "chưa dùng" (mã 1)
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    assert code == 1 and f"không kiểm tra được {vm}" in out and "mã thoát 255" in out
    assert not lab.sessions and not any(c.startswith("bash ") for c in lab.commands())


@pytest.mark.parametrize("attribute", ["target_run_id_wrong", "scanner_run_id_wrong"])
def test_wrong_run_id_inside_json_stops_and_places_nothing(attribute, lab_dirs, capsys):
    lab = FakeLab()
    setattr(lab, attribute, True)
    code = ld.drive(EXECUTE_ONE, runner=lab)
    out = capsys.readouterr().out
    rid = FIRST.run_id
    assert code == 1 and "kiểm tra toàn vẹn" in out and "run_id" in out
    assert not (lab_dirs / "sessions").exists() and not (lab_dirs / "test").exists()
    assert (lab_dirs / ".drive_tmp" / rid).is_dir()
    assert read_log(lab_dirs)[0]["status"] == "failed"


def test_scp_requests_exact_remote_paths(lab_dirs):
    """FakeLab._scp tự khẳng định đường dẫn remote; ở đây xem thêm đối số thật của hai lệnh scp."""
    lab = FakeLab()
    assert ld.drive(EXECUTE_ONE, runner=lab) == 0
    rid = FIRST.run_id
    scp_calls = [args for args, _ in lab.calls if Path(args[0]).stem.lower() == "scp"]
    assert len(scp_calls) == 2
    scanner_call = next(a for a in scp_calls if a[a.index("-P") + 1] == "2210")
    target_call = next(a for a in scp_calls if a[a.index("-P") + 1] == "2220")
    assert [a for a in scanner_call if a.startswith("kali@")] == [
        f"kali@127.0.0.1:sessions/{rid}/scanner.json", f"kali@127.0.0.1:sessions/{rid}/command.log"]
    assert [a for a in target_call if a.startswith("kali@")] == [
        f"kali@127.0.0.1:captures/{rid}.target.json", f"kali@127.0.0.1:captures/{rid}.pcap"]
    assert scanner_call[-1] == target_call[-1] == str(lab_dirs / ".drive_tmp" / rid)


def test_execute_run_rejects_run_id_with_unsafe_characters_before_any_command(lab_dirs):
    lab = FakeLab()
    bad = ld.PlannedRun("test_a b;rm_a", "a b;rm", "a", 60)
    with pytest.raises(ld.DriveError) as caught:
        ld.execute_run(lab, bad)
    assert caught.value.step == "kiểm tra run_id" and not lab.calls
