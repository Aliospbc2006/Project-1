"""Kiểm tra các script bash của P09 trong ``experiments/lab/`` (công cụ lab chạy trên Kali, không phải CLI ứng dụng).

AN TOÀN: test chỉ chạy script ở chế độ khô (``LAB_DRY_RUN=1``) hoặc ở các nhánh TỪ CHỐI xảy ra trước mọi lệnh
ngoài. PATH được chèn các "bẫy" (shim) tên nmap/curl/tcpdump/iptables/sudo/nc/ip/chronyc/ss/sleep/python3/timeout:
mỗi bẫy chỉ ghi một dòng vào tệp log rồi thoát với mã 1. Test khẳng định chế độ khô không gọi bẫy nào. Không có
test nào gửi gói tin ra mạng. Mọi tệp ghi vào ``tmp_path``. Không có ``bash`` (Git Bash) thì test cần bash bị skip.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from types import SimpleNamespace

import pytest

import _exp_helpers as h

lc = h.load_experiment("lab_collect")
lm = h.load_experiment("lab_manifest")

# LAB_TEST_SCRIPTS_DIR: CHỈ dùng khi thử đột biến (mutation) trên một bản sao của thư mục script; mặc định là thư mục thật.
LAB_DIR = Path(os.environ["LAB_TEST_SCRIPTS_DIR"]) if os.environ.get("LAB_TEST_SCRIPTS_DIR") else h.EXPERIMENTS_DIR / "lab"
SCRIPTS = ("scenarios.sh", "scanner_session.sh", "target_capture.sh", "target_prepare.sh")
SHIM_NAMES = ("nmap", "curl", "tcpdump", "iptables", "sudo", "nc", "ip", "chronyc", "ss", "sleep", "python3", "timeout",
              "ping", "pgrep")
DRY_MARK = "[CHẠY KHÔ] "


# --------------------------------------------------------------------------
# Tìm bash thật (Git Bash), tránh bash.exe của WSL trong System32
# --------------------------------------------------------------------------
def _probe_bash(candidate: str) -> str | None:
    try:
        done = subprocess.run([candidate, "-c", 'echo "ok ${BASH_VERSINFO[0]}"'], capture_output=True, text=True,
                              timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    parts = done.stdout.split()
    if done.returncode == 0 and len(parts) == 2 and parts[0] == "ok" and parts[1].isdigit() and int(parts[1]) >= 4:
        return candidate
    return None


def _find_bash() -> str | None:
    candidates: list[str] = []
    if os.environ.get("LAB_TEST_BASH"):
        candidates.append(os.environ["LAB_TEST_BASH"])
    git = shutil.which("git")
    if git:
        root = Path(git).resolve().parent.parent
        candidates += [str(root / "bin" / "bash.exe"), str(root / "usr" / "bin" / "bash.exe")]
    candidates += [r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"]
    found = shutil.which("bash")
    if found and "system32" not in found.lower():
        candidates.append(found)
    for candidate in candidates:
        if os.path.isfile(candidate) or candidate == found:
            if _probe_bash(candidate):
                return candidate
    return None


BASH = _find_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="không tìm thấy bash (Git Bash) để chạy script ở chế độ khô")


# --------------------------------------------------------------------------
# Môi trường chạy script có bẫy
# --------------------------------------------------------------------------
@pytest.fixture()
def sandbox(tmp_path: Path) -> dict:
    """Thư mục bẫy + thư mục phiên/capture trong tmp_path; trả cấu hình để chạy script."""
    shims = tmp_path / "shims"
    shims.mkdir()
    shim_log = tmp_path / "shim_calls.log"
    for name in SHIM_NAMES:
        path = shims / name
        path.write_bytes(
            b'#!/usr/bin/env bash\necho "' + name.encode() + b' $*" >> "$LAB_SHIM_LOG"\nexit 1\n')
    # Trên Windows, Git Bash đặt /mingw64/bin và /usr/bin LÊN ĐẦU PATH (có sẵn curl, sleep, timeout...), nên bẫy dạng tệp
    # có thể bị bỏ qua. Vì vậy ngoài tệp bẫy còn có BASH_ENV: tệp này định nghĩa HÀM bẫy cùng tên, và hàm luôn thắng PATH.
    trap_env = tmp_path / "trap_env.sh"
    trap_env.write_bytes("".join(
        f'{name}() {{ echo "{name} $*" >> "$LAB_SHIM_LOG"; return 1; }}\n' for name in SHIM_NAMES).encode("utf-8"))
    return {"shims": shims, "shim_log": shim_log, "sessions": tmp_path / "sessions",
            "captures": tmp_path / "captures", "trap_env": trap_env}


def _env(sandbox: dict, extra: dict | None = None, dry: bool = True) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("LAB_")}
    env["PATH"] = str(sandbox["shims"]) + os.pathsep + env.get("PATH", "")
    env["LAB_SHIM_LOG"] = sandbox["shim_log"].as_posix()
    env["BASH_ENV"] = sandbox["trap_env"].as_posix()
    env["LAB_SESSIONS_DIR"] = sandbox["sessions"].as_posix()
    env["LAB_CAPTURES_DIR"] = sandbox["captures"].as_posix()
    if dry:
        env["LAB_DRY_RUN"] = "1"
    env.update(extra or {})
    return env


def run_script(sandbox: dict, script: str, *args: str, extra_env: dict | None = None, dry: bool = True):
    assert BASH is not None
    return subprocess.run([BASH, script, *args], cwd=LAB_DIR, env=_env(sandbox, extra_env, dry), capture_output=True,
                          text=True, encoding="utf-8", timeout=120)


def shim_calls(sandbox: dict) -> list[str]:
    path = sandbox["shim_log"]
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def dry_lines(output: str) -> list[str]:
    return [line[len(DRY_MARK):] for line in output.splitlines() if line.startswith(DRY_MARK)]


def json_between(output: str, name: str) -> dict:
    match = re.search(rf"=== BẮT ĐẦU {name} ===\n(.*?)\n=== KẾT THÚC {name} ===", output, re.S)
    assert match, output
    return lm.parse_json_strict(match.group(1), name)


# --------------------------------------------------------------------------
# Hình thức của tệp (không cần bash để đọc; bash -n cần bash)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("name", SCRIPTS)
def test_script_form_lf_strict_mode_no_eval(name: str) -> None:
    data = (LAB_DIR / name).read_bytes()
    assert b"\r" not in data, "script phải dùng LF, không có CR"
    text = data.decode("utf-8")
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "\nset -euo pipefail\n" in text
    code_lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert not any(re.search(r"\beval\b", line) for line in code_lines), "không được dùng eval"


@needs_bash
@pytest.mark.parametrize("name", SCRIPTS)
def test_bash_syntax_clean(name: str) -> None:
    done = subprocess.run([BASH, "-n", name], cwd=LAB_DIR, capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 0, done.stderr


# --------------------------------------------------------------------------
# Danh mục kịch bản: khóa với Python, không cần bash
# --------------------------------------------------------------------------
def _array_literal(text: str, name: str) -> list[str]:
    match = re.search(rf"^{name}=\(([^)]*)\)", text, re.M)
    assert match, name
    return match.group(1).split()


def test_scenarios_sh_literals_match_python_catalog() -> None:
    text = (LAB_DIR / "scenarios.sh").read_text(encoding="utf-8")
    states = _array_literal(text, "LAB_SCAN_STATES")
    counts = [int(value) for value in _array_literal(text, "LAB_SCAN_PORT_COUNTS")]
    rates = _array_literal(text, "LAB_SCAN_RATES")
    normals = _array_literal(text, "LAB_NORMAL_SCENARIOS")
    assert tuple(states) == lc.SCAN_STATES
    assert tuple(counts) == lc.SCAN_PORT_COUNTS
    assert tuple(float(rate) for rate in rates) == tuple(float(rate) for rate in lc.SCAN_RATES)
    assert tuple(normals) == tuple(lc.NORMAL_SCENARIOS)
    names = {f"scan-{s}-{n}p-{r}pps" for s in states for n in counts for r in rates} | set(normals)
    assert names == set(lc.scenario_catalog())
    assert len(names) == 33                                   # 27 quét + 6 bình thường
    assert len(normals) == 6
    assert 'LAB_OPEN_PORTS_TEXT="22,80,8080"' in text


def test_python_catalog_values() -> None:
    catalog = lc.scenario_catalog()
    assert catalog["scan-closed-8p-0.5pps"].scenario_dict() == {"kind": "scan", "ports": 8, "rate_pps": 0.5,
                                                                "port_state": "closed"}
    assert catalog["scan-mixed-128p-50pps"].rate_pps == 50 and isinstance(catalog["scan-mixed-128p-50pps"].rate_pps, int)
    assert catalog["normal-retry-closed"].scenario_dict() == {"kind": "normal", "ports": 2, "rate_pps": 1,
                                                              "port_state": "mixed"}
    assert catalog["normal-multi-slow"].scenario_dict() == {"kind": "normal", "ports": 12, "rate_pps": 1,
                                                            "port_state": "open"}
    assert catalog["normal-multi-fast"].scenario_dict() == {"kind": "normal", "ports": 12, "rate_pps": 12,
                                                            "port_state": "open"}
    for spec in catalog.values():
        lm.validate_run_id(f"dev_{spec.name}_a")        # run_id hợp lệ cho cả hai tập
        lm.validate_run_id(f"test_{spec.name}_z")
        assert len(f"test_{spec.name}_z") <= lm.MAX_RUN_ID_LENGTH


def test_scenarios_sh_has_hard_coded_destination() -> None:
    for name in ("scenarios.sh", "scanner_session.sh"):
        text = (LAB_DIR / name).read_text(encoding="utf-8")
        assert "192.168.56.20" in text
    session = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    assert 'readonly LAB_DST_IP="192.168.56.20"' in session
    assert 'readonly LAB_SRC_IP="192.168.56.10"' in session
    assert "readonly PRE_ROLL_S=5" in session and "readonly QUIET_TAIL_S=20" in session


def _expand_ports(text: str) -> list[int]:
    ports: list[int] = []
    for part in text.split(","):
        if "-" in part:
            first, last = part.split("-")
            ports += list(range(int(first), int(last) + 1))
        else:
            ports.append(int(part))
    return ports


@needs_bash
def test_scenario_table_matches_python_and_every_command_is_safe(sandbox: dict) -> None:
    done = subprocess.run([BASH, "-c", "source ./scenarios.sh; lab_list_scenarios"], cwd=LAB_DIR,
                          env=_env(sandbox), capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr
    rows = [line.split("\t") for line in done.stdout.splitlines()]
    catalog = lc.scenario_catalog()
    assert {row[0] for row in rows} == set(catalog)
    assert len(rows) == 33
    for name, kind, ports, rate, state, duration, port_list, command in rows:
        spec = catalog[name]
        assert (kind, int(ports), float(rate), state) == (spec.kind, spec.ports, float(spec.rate_pps), spec.port_state)
        assert int(duration) > 0
        assert set(_expand_ports(port_list)) == set(spec.port_set), name       # tập cổng của bash = của Python, cả 33 kịch bản
        if kind == "scan":
            tokens = command.split()
            assert tokens[:7] == ["sudo", "nmap", "-sS", "-Pn", "-n", "-e", "eth1"], command
            assert tokens[tokens.index("--max-rate") + 1] == rate
            assert tokens[-1] == "192.168.56.20"
            assert tokens[tokens.index("-p") + 1] == port_list
            expanded = _expand_ports(port_list)
            assert len(expanded) == len(set(expanded)) == spec.ports        # N cổng khác nhau, đúng số lượng
            opens = {p for p in expanded if p in (22, 80, 8080)}
            filtered = {p for p in expanded if 9000 <= p <= 9199}
            closed = {p for p in expanded if 20000 <= p <= 20127}
            assert opens | filtered | closed == set(expanded)               # không cổng nào ngoài tập đã định
            if state == "closed":
                assert closed == set(expanded) == set(range(20000, 20000 + spec.ports))
            elif state == "filtered":
                assert filtered == set(expanded) == set(range(9000, 9000 + spec.ports))
            else:
                rest = spec.ports - 3
                assert opens == {22, 80, 8080}
                assert len(closed) == (rest + 1) // 2 and len(filtered) == rest // 2
                assert closed == set(range(20000, 20000 + len(closed)))
                assert filtered == set(range(9000, 9000 + len(filtered)))
        # Không lệnh nào nhắm 192.168.56.1, eth0 hay địa chỉ khác
        assert not re.search(r"192\.168\.56\.1(?!\d)", command)
        assert "eth0" not in command
        for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", command):
            assert address in (("192.168.56.20",) if kind == "scan" else ("192.168.56.20", "192.168.56.10")), command   # mô tả normal nhắc nguồn của curl
    mixed_8 = next(row for row in rows if row[0] == "scan-mixed-8p-5pps")
    assert mixed_8[6] == "22,80,8080,9000-9001,20000-20002"             # 3 mở, 2 lọc, 3 đóng
    assert shim_calls(sandbox) == []


# --------------------------------------------------------------------------
# Hai ca bình thường KHÓ: normal-multi-slow / normal-multi-fast (12 cổng mở, mỗi cổng MỘT lần)
# --------------------------------------------------------------------------
MULTI_PORTS = [22, 80, 8080] + list(range(8081, 8090))            # 12 cổng mở của hai kịch bản normal-multi-*
MULTI_NAMES = ("normal-multi-slow", "normal-multi-fast")
MULTI_META = {"normal-multi-slow": (12, 1), "normal-multi-fast": (12, 12)}      # (ports, rate_pps ước tính)
CURL_PREFIX = "curl -sS -o /dev/null --interface 192.168.56.10 --noproxy 192.168.56.20 --connect-timeout 2 --max-time 3 "
TCP22_LINE = "timeout 3 bash -c 'exec 3<>\"/dev/tcp/$1/$2\" && exec 3>&-' _ 192.168.56.20 22"


def test_scenarios_sh_defines_extra_open_port_constants_and_header_counts_33() -> None:
    text = (LAB_DIR / "scenarios.sh").read_text(encoding="utf-8")
    assert re.search(r"^LAB_EXTRA_OPEN_FIRST=8081\b", text, re.M)
    assert re.search(r"^LAB_EXTRA_OPEN_COUNT=9\b", text, re.M)
    header = text[:text.index("\nset -euo pipefail")]
    assert "33 kịch bản" in header and "6 kịch bản bình thường" in header
    assert "8081-8089" in header
    assert "normal-multi-slow" in header and "normal-multi-fast" in header


def test_python_and_bash_agree_on_multi_scenario_metadata() -> None:
    catalog = lc.scenario_catalog()
    text = (LAB_DIR / "scenarios.sh").read_text(encoding="utf-8")
    for name in MULTI_NAMES:
        ports, rate = MULTI_META[name]
        spec = catalog[name]
        assert (spec.kind, spec.ports, spec.rate_pps, spec.port_state) == ("normal", ports, rate, "open")
        assert spec.port_set == frozenset(MULTI_PORTS)
        port_text = ",".join(str(port) for port in MULTI_PORTS)
        assert re.search(rf'lab_normal_define {name} {ports} {rate} open \d+ "{port_text}"', text), name


@needs_bash
@pytest.mark.parametrize("name", MULTI_NAMES)
def test_scenario_table_rows_for_multi_scenarios(sandbox: dict, name: str) -> None:
    done = subprocess.run([BASH, "-c", "source ./scenarios.sh; lab_list_scenarios"], cwd=LAB_DIR, env=_env(sandbox),
                          capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert done.returncode == 0, done.stderr
    row = next(line.split("\t") for line in done.stdout.splitlines() if line.startswith(name + "\t"))
    ports, rate = MULTI_META[name]
    assert row[1:5] == ["normal", str(ports), str(rate), "open"]
    assert _expand_ports(row[6]) == MULTI_PORTS
    assert "ƯỚC TÍNH" in row[7]
    assert int(row[5]) > 0
    assert shim_calls(sandbox) == []


@needs_bash
@pytest.mark.parametrize("name", MULTI_NAMES)
def test_scenario_load_sets_multi_attributes(sandbox: dict, name: str) -> None:
    body = (f'source ./scenarios.sh; lab_scenario_load {name}; '
            'echo "$SC_NAME|$SC_KIND|$SC_PORTS|$SC_RATE|$SC_STATE|$SC_PORT_LIST|$SC_RUNNER"; '
            'lab_multi_ports; echo "${LAB_MULTI_PORTS[*]}"; lab_scenario_load normal-multi-x || echo "RC=$?"')
    done = subprocess.run([BASH, "-c", body], cwd=LAB_DIR, env=_env(sandbox), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    ports, rate = MULTI_META[name]
    lines = done.stdout.splitlines()
    runner = "lab_run_" + name.replace("-", "_")
    assert lines[0] == f"{name}|normal|{ports}|{rate}|open|{','.join(map(str, MULTI_PORTS))}|{runner}"
    assert lines[1] == " ".join(map(str, MULTI_PORTS))               # hằng số 8081 x 9 sinh đúng 12 cổng, khớp danh sách literal
    assert lines[2] == "RC=1"                                        # tên gần giống nhưng không có trong danh mục bị từ chối
    assert shim_calls(sandbox) == []


def _dry_runner_lines(sandbox: dict, name: str) -> tuple[list[str], str]:
    body = f'source ./scenarios.sh; lab_scenario_load {name} && "$SC_RUNNER"'
    done = subprocess.run([BASH, "-c", body], cwd=LAB_DIR, env=_env(sandbox), capture_output=True, text=True,
                          encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return dry_lines(done.stdout), done.stdout


@needs_bash
@pytest.mark.parametrize("name", MULTI_NAMES)
def test_multi_dry_run_prints_twelve_distinct_ports_only(sandbox: dict, name: str) -> None:
    lines, _out = _dry_runner_lines(sandbox, name)
    curls = [line for line in lines if line.startswith(CURL_PREFIX)]
    tcps = [line for line in lines if line.startswith("timeout 3 bash -c")]
    assert len(curls) == 11 and len(tcps) == 1
    assert tcps == [TCP22_LINE]
    http_ports = [int(re.search(r":(\d+)/$", line).group(1)) for line in curls]
    assert http_ports == [p for p in MULTI_PORTS if p != 22]                # mỗi cổng đúng một lần, đúng thứ tự
    assert len(set(http_ports + [22])) == 12 and set(http_ports + [22]) == set(MULTI_PORTS)
    # Không lệnh nào khác ngoài curl, kết nối /dev/tcp, sleep và ghi chú
    for line in lines:
        assert not re.match(r"(sudo|ping|nmap|tcpdump|iptables)\b", line), line
    assert shim_calls(sandbox) == []                                          # chế độ khô không gọi bẫy nào (kể cả sleep)


@needs_bash
def test_multi_slow_dry_run_prints_twelve_sleeps_but_fast_prints_none(sandbox: dict) -> None:
    slow, _ = _dry_runner_lines(sandbox, "normal-multi-slow")
    fast, _ = _dry_runner_lines(sandbox, "normal-multi-fast")
    assert slow.count("sleep 1") == 12 and not [line for line in slow if line.startswith("sleep") and line != "sleep 1"]
    assert not [line for line in fast if line.startswith("sleep")]
    assert shim_calls(sandbox) == []                                          # sleep chỉ được IN, không được gọi


@needs_bash
@pytest.mark.parametrize("name", MULTI_NAMES)
def test_scanner_dry_run_for_multi_scenarios(sandbox: dict, name: str) -> None:
    done = run_script(sandbox, "scanner_session.sh", "dev", name, "a")
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    assert TCP22_LINE in lines
    for port in MULTI_PORTS:
        if port != 22:
            assert f"{CURL_PREFIX}http://192.168.56.20:{port}/" in lines, port
    assert not [line for line in lines if line.startswith(("nmap", "sudo nmap"))]
    assert shim_calls(sandbox) == []
    assert not sandbox["sessions"].exists()
    for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " ".join(lines)):
        assert address in ("192.168.56.20", "192.168.56.10")
    document = json_between(done.stdout, "scanner.json")
    ports, rate = MULTI_META[name]
    assert document["scenario"] == {"kind": "normal", "ports": ports, "rate_pps": rate, "port_state": "open"}
    assert document["scenario_name"] == name and document["run_id"] == f"dev_{name}_a"
    assert "ƯỚC TÍNH" in document["command"] and "Nhãn normal vì" in document["command"]


def test_multi_fast_runner_source_uses_background_jobs_and_wait() -> None:
    body = extract_functions("scenarios.sh", ["lab_run_normal_multi_fast"])
    assert re.search(r'^\s*lab_multi_connect "\$port" &$', body, re.M)
    assert 'pids+=("$!")' in body and 'wait "$pid"' in body
    slow = extract_functions("scenarios.sh", ["lab_run_normal_multi_slow"])
    assert "&" not in slow.replace("&&", "") and "wait" not in slow          # bản chậm chạy tuần tự, không nền


MULTI_STUBS = r"""
lab_tcp_connect() { printf 'tcp %s %s\n' "$1" "$BASHPID" >> "$STUB_LOG"; [[ " ${STUB_FAIL_PORTS:-} " != *" $1 "* ]]; }
lab_http_get() {
  printf 'http %s %s\n' "$1" "$BASHPID" >> "$STUB_LOG"
  if [[ -n "${STUB_BUSY:-}" ]]; then local until=$(( SECONDS + 2 )); while (( SECONDS < until )); do :; done; fi
  printf 'end %s\n' "$1" >> "$STUB_LOG"
  [[ " ${STUB_FAIL_PORTS:-} " != *" $1 "* ]]
}
lab_sleep() { printf 'sleep %s\n' "$1" >> "$STUB_LOG"; }
"""


def _run_multi(tmp_path: Path, sandbox: dict, runner: str, fail_ports: str = "", busy: bool = False):
    log = tmp_path / "stub.log"
    extra = {"STUB_LOG": log.as_posix(), "STUB_FAIL_PORTS": fail_ports}
    if busy:
        extra["STUB_BUSY"] = "1"
    done = run_scenarios_body(tmp_path, sandbox, MULTI_STUBS + f'echo "MAIN=$$"; {runner}; rc=$?; printf "RETURNED\n" >> "$STUB_LOG"; echo "RC=$rc"', extra)
    main_pid = re.search(r"MAIN=(\d+)", done.stdout).group(1)
    rows = [line.split() for line in log.read_text(encoding="utf-8").splitlines()]
    return done, main_pid, rows


@needs_bash
def test_multi_slow_real_mode_connects_once_per_port_in_order_with_one_second_gaps(tmp_path: Path, sandbox: dict) -> None:
    done, main_pid, rows = _run_multi(tmp_path, sandbox, "lab_run_normal_multi_slow")
    assert "RC=0" in done.stdout, (done.stdout, done.stderr)
    assert "Tổng kết: 12 kết nối cần thành công, 0 thất bại." in done.stdout
    connects = [(row[0], int(row[1])) for row in rows if row[0] in ("tcp", "http")]
    assert connects == [("tcp" if port == 22 else "http", port) for port in MULTI_PORTS]       # mỗi cổng đúng 1 lần, 22 bằng /dev/tcp
    assert [row for row in rows if row[0] == "sleep"] == [["sleep", "1"]] * 12
    assert all(row[2] == main_pid for row in rows if row[0] in ("tcp", "http"))          # tuần tự, cùng một tiến trình
    # Xen kẽ: kết nối, sleep 1, kết nối, sleep 1, ... (dòng "end" của hàm giả http bị bỏ qua)
    kinds = [row[0] for row in rows if row[0] in ("tcp", "http", "sleep")]
    assert kinds == (["tcp", "sleep"] + ["http", "sleep"] * 11)
    assert shim_calls(sandbox) == []


@needs_bash
def test_multi_fast_real_mode_runs_twelve_parallel_jobs_and_waits_for_all(tmp_path: Path, sandbox: dict) -> None:
    done, main_pid, rows = _run_multi(tmp_path, sandbox, "lab_run_normal_multi_fast", busy=True)
    assert "RC=0" in done.stdout, (done.stdout, done.stderr)
    assert "Tổng kết: 12 kết nối cần thành công, 0 thất bại." in done.stdout
    connects = [row for row in rows if row[0] in ("tcp", "http")]
    assert sorted(int(row[1]) for row in connects) == sorted(MULTI_PORTS)              # mỗi cổng đúng 1 lần
    assert [row[0] for row in connects if int(row[1]) == 22] == ["tcp"]
    assert len({row[2] for row in connects}) == 12 and main_pid not in {row[2] for row in connects}   # 12 tiến trình nền khác nhau
    assert not [row for row in rows if row[0] == "sleep"]
    # wait: các hàm giả http bận ~2 giây rồi mới ghi "end"; mốc RETURNED được ghi NGAY SAU khi runner trả về, nên cả 11 dòng
    # "end" của job nền phải đứng TRƯỚC mốc đó (subprocess.run tự chờ tiến trình nền đóng stdout nên không thể chỉ dựa vào
    # việc test kết thúc; chỉ thứ tự trong log mới chứng minh runner đã wait thật).
    kinds = [row[0] for row in rows]
    assert kinds.count("RETURNED") == 1
    returned_at = kinds.index("RETURNED")
    end_positions = [index for index, kind in enumerate(kinds) if kind == "end"]
    assert sorted(rows[index][1] for index in end_positions) == sorted(str(p) for p in MULTI_PORTS if p != 22)
    assert all(index < returned_at for index in end_positions), kinds
    assert shim_calls(sandbox) == []


@needs_bash
@pytest.mark.parametrize("runner", ["lab_run_normal_multi_slow", "lab_run_normal_multi_fast"])
@pytest.mark.parametrize("fail_ports,rc,failed", [("", 0, 0), ("8085", 3, 1), ("22", 3, 1), ("8089", 3, 1),
                                                  ("8085 22", 3, 2),
                                                  ("22 80 8080 8081 8082 8083 8084 8085 8086 8087 8088 8089", 3, 12)])
def test_multi_real_mode_failure_threshold(tmp_path: Path, sandbox: dict, runner: str, fail_ports: str, rc: int,
                                           failed: int) -> None:
    done, _main_pid, rows = _run_multi(tmp_path, sandbox, runner, fail_ports)
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    assert f"Tổng kết: 12 kết nối cần thành công, {failed} thất bại." in done.stdout
    if rc == 3:            # hai ca multi-* yêu cầu 0 thất bại: chỉ MỘT cổng chết cũng bị loại, kèm hướng dẫn khắc phục
        assert f"có {failed} kết nối thất bại" in done.stderr and "tối đa 0" in done.stderr
        assert "target_prepare.sh" in done.stderr and "ss -ltn" in done.stderr and "8081-8089" in done.stderr
        assert "quá nhiều kết nối thất bại" not in done.stderr
    else:
        assert done.stderr.strip() == ""
    assert len([row for row in rows if row[0] in ("tcp", "http")]) == 12          # thất bại không làm bỏ sót hay thử lại cổng nào
    assert shim_calls(sandbox) == []


@needs_bash
@pytest.mark.parametrize("total,failures,max_failures,rc", [(12, 0, 0, 0), (12, 1, 0, 3), (12, 2, 0, 3), (12, 1, 1, 0),
                                                            (12, 2, 1, 3), (200, 20, 0, 3), (200, 20, 20, 0)])
def test_normal_finish_optional_max_failures_overrides_ten_percent(tmp_path: Path, sandbox: dict, total: int, failures: int,
                                                                  max_failures: int, rc: int) -> None:
    done = run_scenarios_body(tmp_path, sandbox, f'lab_normal_finish {total} {failures} {max_failures}; echo "RC=$?"')
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    assert f"Tổng kết: {total} kết nối cần thành công, {failures} thất bại." in done.stdout
    assert shim_calls(sandbox) == []


@needs_bash
@pytest.mark.parametrize("total,failures,rc", [(12, 1, 0), (12, 2, 3), (10, 1, 0), (10, 2, 3)])
def test_normal_finish_without_third_argument_keeps_ten_percent_rule(tmp_path: Path, sandbox: dict, total: int,
                                                                    failures: int, rc: int) -> None:
    """Không truyền tham số thứ ba (bốn ca cũ): 1/12 thất bại vẫn được chấp nhận như trước."""
    done = run_scenarios_body(tmp_path, sandbox, f'lab_normal_finish {total} {failures}; echo "RC=$?"')
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    if rc == 3:
        assert "quá nhiều kết nối thất bại" in done.stderr


def test_header_presents_multi_false_alarm_expectation_as_hypothesis() -> None:
    """F2: comment đầu tệp không được khẳng định như sự thật rằng bốn ca cũ/TRW không bao giờ báo nhầm; đó là giả thuyết."""
    text = (LAB_DIR / "scenarios.sh").read_text(encoding="utf-8")
    header = text[:text.index("\nset -euo pipefail")]
    flat = " ".join(line.lstrip("# ").strip() for line in header.splitlines())
    assert "Trong lưới tham số P14 hiện tại" in flat and "DỰ KIẾN" in flat
    assert "GIẢ THUYẾT" in flat and "KHÔNG phải kết quả đo" in flat
    assert "nên không thể gây báo nhầm" not in flat and "(dựa trên phản hồi thành công) thì không" not in flat
    assert "yêu cầu 0 kết nối thất bại" in flat


def test_only_multi_runners_pass_zero_failure_limit_old_runners_keep_default() -> None:
    """Chỉ lab_run_normal_multi_slow và lab_run_normal_multi_fast truyền 0; bốn ca cũ gọi lab_normal_finish với đúng 2 đối số."""
    for name in ("lab_run_normal_multi_slow", "lab_run_normal_multi_fast"):
        body = extract_functions("scenarios.sh", [name])
        calls = [line.strip() for line in body.splitlines() if line.strip().startswith("lab_normal_finish")]
        # (nhánh chế độ khô của fast có thêm `lab_normal_finish 0 0` vì không có số liệu; lời gọi thật là lời gọi cuối)
        assert calls and calls[-1].startswith('lab_normal_finish "$total" "$failures" 0'), (name, calls)
    for name in ("lab_run_normal_web", "lab_run_normal_services", "lab_run_normal_burst", "lab_run_normal_retry_closed"):
        body = extract_functions("scenarios.sh", [name])
        calls = [line.strip() for line in body.splitlines() if "lab_normal_finish" in line]
        assert calls and all(re.fullmatch(r'lab_normal_finish (0 0|"\$total" "\$failures")', line) for line in calls), (name, calls)


GOOD_LAB_ENV = {"LAB_SRC_IP": "192.168.56.10", "LAB_DST_IP": "192.168.56.20", "LAB_IFACE": "eth1"}


def _source_scenarios_with(sandbox: dict, overrides: dict):
    return subprocess.run([BASH, "-c", "source ./scenarios.sh; echo should-not-print"], cwd=LAB_DIR,
                          env=_env(sandbox, overrides), capture_output=True, text=True, encoding="utf-8", timeout=60)


@needs_bash
def test_scenarios_sh_accepts_all_three_constants_when_correct(sandbox: dict) -> None:
    done = _source_scenarios_with(sandbox, GOOD_LAB_ENV)
    assert done.returncode == 0 and "should-not-print" in done.stdout


@needs_bash
@pytest.mark.parametrize("bad", [{"LAB_DST_IP": "192.168.56.1"}, {"LAB_DST_IP": "192.168.56.200"}, {"LAB_SRC_IP": "10.0.0.1"},
                                 {"LAB_SRC_IP": "192.168.56.20"}, {"LAB_IFACE": "eth0"}, {"LAB_IFACE": "eth1 "}])
def test_scenarios_sh_refuses_each_overridden_constant_on_its_own(sandbox: dict, bad: dict) -> None:
    """Hai biến còn lại ĐÚNG, chỉ MỘT biến sai: mỗi vế của phép kiểm phải tự từ chối (không nhờ biến khác rỗng)."""
    done = _source_scenarios_with(sandbox, GOOD_LAB_ENV | bad)
    assert done.returncode != 0 and "should-not-print" not in done.stdout
    assert "LỖI:" in done.stderr


@needs_bash
def test_scenarios_sh_refuses_overridden_destination(sandbox: dict) -> None:
    done = _source_scenarios_with(sandbox, {"LAB_DST_IP": "192.168.56.1"})
    assert done.returncode != 0
    assert "should-not-print" not in done.stdout


# --------------------------------------------------------------------------
# scanner_session.sh ở chế độ khô
# --------------------------------------------------------------------------
@needs_bash
@pytest.mark.parametrize("scenario,needle", [
    ("scan-closed-8p-5pps", "sudo nmap -sS -Pn -n -e eth1 --max-rate 5 -p 20000-20007 192.168.56.20"),
    ("scan-mixed-32p-0.5pps", "sudo nmap -sS -Pn -n -e eth1 --max-rate 0.5 -p 22,80,8080,9000-9013,20000-20014 192.168.56.20"),
    ("scan-filtered-128p-50pps", "sudo nmap -sS -Pn -n -e eth1 --max-rate 50 -p 9000-9127 192.168.56.20"),
])
def test_scanner_dry_run_scan_prints_exact_command(sandbox: dict, scenario: str, needle: str) -> None:
    done = run_script(sandbox, "scanner_session.sh", "dev", scenario, "a")
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    assert needle in lines
    assert "BÂY GIỜ dừng tcpdump bên target (Ctrl+C)" in done.stdout
    assert shim_calls(sandbox) == [], "chế độ khô không được gọi lệnh ngoài"
    assert not sandbox["sessions"].exists(), "chế độ khô không được tạo thư mục phiên"
    # Thứ tự: kiểm tra an toàn -> chrony -> chờ trước -> mốc đầu -> lệnh -> mốc cuối -> chờ sau
    order = [lines.index(item) for item in (
        "sudo iptables -C OUTPUT -o eth0 -p tcp --syn -j DROP", "chronyc tracking", "sudo -v", "sleep 5", needle, "sleep 20",
        "ping -c 1 -W 2 -I 192.168.56.10 192.168.56.20", "sleep 3")]
    assert order == sorted(order) and len(set(order)) == len(order)       # sudo -v trước pre-roll; ping ở CUỐI quiet tail
    assert lines.count("sleep 3") == 1                                    # chờ flush libpcap SAU ping (không ngủ thật ở chế độ khô)
    assert done.stdout.index("sleep 3") < done.stdout.index("BÂY GIỜ dừng tcpdump bên target (Ctrl+C)")
    first_date = lines.index("date +%s%N")
    assert lines[first_date + 1] == needle                             # scan_start_ns lấy NGAY trước lệnh


@needs_bash
@pytest.mark.parametrize("scenario,needles", [
    ("normal-web", ["curl -sS -o /dev/null --interface 192.168.56.10 --noproxy 192.168.56.20 --connect-timeout 2 --max-time 3 http://192.168.56.20:80/",
                    "curl -sS -o /dev/null --interface 192.168.56.10 --noproxy 192.168.56.20 --connect-timeout 2 --max-time 3 http://192.168.56.20:8080/"]),
    ("normal-services", ["timeout 3 bash -c 'exec 3<>\"/dev/tcp/$1/$2\" && exec 3>&-' _ 192.168.56.20 22",
                         "curl -sS -o /dev/null --interface 192.168.56.10 --noproxy 192.168.56.20 --connect-timeout 2 --max-time 3 http://192.168.56.20:80/"]),
    ("normal-burst", ["curl -sS -o /dev/null --interface 192.168.56.10 --noproxy 192.168.56.20 --connect-timeout 2 --max-time 3 http://192.168.56.20:80/"]),
    ("normal-retry-closed", ["timeout 3 bash -c 'exec 3<>\"/dev/tcp/$1/$2\" && exec 3>&-' _ 192.168.56.20 20000",
                             "curl -sS -o /dev/null --interface 192.168.56.10 --noproxy 192.168.56.20 --connect-timeout 2 --max-time 3 http://192.168.56.20:80/"]),
])
def test_scanner_dry_run_normal_scenarios(sandbox: dict, scenario: str, needles: list[str]) -> None:
    done = run_script(sandbox, "scanner_session.sh", "test", scenario, "b")
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    for needle in needles:
        assert needle in lines, lines
    assert shim_calls(sandbox) == []
    assert not sandbox["sessions"].exists()
    # Mọi lệnh được in chỉ nhắm đích hợp lệ, không có eth0 hay địa chỉ khác
    for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", " ".join(lines)):
        assert address in ("192.168.56.20", "192.168.56.10")        # đích, và địa chỉ nguồn của curl --interface


@needs_bash
def test_scanner_dry_run_all_33_scenarios_stay_dry_and_inside_scope(sandbox: dict) -> None:
    for name in lc.scenario_catalog():
        done = run_script(sandbox, "scanner_session.sh", "dev", name, "a")
        assert done.returncode == 0, (name, done.stderr)
        assert shim_calls(sandbox) == [], name
        for line in dry_lines(done.stdout):
            if "iptables" in line or "ip -4" in line or "mkdir" in line or "sha256sum" in line:
                continue
            assert not re.search(r"192\.168\.56\.1(?!\d)", line), line
            assert "eth0" not in line or "iptables" in line
    assert not sandbox["sessions"].exists()


@needs_bash
def test_scanner_dry_run_json_matches_session_schema(sandbox: dict) -> None:
    done = run_script(sandbox, "scanner_session.sh", "dev", "scan-mixed-8p-5pps", "c")
    document = json_between(done.stdout, "scanner.json")
    assert tuple(document) == lc.SCANNER_KEYS
    assert document["schema"] == lc.SESSION_SCHEMA and document["side"] == "scanner"
    assert document["run_id"] == "dev_scan-mixed-8p-5pps_c" and document["set_name"] == "dev"
    assert document["scenario_name"] == "scan-mixed-8p-5pps"
    assert document["scenario"] == lc.scenario_catalog()["scan-mixed-8p-5pps"].scenario_dict()
    assert document["src"] == "192.168.56.10" and document["dst"] == "192.168.56.20"
    assert document["pre_roll_s"] == 5 and document["quiet_tail_s"] == 20
    for key in ("exit_code", "scan_start_ns", "scan_end_ns"):
        assert isinstance(document[key], int) and not isinstance(document[key], bool)
    assert document["command"] == "sudo nmap -sS -Pn -n -e eth1 --max-rate 5 -p 22,80,8080,9000-9001,20000-20002 192.168.56.20"


@needs_bash
def test_scanner_dry_run_normal_json_has_catalog_scenario(sandbox: dict) -> None:
    done = run_script(sandbox, "scanner_session.sh", "dev", "normal-retry-closed", "a")
    document = json_between(done.stdout, "scanner.json")
    assert document["scenario"] == {"kind": "normal", "ports": 2, "rate_pps": 1, "port_state": "mixed"}
    assert "Nhãn normal vì" in document["command"]


# --------------------------------------------------------------------------
# scanner_session.sh: từ chối (cả khô lẫn thật; nhánh từ chối xảy ra TRƯỚC mọi lệnh ngoài)
# --------------------------------------------------------------------------
@needs_bash
@pytest.mark.parametrize("dry", [True, False])
@pytest.mark.parametrize("args", [
    ("dev", "scan-closed-8p-5pps"),                                   # thiếu đối số
    ("dev", "scan-closed-8p-5pps", "a", "extra"),                     # thừa đối số
    ("prod", "scan-closed-8p-5pps", "a"),                             # set sai
    ("dev", "scan-closed-9p-5pps", "a"),                              # tên kịch bản lạ
    ("dev", "scan-closed-8p-7pps", "a"),
    ("dev", "scan-closed-8p-5pps; touch pwned", "a"),                 # cố chèn lệnh
    ("dev", "192.168.56.1", "a"),                                     # đối số là một địa chỉ
    ("dev", "-e", "a"),
    ("dev", "scan-closed-8p-5pps", "A"),                              # chữ cái sai
    ("dev", "scan-closed-8p-5pps", "ab"),
    ("dev", "scan-closed-8p-5pps", ""),
    ("dev", "scan-closed-8p-5pps", "1"),
    ("dev", "../scan-closed-8p-5pps", "a"),
])
def test_scanner_refuses_bad_arguments(sandbox: dict, args: tuple, dry: bool) -> None:
    done = run_script(sandbox, "scanner_session.sh", *args, dry=dry)
    assert done.returncode != 0
    assert "LỖI:" in done.stderr
    assert shim_calls(sandbox) == []
    assert not sandbox["sessions"].exists()
    assert not (LAB_DIR / "pwned").exists()


@needs_bash
@pytest.mark.parametrize("dry", [True, False])
def test_scanner_refuses_existing_session_dir(sandbox: dict, dry: bool) -> None:
    existing = sandbox["sessions"] / "dev_scan-closed-8p-5pps_a"
    existing.mkdir(parents=True)
    (existing / "marker.txt").write_text("giữ nguyên", encoding="utf-8")
    done = run_script(sandbox, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "a", dry=dry)
    assert done.returncode != 0
    assert "đã tồn tại" in done.stderr
    assert shim_calls(sandbox) == []                                   # từ chối trước mọi lệnh ngoài
    assert (existing / "marker.txt").read_text(encoding="utf-8") == "giữ nguyên"
    assert [p.name for p in existing.iterdir()] == ["marker.txt"]


@needs_bash
def test_scanner_environment_cannot_change_destination(sandbox: dict) -> None:
    hostile = {"LAB_DST_IP": "192.168.56.1", "LAB_SRC_IP": "10.0.0.1", "LAB_IFACE": "eth0", "LAB_MGMT_IFACE": "eth1"}
    done = run_script(sandbox, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "a", extra_env=hostile)
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    assert "sudo nmap -sS -Pn -n -e eth1 --max-rate 5 -p 20000-20007 192.168.56.20" in lines
    assert "ping -c 1 -W 2 -I 192.168.56.10 192.168.56.20" in lines      # gói đánh dấu: nguồn/đích cứng, môi trường không đổi được
    assert [line for line in lines if line.startswith("ping ")] == ["ping -c 1 -W 2 -I 192.168.56.10 192.168.56.20"]
    for line in lines:
        assert not re.search(r"192\.168\.56\.1(?!\d)", line) and "10.0.0.1" not in line
    assert "192.168.56.20" in done.stdout and "-e eth0" not in done.stdout
    document = json_between(done.stdout, "scanner.json")
    assert (document["src"], document["dst"], document["interface"]) == ("192.168.56.10", "192.168.56.20", "eth1")


@needs_bash
def test_scanner_real_mode_stops_at_first_safety_check_without_scanning(sandbox: dict) -> None:
    """Chế độ thật với đối số hợp lệ: bẫy ``ip`` làm bước kiểm tra card mạng thất bại nên script từ chối chạy."""
    done = run_script(sandbox, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "a", dry=False)
    assert done.returncode != 0
    assert "eth1" in done.stderr and "192.168.56.10" in done.stderr
    calls = shim_calls(sandbox)
    assert calls and all(call.startswith("ip ") for call in calls), calls
    assert not sandbox["sessions"].exists()


@needs_bash
def test_scanner_dry_run_value_other_than_zero_stays_dry(sandbox: dict) -> None:
    done = run_script(sandbox, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "a",
                      extra_env={"LAB_DRY_RUN": "yes"})
    assert done.returncode == 0 and shim_calls(sandbox) == []


# --------------------------------------------------------------------------
# JSON do bash tạo ra phải hợp lệ với mọi ký tự khó
# --------------------------------------------------------------------------
@needs_bash
def test_json_escape_round_trip(tmp_path: Path) -> None:
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    match = re.search(r"^lab_json_str\(\) \{\n.*?^\}\n", text, re.M | re.S)
    assert match
    function_file = tmp_path / "func.sh"
    function_file.write_bytes(match.group(0).encode("utf-8"))
    cases = ['đơn giản', 'a"b\\c', 'dòng 1\ndòng 2\tcó tab', 'Tiếng Việt: ế ồ ữ ặ — "ngoặc"', 'ctrl\x01\x1f end',
             "nhiều ' nháy ' đơn", 'sudo nmap -p 22,80 192.168.56.20']
    for index, value in enumerate(cases):
        value_file = tmp_path / f"value{index}.bin"
        value_file.write_bytes(value.encode("utf-8"))
        done = subprocess.run(
            [BASH, "-c", 'source "$1"; v="$(cat "$2"; printf x)"; v="${v%x}"; lab_json_str "$v"', "_",
             function_file.as_posix(), value_file.as_posix()],
            capture_output=True, encoding="utf-8", timeout=60)
        assert done.returncode == 0, done.stderr
        decoded = lm.parse_json_strict('"' + done.stdout + '"', "chuỗi thử")
        assert decoded == value


# --------------------------------------------------------------------------
# target_capture.sh
# --------------------------------------------------------------------------
@needs_bash
def test_target_capture_dry_run_prints_exact_tcpdump_and_creates_nothing(sandbox: dict) -> None:
    done = run_script(sandbox, "target_capture.sh", "dev_scan-closed-8p-5pps_a")
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    pcap = sandbox["captures"].as_posix() + "/dev_scan-closed-8p-5pps_a.pcap"
    assert f"sudo tcpdump -i eth1 -s 0 -nn -Z root -w {pcap}" in lines
    assert not any("-i any" in line for line in lines)
    assert "sudo chmod 644 " + pcap in lines
    assert "BÂY GIỜ dừng tcpdump bên target (Ctrl+C)" in done.stdout    # hướng dẫn chờ thông báo của scanner
    assert shim_calls(sandbox) == []
    assert not sandbox["captures"].exists()
    document = json_between(done.stdout, "target.json")
    assert tuple(document) == lc.TARGET_KEYS
    assert document["side"] == "target" and document["interface"] == "eth1"
    assert document["pcap_file"] == "dev_scan-closed-8p-5pps_a.pcap"
    for key in ("capture_start_ns", "capture_stop_ns", "pcap_size_bytes"):
        assert isinstance(document[key], int) and not isinstance(document[key], bool)


@needs_bash
@pytest.mark.parametrize("dry", [True, False])
@pytest.mark.parametrize("run_id", ["", "../x", "dev_a b", "prod_scan_a", "dev", ".dev_x", "dev_" + "x" * 90,
                                    "dev_a;touch pwned", "-i"])
def test_target_capture_refuses_bad_run_id(sandbox: dict, run_id: str, dry: bool) -> None:
    done = run_script(sandbox, "target_capture.sh", run_id, dry=dry)
    assert done.returncode != 0
    assert "LỖI:" in done.stderr
    assert shim_calls(sandbox) == []
    assert not sandbox["captures"].exists()
    assert not (LAB_DIR / "pwned").exists()


@needs_bash
@pytest.mark.parametrize("dry", [True, False])
@pytest.mark.parametrize("existing_name", ["dev_scan-closed-8p-5pps_a.pcap", "dev_scan-closed-8p-5pps_a.target.json"])
def test_target_capture_refuses_overwrite(sandbox: dict, existing_name: str, dry: bool) -> None:
    sandbox["captures"].mkdir(parents=True)
    existing = sandbox["captures"] / existing_name
    existing.write_bytes(b"du lieu cu")
    done = run_script(sandbox, "target_capture.sh", "dev_scan-closed-8p-5pps_a", dry=dry)
    assert done.returncode != 0 and "đã tồn tại" in done.stderr
    assert shim_calls(sandbox) == []
    assert existing.read_bytes() == b"du lieu cu"


@needs_bash
def test_target_capture_real_mode_stops_at_first_check(sandbox: dict) -> None:
    """Chế độ thật: bẫy ``tcpdump`` không có trong đường đi vì card mạng (bẫy ``ip``) thất bại trước."""
    done = run_script(sandbox, "target_capture.sh", "dev_scan-closed-8p-5pps_a", dry=False)
    assert done.returncode != 0
    assert "192.168.56.20" in done.stderr
    calls = shim_calls(sandbox)
    assert all(call.startswith("ip ") for call in calls), calls
    assert not sandbox["captures"].exists() or list(sandbox["captures"].iterdir()) == []


# --------------------------------------------------------------------------
# target_prepare.sh
# --------------------------------------------------------------------------
@needs_bash
def test_target_prepare_dry_run_prints_plan(sandbox: dict) -> None:
    done = run_script(sandbox, "target_prepare.sh")
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    joined = "\n".join(lines)
    assert "http.server 80 --bind 192.168.56.20" in joined and "sudo python3 -m http.server 80" in joined
    assert "http.server 8080 --bind 192.168.56.20" in joined
    assert "sudo iptables -C INPUT -p tcp --dport 9000:9199 -j DROP" in lines
    assert "sudo iptables -A INPUT -p tcp --dport 9000:9199 -j DROP" in joined
    assert "sudo iptables -D INPUT -p tcp --dport 9000:9010 -j DROP" in joined
    assert "ss -ltn" in lines and "sudo iptables -L INPUT -n -v" in lines
    assert shim_calls(sandbox) == []


# ==========================================================================
# BỔ SUNG SAU REVIEW (M1): kiểm tra nhánh CHẾ ĐỘ THẬT bằng harness
# --------------------------------------------------------------------------
# Kỹ thuật: tách hàm bash thật ra tệp tạm rồi `source` cùng các HÀM GIẢ (stub) thay cho ip/sudo/iptables/chronyc/
# command; hoặc chạy cả script thật với các "công cụ giả" tự viết (thư mục fake) đặt trước PATH. Công cụ giả không
# bao giờ gửi gói tin: sudo giả chỉ cho phép iptables -C, -v, chmod và tcpdump giả; nmap giả/curl giả chỉ in phiên bản.
# Mọi test khẳng định bẫy (booby trap) trong ``sandbox`` không bị gọi, tức không lệnh thật nào lọt qua.
# ==========================================================================
def extract_functions(script: str, names: list[str]) -> str:
    """Lấy nguyên văn các hàm bash ``name() { ... }`` (kết thúc bằng dòng ``}`` ở đầu dòng) từ một script lab."""
    text = (LAB_DIR / script).read_text(encoding="utf-8")
    parts = []
    for name in names:
        match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
        assert match, (script, name)
        parts.append(match.group(0))
    return "\n".join(parts)


def run_with_input(args: list[str], *, cwd: Path, env: dict, stdin: str):
    """Chạy lệnh với stdin là BYTE (giữ nguyên LF; chế độ văn bản trên Windows sẽ đổi \n thành \r\n làm lệch câu trả lời)."""
    done = subprocess.run(args, cwd=cwd, env=env, input=stdin.encode("utf-8"), capture_output=True, timeout=120)
    return SimpleNamespace(returncode=done.returncode, stdout=done.stdout.decode("utf-8", "replace"),
                           stderr=done.stderr.decode("utf-8", "replace"))


def run_harness(tmp_path: Path, sandbox: dict, prelude: str, body: str, *, extra_env: dict | None = None,
                stdin: str = "", cwd: Path | None = None):
    """Chạy ``body`` trong bash sau khi ``source`` tệp ``prelude`` (LF). Môi trường có bẫy; trả CompletedProcess."""
    assert BASH is not None
    harness = tmp_path / "harness.sh"
    harness.write_bytes(prelude.encode("utf-8"))
    return run_with_input([BASH, "-c", body, "_", harness.as_posix()], cwd=cwd or tmp_path,
                          env=_env(sandbox, extra_env, dry=False), stdin=stdin)


GOOD_SCANNER_IP = "3: eth1    inet 192.168.56.10/24 brd 192.168.56.255 scope global noprefixroute eth1\\       valid_lft forever"


def chrony_text(offset: str, leap: str = "Normal") -> str:
    return (f"Reference ID    : 7F7F0101 ()\\nSystem time     : {offset} seconds fast of NTP time\\n"
            f"Leap status     : {leap}")


SAFETY_PRELUDE = r'''
set -uo pipefail
SC_KIND=scan
ALLOW_CLOCK_SKEW=false
CHRONY_OFFSET_S=""
CHRONY_SYSTEM_TIME=""
CHRONY_LEAP=""
lab_dry() { return 1; }
ip() { printf '%s\n' "${STUB_IP_OUT-}"; }
sudo() {
  if [[ "$*" == "iptables -C OUTPUT -o eth0 -p tcp --syn -j DROP" ]]; then return "${STUB_IPT_RC:-0}"; fi
  echo "sudo lạ bị từ chối: $*" >&2
  return 97
}
chronyc() { printf '%b\n' "${STUB_CHRONY_OUT-}"; }
command() {
  if [[ "${1-}" == -v ]]; then
    case "$2" in
      ip|curl) return 0 ;;
      nmap) [[ "${STUB_HAS_NMAP:-1}" == 1 ]]; return ;;
      ping) [[ "${STUB_HAS_PING:-1}" == 1 ]]; return ;;
      *) return 1 ;;
    esac
  fi
  builtin command "$@"
}
'''


def script_constants(script: str, names: list[str]) -> str:
    """Lấy nguyên văn các dòng ``readonly NAME=...`` từ script thật (để test dùng ĐÚNG hằng số của script, không khai báo lại)."""
    text = (LAB_DIR / script).read_text(encoding="utf-8")
    lines = []
    for name in names:
        match = re.search(rf"^readonly {name}=.*$", text, re.M)
        assert match, (script, name)
        lines.append(match.group(0))
    return "\n".join(lines) + "\n"


def safety_prelude() -> str:
    constants = script_constants("scanner_session.sh", ["LAB_SRC_IP", "LAB_IFACE", "LAB_MGMT_IFACE", "CLOCK_SKEW_MAX_NS"])
    return SAFETY_PRELUDE + constants + extract_functions(
        "scanner_session.sh", ["die", "lab_decimal_to_ns", "lab_read_chrony", "lab_skew_refuse", "lab_check_safety"])


def run_safety(tmp_path: Path, sandbox: dict, *, ip_out: str = GOOD_SCANNER_IP, ipt_rc: int = 0,
               chrony: str | None = None, allow: bool = False, has_nmap: bool = True, has_ping: bool = True):
    extra = {"STUB_IP_OUT": ip_out, "STUB_IPT_RC": str(ipt_rc),
             "STUB_CHRONY_OUT": chrony_text("0.000012345") if chrony is None else chrony,
             "STUB_HAS_NMAP": "1" if has_nmap else "0", "STUB_HAS_PING": "1" if has_ping else "0"}
    if allow:
        extra["LAB_ALLOW_CLOCK_SKEW"] = "1"
    done = run_harness(tmp_path, sandbox, safety_prelude(),
                       'source "$1"; lab_check_safety; echo "RC=$? ALLOW=$ALLOW_CLOCK_SKEW OFFSET=${CHRONY_OFFSET_S}"',
                       extra_env=extra)
    assert shim_calls(sandbox) == [], "stub phải chặn mọi lệnh ngoài"
    return done


@needs_bash
def test_safety_accepts_correct_scanner_state(tmp_path: Path, sandbox: dict) -> None:
    done = run_safety(tmp_path, sandbox)
    assert done.returncode == 0, done.stderr
    assert "RC=0 ALLOW=false OFFSET=0.000012345" in done.stdout


@needs_bash
@pytest.mark.parametrize("allow", [False, True])
def test_safety_rejects_missing_ping_command_even_with_allow_clock_skew(tmp_path: Path, sandbox: dict, allow: bool) -> None:
    """MINOR-3: thiếu `ping` thì không gửi được gói đánh dấu cuối phiên -> từ chối ở chế độ thật (thông báo tiếng Việt)."""
    done = run_safety(tmp_path, sandbox, has_ping=False, allow=allow)
    assert done.returncode == 2 and "LỖI:" in done.stderr and "ping" in done.stderr and "iputils-ping" in done.stderr
    assert "RC=" not in done.stdout


@needs_bash
@pytest.mark.parametrize("ip_out", [
    "3: eth1    inet 192.168.56.20/24 brd 192.168.56.255 scope global eth1",        # đây là địa chỉ của target
    "3: eth1    inet 192.168.56.100/24 brd 192.168.56.255 scope global eth1",       # .100 không được khớp nhầm .10
    "3: eth1    inet 192.168.56.1/24 brd 192.168.56.255 scope global eth1",
    "3: eth1    inet 10.0.2.15/24 scope global eth1",
    "",
])
def test_safety_rejects_wrong_interface_address(tmp_path: Path, sandbox: dict, ip_out: str) -> None:
    done = run_safety(tmp_path, sandbox, ip_out=ip_out)
    assert done.returncode == 2 and "LỖI:" in done.stderr and "192.168.56.10" in done.stderr
    assert "RC=" not in done.stdout


@needs_bash
@pytest.mark.parametrize("allow", [False, True])
def test_safety_rejects_missing_iptables_guard_even_with_allow_clock_skew(tmp_path: Path, sandbox: dict,
                                                                         allow: bool) -> None:
    done = run_safety(tmp_path, sandbox, ipt_rc=1, allow=allow)
    assert done.returncode == 2 and "chốt chặn" in done.stderr
    assert "RC=" not in done.stdout


@needs_bash
@pytest.mark.parametrize("offset,ok", [("0.000000000", True), ("0.049999999", True), ("0.050000000", True),
                                       ("0.050000001", False), ("0.051", False), ("0.2", False), ("3.5", False)])
def test_safety_chrony_threshold_is_exactly_fifty_milliseconds(tmp_path: Path, sandbox: dict, offset: str,
                                                              ok: bool) -> None:
    done = run_safety(tmp_path, sandbox, chrony=chrony_text(offset))
    if ok:
        assert done.returncode == 0, done.stderr
        assert "ALLOW=false" in done.stdout
    else:
        assert done.returncode == 2 and "chrony" in done.stderr and "RC=" not in done.stdout


@needs_bash
@pytest.mark.parametrize("leap", ["Not synchronised", "Insert second", "Delete second", ""])
def test_safety_rejects_leap_status_other_than_normal(tmp_path: Path, sandbox: dict, leap: str) -> None:
    done = run_safety(tmp_path, sandbox, chrony=chrony_text("0.000001", leap))
    assert done.returncode == 2 and "Leap status" in done.stderr and "RC=" not in done.stdout


@needs_bash
def test_safety_rejects_when_chrony_prints_nothing(tmp_path: Path, sandbox: dict) -> None:
    done = run_safety(tmp_path, sandbox, chrony="")
    assert done.returncode == 2 and "chrony" in done.stderr


@needs_bash
def test_safety_allow_clock_skew_passes_large_offset_and_records_flag(tmp_path: Path, sandbox: dict) -> None:
    done = run_safety(tmp_path, sandbox, chrony=chrony_text("0.2"), allow=True)
    assert done.returncode == 0, done.stderr
    assert "RC=0 ALLOW=true OFFSET=0.2" in done.stdout
    assert "LAB_ALLOW_CLOCK_SKEW=1" in done.stderr and "CẢNH BÁO" in done.stderr


@needs_bash
def test_safety_allow_clock_skew_also_passes_unsynchronised_leap(tmp_path: Path, sandbox: dict) -> None:
    done = run_safety(tmp_path, sandbox, chrony=chrony_text("0.0001", "Not synchronised"), allow=True)
    assert done.returncode == 0, done.stderr
    assert "ALLOW=true" in done.stdout


@needs_bash
def test_safety_without_allow_a_small_offset_keeps_flag_false(tmp_path: Path, sandbox: dict) -> None:
    done = run_safety(tmp_path, sandbox, chrony=chrony_text("0.01"), allow=True)       # biến bật nhưng không cần dùng
    assert done.returncode == 0 and "ALLOW=false" in done.stdout


@needs_bash
def test_safety_requires_nmap_for_scan_scenarios(tmp_path: Path, sandbox: dict) -> None:
    done = run_safety(tmp_path, sandbox, has_nmap=False)
    assert done.returncode == 2 and "nmap" in done.stderr


# --------------------------------------------------------------------------
# Mẫu thoát mã: set +e; f 2>&1 | tee; PIPESTATUS[0]
# --------------------------------------------------------------------------
PIPESTATUS_BLOCK_RE = re.compile(
    r'^set \+e\nlab_run_scenario 2>&1 \| tee -a "\$LOG_FILE"\nEXIT_CODE="\$\{PIPESTATUS\[0\]\}"\nset -e\n', re.M)


def test_scanner_exit_code_block_has_expected_shape() -> None:
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    assert len(PIPESTATUS_BLOCK_RE.findall(text)) == 1


@needs_bash
@pytest.mark.parametrize("rc", [0, 1, 7, 143])
def test_scanner_exit_code_block_returns_scenario_status_not_tee_status(tmp_path: Path, sandbox: dict, rc: int) -> None:
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    block = PIPESTATUS_BLOCK_RE.search(text).group(0)
    prelude = ("set -euo pipefail\n"
               "lab_run_scenario() { printf 'dòng kết quả\\n'; return \"$STUB_RC\"; }\n"
               f"LOG_FILE={(tmp_path / 'cmd.log').as_posix()}\n" + block +
               'printf \'EXIT_CODE=%s\\n\' "$EXIT_CODE"\n')
    done = run_harness(tmp_path, sandbox, prelude, 'source "$1"', extra_env={"STUB_RC": str(rc)})
    assert done.returncode == 0, done.stderr                       # set +e giữ cho script không chết khi kịch bản lỗi
    assert f"EXIT_CODE={rc}" in done.stdout
    assert "dòng kết quả" in (tmp_path / "cmd.log").read_text(encoding="utf-8")       # tee vẫn ghi log
    assert shim_calls(sandbox) == []


# --------------------------------------------------------------------------
# lab_normal_finish (ngưỡng 10%) và các kịch bản bình thường với hàm giả
# --------------------------------------------------------------------------
def run_scenarios_body(tmp_path: Path, sandbox: dict, body: str, extra_env: dict | None = None):
    """Chạy ``body`` sau khi source scenarios.sh THẬT ở chế độ không khô (mọi lệnh ngoài đã bị hàm giả thay)."""
    return run_harness(tmp_path, sandbox, "", 'source ./scenarios.sh; set +e\n' + body, extra_env=extra_env,
                       cwd=LAB_DIR)


@needs_bash
@pytest.mark.parametrize("total,failures,rc", [(20, 0, 0), (20, 2, 0), (20, 3, 3), (10, 1, 0), (10, 2, 3), (0, 0, 0),
                                               (200, 20, 0), (200, 21, 3), (15, 1, 0), (15, 2, 3)])
def test_normal_finish_applies_ten_percent_threshold(tmp_path: Path, sandbox: dict, total: int, failures: int,
                                                    rc: int) -> None:
    done = run_scenarios_body(tmp_path, sandbox, f'lab_normal_finish {total} {failures}; echo "RC=$?"')
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    assert f"Tổng kết: {total} kết nối cần thành công, {failures} thất bại." in done.stdout
    if rc == 3:
        assert "quá nhiều kết nối thất bại" in done.stderr
    assert shim_calls(sandbox) == []


STUBS_FOR_RUNNERS = r'''
n_http=0
lab_tcp_connect() { printf 'tcp %s\n' "$1" >> "$STUB_LOG"; return 1; }
lab_http_get() {
  printf 'http %s\n' "$1" >> "$STUB_LOG"
  n_http=$(( n_http + 1 ))
  (( n_http <= ${STUB_HTTP_FAILS:-0} )) && return 1
  return "${STUB_HTTP_RC:-0}"
}
lab_sleep() { printf 'sleep %s\n' "$1" >> "$STUB_LOG"; }
'''


@needs_bash
@pytest.mark.parametrize("http_fails,rc", [(0, 0), (1, 0), (2, 3), (15, 3)])
def test_retry_closed_counts_only_page_loads_as_failures(tmp_path: Path, sandbox: dict, http_fails: int, rc: int) -> None:
    log = tmp_path / "stub.log"
    done = run_scenarios_body(tmp_path, sandbox, STUBS_FOR_RUNNERS + 'lab_run_normal_retry_closed; echo "RC=$?"',
                              {"STUB_LOG": log.as_posix(), "STUB_HTTP_FAILS": str(http_fails)})
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    lines = log.read_text(encoding="utf-8").splitlines()
    assert lines == ["tcp 20000", "http 80", "sleep 2"] * 15              # đúng MỘT cổng đóng, xen cổng 80, cách 2 giây
    # Cổng đóng luôn bị từ chối (tcp stub trả 1) nhưng KHÔNG được tính là thất bại: chỉ có tải trang 80 bị đếm
    assert f"Tổng kết: 15 kết nối cần thành công, {http_fails} thất bại." in done.stdout
    assert shim_calls(sandbox) == []


@needs_bash
@pytest.mark.parametrize("http_rc,rc,failed", [(0, 0, 0), (1, 3, 200)])
def test_burst_runs_200_alternating_connections_and_applies_threshold(tmp_path: Path, sandbox: dict, http_rc: int,
                                                                      rc: int, failed: int) -> None:
    log = tmp_path / "stub.log"
    done = run_scenarios_body(tmp_path, sandbox, STUBS_FOR_RUNNERS + 'lab_run_normal_burst; echo "RC=$?"',
                              {"STUB_LOG": log.as_posix(), "STUB_HTTP_RC": str(http_rc)})
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    assert f"Tổng kết: 200 kết nối cần thành công, {failed} thất bại." in done.stdout
    lines = log.read_text(encoding="utf-8").splitlines()
    assert sorted(set(lines)) == ["http 80", "http 8080"] and lines.count("http 80") == lines.count("http 8080") == 100
    assert shim_calls(sandbox) == []


# --------------------------------------------------------------------------
# lab_confirm_capture (chế độ thật hỏi trước khi chờ pre-roll)
# --------------------------------------------------------------------------
@needs_bash
@pytest.mark.parametrize("stdin,rc", [("co\n", 0), ("không\n", 1), ("Co\n", 1), ("co co\n", 1), ("\n", 1), ("", 1)])
def test_confirm_capture_accepts_only_exact_co(tmp_path: Path, sandbox: dict, stdin: str, rc: int) -> None:
    prelude = "set -uo pipefail\n" + extract_functions("scanner_session.sh", ["lab_confirm_capture"])
    done = run_harness(tmp_path, sandbox, prelude, 'source "$1"; lab_confirm_capture; echo "RC=$?"', stdin=stdin)
    assert f"RC={rc}" in done.stdout, (done.stdout, done.stderr)
    assert shim_calls(sandbox) == []


def test_scanner_real_mode_asks_confirmation_after_safety_and_before_anything_is_created() -> None:
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    real = text[text.index("# --- Chế độ thật ---"):]
    order = [real.index(marker) for marker in ("\nlab_check_safety\n", "\nlab_confirm_capture ||", '\nmkdir -p "$SESSIONS_DIR"',
                                               '\nsleep "$PRE_ROLL_S"')]
    assert order == sorted(order) and len(set(order)) == 4
    assert "gõ co để tiếp tục" in text


# --------------------------------------------------------------------------
# Chạy cả script thật với công cụ giả (fake): không gói tin nào ra mạng
# --------------------------------------------------------------------------
FAKE_SCRIPTS = {
    "ip": '#!/usr/bin/env bash\nprintf \'%s\\n\' "${LAB_FAKE_IP_OUT:-}"\n',
    "chronyc": '#!/usr/bin/env bash\nprintf \'%b\\n\' "${LAB_FAKE_CHRONY:-}"\n',
    "sudo": (
        '#!/usr/bin/env bash\n'
        '# sudo giả: chỉ cho phép -v, iptables -C, chmod, kill và tcpdump. Mọi lệnh khác bị từ chối và ghi vào log bẫy.\n'
        'nonint=""\n'
        'if [[ "${1:-}" == -n ]]; then nonint=1; shift; fi\n'
        '# LAB_FAKE_SUDO_EXPIRED: timestamp sudo đã hết hạn -> `sudo -n ...` bị từ chối; có thêm LAB_FAKE_SUDO_PROMPT_HANG thì\n'
        '# `sudo kill` có hỏi mật khẩu sẽ treo (người dùng không gõ). `exec` để tín hiệu TERM của timeout giết thẳng tiến trình.\n'
        'if [[ -n "${LAB_FAKE_SUDO_EXPIRED:-}" && -n "$nonint" ]]; then exit 1; fi\n'
        'if [[ -n "${LAB_FAKE_SUDO_EXPIRED:-}" && -n "${LAB_FAKE_SUDO_PROMPT_HANG:-}" && "$1" == kill ]]; then\n'
        '  echo "prompt-hang $*" >> "${LAB_FAKE_SUDO_LOG:-/dev/null}"; exec /usr/bin/sleep 60\n'
        'fi\n'
        'case "$1" in\n'
        '  true) exit 0 ;;\n'
        '  -v) echo "-v" >> "${LAB_FAKE_SUDO_LOG:-/dev/null}"; exit 0 ;;\n'
        '  iptables) if [[ "$2" == -C ]]; then exit "${LAB_FAKE_IPT_RC:-0}"; fi\n'
        '            echo "sudo iptables lạ: $*" >> "$LAB_SHIM_LOG"; exit 97 ;;\n'
        '  chmod) exec "$@" ;;\n'
        '  kill)\n'
        '    echo "$*" >> "${LAB_FAKE_SUDO_LOG:-/dev/null}"\n'
        '    sig="$2"; pid="$3"\n'
        '    # Tiến trình nền của script bash không tương tác bỏ qua SIGINT từ đầu,\n'
        '    # và bash không cho bắt lại tín hiệu đã bị bỏ qua từ đầu. Vì vậy tcpdump giả nhận SIGINT dưới dạng SIGUSR1.\n'
        '    if [[ "$sig" == -INT ]]; then sig=-USR1; fi\n'
        '    exec kill "$sig" "$pid" ;;\n'
        '  tcpdump)\n'
        '    echo $$ > "${LAB_FAKE_SUDO_PIDFILE:-/dev/null}"        # PID của sudo giả (cha của tcpdump giả)\n'
        '    if [[ -n "${LAB_FAKE_SUDO_NO_RELAY:-}" ]]; then\n'
        '      trap : USR1 TERM          # chỉ nuốt tín hiệu (trap rỗng "" là SIG_IGN và sẽ di truyền sang tiến trình con)\n'
        '    else\n'
        '      trap \'kill -USR1 "$child" 2>/dev/null\' USR1   # sudo thật chuyển tiếp SIGINT/SIGTERM cho lệnh con\n'
        '      trap \'kill -TERM "$child" 2>/dev/null\' TERM\n'
        '    fi\n'
        '    "$@" &\n'
        '    child=$!\n'
        '    st=0\n'
        '    while :; do wait "$child"; st=$?; kill -0 "$child" 2>/dev/null || break; done\n'
        '    exit "$st" ;;\n'
        '  *) echo "sudo bị từ chối: $*" >> "$LAB_SHIM_LOG"; exit 97 ;;\n'
        'esac\n'),
    "nmap": ('#!/usr/bin/env bash\nif [[ "${1:-}" == --version ]]; then echo "Nmap version 7.95 (giả)"; exit 0; fi\n'
             'echo "nmap thật bị gọi: $*" >> "$LAB_SHIM_LOG"; exit 98\n'),
    "curl": ('#!/usr/bin/env bash\nif [[ "${1:-}" == --version ]]; then echo "curl 8.9.1 (giả)"; exit 0; fi\n'
             'echo "curl thật bị gọi: $*" >> "$LAB_SHIM_LOG"; exit 98\n'),
    "tcpdump": (
        '#!/usr/bin/env bash\n'
        'if [[ "${1:-}" == --version ]]; then echo "tcpdump version 4.99.4 (giả)"; exit 0; fi\n'
        'printf \'%s\\n\' "$@" > "${LAB_FAKE_TCPDUMP_ARGS:-/dev/null}"          # ghi lại ĐỐI SỐ để test kiểm tra -i eth1\n'
        'out=""\n'
        'for arg in "$@"; do if [[ "${prev:-}" == -w ]]; then out="$arg"; fi; prev="$arg"; done\n'
        'echo $$ > "${LAB_FAKE_PIDFILE:-/dev/null}"\n'
        'head -c "${LAB_FAKE_PCAP_BYTES:-24}" /dev/zero > "$out"\n'
        'log() { echo "$1" >> "${LAB_FAKE_TCPDUMP_LOG:-/dev/null}"; }\n'
        'if [[ -n "${LAB_FAKE_STUBBORN:-}" ]]; then          # không chịu thoát: bỏ qua cả "INT" (SIGUSR1) lẫn SIGTERM\n'
        '  trap \'log INT-ignored\' USR1\n'
        '  trap \'log TERM-ignored\' TERM\n'
        'elif [[ -n "${LAB_FAKE_IGNORE_INT:-}" ]]; then      # bỏ qua "INT" nhưng thoát khi nhận SIGTERM\n'
        '  trap \'log INT-ignored\' USR1\n'
        '  trap \'log TERM; exit 143\' TERM\n'
        'else\n'
        '  trap \'log INT; /usr/bin/sleep "${LAB_FAKE_STOP_DELAY:-0}"; exit 0\' USR1\n'
        '  trap \'log TERM; exit 143\' TERM\n'
        'fi\n'
        'end=$(( SECONDS + ${LAB_FAKE_TCPDUMP_SECONDS:-2} ))\n'
        'while (( SECONDS < end )); do /usr/bin/sleep 1 & wait $!; done\n'
        'exit "${LAB_FAKE_TCPDUMP_EXIT:-0}"\n'),
    "pgrep": (
        '#!/usr/bin/env bash\n'
        '# pgrep giả KIỂM TRA ĐỐI SỐ (không còn bỏ qua): ghi mọi lệnh gọi vào LAB_FAKE_PGREP_LOG.\n'
        '#  - có -P <ppid> -x tcpdump: chỉ trả PID tcpdump khi <ppid> đúng là PID sudo giả và LAB_FAKE_PGREP_MODE=child.\n'
        '#  - LAB_FAKE_PGREP_MODE=pty (sudo bật use_pty: tcpdump là CHÁU của sudo): -P luôn rỗng; chỉ `-f <mẫu ERE>` mới tìm được.\n'
        '#    Mẫu phải khớp MỌI biến thể dòng lệnh THẬT của tcpdump của run này; mẫu khớp bất kỳ dòng lệnh "mồi" nào (sudo tcpdump,\n'
        '#    run khác, card khác, đuôi .old, "." khớp nhầm) thì bị ghi vào LAB_FAKE_PGREP_DECOY_LOG và trả một PID rác.\n'
        'printf \'%s\\n\' "$*" >> "${LAB_FAKE_PGREP_LOG:-/dev/null}"\n'
        'if [[ -n "${LAB_FAKE_PGREP_FAIL:-}" ]]; then exit 1; fi\n'
        'parent=""; exact=""; full=""; pattern=""\n'
        'while (( $# )); do\n'
        '  case "$1" in\n'
        '    -P) parent="$2"; shift 2 ;;\n'
        '    -x) exact=1; shift ;;\n'
        '    -f) full=1; shift ;;\n'
        '    -n) shift ;;\n'
        '    --) pattern="$2"; shift 2 ;;\n'
        '    *) pattern="$1"; shift ;;\n'
        '  esac\n'
        'done\n'
        'real_pid=""; if [[ -s "${LAB_FAKE_PIDFILE:-/nonexistent}" ]]; then real_pid="$(cat "$LAB_FAKE_PIDFILE")"; fi\n'
        'mode="${LAB_FAKE_PGREP_MODE:-child}"\n'
        'if [[ -n "$parent" ]]; then\n'
        '  sudo_pid=""; if [[ -s "${LAB_FAKE_SUDO_PIDFILE:-/nonexistent}" ]]; then sudo_pid="$(cat "$LAB_FAKE_SUDO_PIDFILE")"; fi\n'
        '  if [[ "$mode" == child && -n "$exact" && "$pattern" == tcpdump && "$parent" == "$sudo_pid" && -n "$real_pid" ]]; then\n'
        '    echo "$real_pid"; exit 0\n'
        '  fi\n'
        '  exit 1\n'
        'fi\n'
        'if [[ -n "$full" && "$mode" == pty ]]; then\n'
        '  pcap="${LAB_FAKE_PCAP_PATH:?}"\n'
        '  real=("tcpdump -i eth1 -s 0 -nn -Z root -w $pcap" "/usr/bin/tcpdump -i eth1 -s 0 -nn -Z root -w $pcap")\n'
        '  decoys=("sudo tcpdump -i eth1 -s 0 -nn -Z root -w $pcap" "sudo /usr/bin/tcpdump -i eth1 -s 0 -nn -Z root -w $pcap"\n'
        '          "tcpdump -i eth1 -s 0 -nn -Z root -w ${pcap}.old" "tcpdump -i eth1 -s 0 -nn -Z root -w ${pcap%.pcap}Xpcap"\n'
        '          "tcpdump -i any -s 0 -nn -Z root -w $pcap" "tcpdump -i eth1 -s 0 -nn -Z root -w /other/place/other_run.pcap"\n'
        '          "less /var/log/tcpdump -i eth1 -s 0 -nn -Z root -w $pcap" "tcpdump -i eth1")\n'
        '  hit=""\n'
        '  for cmd in "${decoys[@]}"; do\n'
        '    if [[ "$cmd" =~ $pattern ]]; then echo "mồi bị khớp: $cmd" >> "${LAB_FAKE_PGREP_DECOY_LOG:-/dev/null}"; hit=1; fi\n'
        '  done\n'
        '  if [[ -n "$hit" ]]; then echo 99999999; exit 0; fi\n'
        '  for cmd in "${real[@]}"; do if [[ ! "$cmd" =~ $pattern ]]; then exit 1; fi; done\n'
        '  if [[ -n "$real_pid" ]]; then echo "$real_pid"; exit 0; fi\n'
        'fi\n'
        'exit 1\n'),
}


def make_fake_tools(tmp_path: Path, sandbox: dict) -> dict:
    """Tạo thư mục công cụ giả và trả biến môi trường (PATH có fake đứng đầu, rồi bẫy)."""
    fake = tmp_path / "fake"
    fake.mkdir()
    for name, body in FAKE_SCRIPTS.items():
        (fake / name).write_bytes(body.encode("utf-8"))
    path = os.pathsep.join([str(fake), str(sandbox["shims"]), os.environ.get("PATH", "")])
    # BASH_ENV riêng (nạp ở MỌI bash con): `sleep` mặc định là lệnh rỗng để test không phải chờ 25 giây (đặt
    # LAB_FAKE_REAL_SLEEP=1 để chờ thật); LAB_FAKE_INT_ONCE=<tệp> làm script tự gửi SIGINT cho chính nó một lần ở lần `sleep`
    # đầu tiên (thay cho Ctrl+C, vì Windows không gửi được tín hiệu); `ping` là HÀM giả chỉ ghi đối số vào log, nên ping thật của
    # Windows không bao giờ chạy. Không định nghĩa hàm bẫy nào khác, nếu không hàm sẽ che mất công cụ giả trong thư mục fake.
    fake_env = tmp_path / "fake_env.sh"
    fake_env.write_bytes((
        'sleep() {\n'
        '  if [[ -n "${LAB_FAKE_SLEEP_ECHO:-}" ]]; then echo "FAKE_SLEEP $*"; echo "sleep $*" >> "${LAB_FAKE_EVENT_LOG:-/dev/null}"; fi\n'
        '  if [[ -n "${LAB_FAKE_INT_ONCE:-}" && ! -e "$LAB_FAKE_INT_ONCE" ]]; then : > "$LAB_FAKE_INT_ONCE"; kill -INT $$; fi\n'
        '  if [[ -n "${LAB_FAKE_REAL_SLEEP:-}" ]]; then /usr/bin/sleep "$@"; fi\n'
        '}\n'
        'ping() {\n'
        '  printf \'%s\\n\' "$*" >> "${LAB_FAKE_PING_LOG:-/dev/null}"\n'
        '  if [[ -n "${LAB_FAKE_SLEEP_ECHO:-}" ]]; then echo ping >> "${LAB_FAKE_EVENT_LOG:-/dev/null}"; fi\n'
        '  return "${LAB_FAKE_PING_RC:-0}"\n'
        '}\n'
    ).encode("utf-8"))
    return {"PATH": path, "BASH_ENV": fake_env.as_posix()}


@needs_bash
def test_scanner_full_real_mode_with_fake_tools_writes_session_files(tmp_path: Path, sandbox: dict) -> None:
    ping_log, sudo_log, events = tmp_path / "ping.log", tmp_path / "sudo.log", tmp_path / "events.log"
    env = make_fake_tools(tmp_path, sandbox) | {
        "LAB_FAKE_IP_OUT": GOOD_SCANNER_IP, "LAB_FAKE_CHRONY": chrony_text("0.000012345"),
        "LAB_FAKE_PING_LOG": ping_log.as_posix(), "LAB_FAKE_SUDO_LOG": sudo_log.as_posix(),
        "LAB_FAKE_SLEEP_ECHO": "1", "LAB_FAKE_EVENT_LOG": events.as_posix()}
    # Hỏi xác nhận trước: trả lời khác "co" thì hủy, KHÔNG tạo thư mục phiên và CHƯA gọi sudo -v (xác nhận đứng trước sudo -v)
    done = run_with_input([BASH, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "a"], cwd=LAB_DIR,
                          env=_env(sandbox, env, dry=False), stdin="khong\n")
    assert done.returncode == 2 and "chưa xác nhận" in done.stderr
    assert not sandbox["sessions"].exists() and not sudo_log.exists() and not ping_log.exists()
    # Gõ co: chạy tiếp; nmap thật KHÔNG tồn tại (sudo giả từ chối) nên kịch bản thoát 97 -> chứng minh PIPESTATUS[0]
    done = run_with_input([BASH, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "a"], cwd=LAB_DIR,
                          env=_env(sandbox, env, dry=False), stdin="co\n")
    assert done.returncode == 1, (done.stdout, done.stderr)
    assert "thoát với mã 97" in done.stderr
    session = sandbox["sessions"] / "dev_scan-closed-8p-5pps_a"
    assert sorted(path.name for path in session.iterdir()) == ["command.log", "scanner.json"]
    document = lm.parse_json_strict((session / "scanner.json").read_text(encoding="utf-8"), "scanner.json")
    assert tuple(document) == lc.SCANNER_KEYS
    assert document["exit_code"] == 97 and document["allow_clock_skew"] is False
    assert document["scan_end_ns"] >= document["scan_start_ns"] > 0
    assert document["chrony_offset_s"] == 0.000012345 and document["chrony_leap_status"] == "Normal"
    assert document["tool_versions"]["nmap"].startswith("Nmap version 7.95")
    assert document["command_log_sha256"] == hashlib.sha256((session / "command.log").read_bytes()).hexdigest()
    calls = shim_calls(sandbox)
    assert any(call.startswith("sudo bị từ chối: nmap -sS -Pn -n -e eth1 --max-rate 5 -p 20000-20007 192.168.56.20")
               for call in calls), calls
    assert not any("nmap thật bị gọi" in call for call in calls)
    assert sudo_log.read_text(encoding="utf-8").splitlines() == ["-v"]           # sudo -v đúng một lần, sau khi xác nhận
    # Đúng MỘT gói ping đánh dấu, đích/nguồn cứng, sau khi quiet tail kết thúc
    assert ping_log.read_text(encoding="utf-8").splitlines() == ["-c 1 -W 2 -I 192.168.56.10 192.168.56.20"]
    # MINOR-3: sau ping còn chờ 3 giây (libpcap flush theo khối) rồi MỚI nhắc dừng tcpdump
    assert events.read_text(encoding="utf-8").splitlines() == ["sleep 5", "sleep 20", "ping", "sleep 3"]
    assert done.stdout.index("FAKE_SLEEP 3") < done.stdout.index("BÂY GIỜ dừng tcpdump bên target (Ctrl+C)")
    assert done.stdout.index("Đã gửi gói đánh dấu") < done.stdout.index("FAKE_SLEEP 3")
    # Hướng dẫn chép tệp đúng bố cục mà lab_collect đọc
    assert "data/raw/lab/sessions/dev_scan-closed-8p-5pps_a/scanner.json" in done.stdout
    assert "data/raw/lab/dev/dev_scan-closed-8p-5pps_a.pcap" in done.stdout


@needs_bash
def test_scanner_real_mode_with_allow_clock_skew_and_big_offset_records_flag(tmp_path: Path, sandbox: dict) -> None:
    env = make_fake_tools(tmp_path, sandbox) | {
        "LAB_FAKE_IP_OUT": GOOD_SCANNER_IP, "LAB_FAKE_CHRONY": chrony_text("0.3", "Not synchronised"),
        "LAB_ALLOW_CLOCK_SKEW": "1"}
    done = run_with_input([BASH, "scanner_session.sh", "test", "scan-closed-8p-5pps", "b"], cwd=LAB_DIR,
                          env=_env(sandbox, env, dry=False), stdin="co\n")
    assert done.returncode == 1, (done.stdout, done.stderr)
    document = lm.parse_json_strict(
        (sandbox["sessions"] / "test_scan-closed-8p-5pps_b" / "scanner.json").read_text(encoding="utf-8"), "scanner.json")
    assert document["allow_clock_skew"] is True and document["chrony_leap_status"] == "Not synchronised"
    assert "data/raw/lab/test/test_scan-closed-8p-5pps_b.pcap" in done.stdout


@needs_bash
def test_scanner_real_mode_ping_target_is_hard_coded_even_with_hostile_environment(tmp_path: Path, sandbox: dict) -> None:
    ping_log = tmp_path / "ping.log"
    env = make_fake_tools(tmp_path, sandbox) | {
        "LAB_FAKE_IP_OUT": GOOD_SCANNER_IP, "LAB_FAKE_CHRONY": chrony_text("0.000012345"),
        "LAB_FAKE_PING_LOG": ping_log.as_posix(),
        "LAB_DST_IP": "192.168.56.1", "LAB_SRC_IP": "10.0.0.1", "LAB_IFACE": "eth0", "LAB_MGMT_IFACE": "eth1"}
    done = run_with_input([BASH, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "c"], cwd=LAB_DIR,
                          env=_env(sandbox, env, dry=False), stdin="co\n")
    assert done.returncode == 1, (done.stdout, done.stderr)
    assert ping_log.read_text(encoding="utf-8").splitlines() == ["-c 1 -W 2 -I 192.168.56.10 192.168.56.20"]


@needs_bash
def test_scanner_real_mode_ping_failure_only_warns(tmp_path: Path, sandbox: dict) -> None:
    env = make_fake_tools(tmp_path, sandbox) | {
        "LAB_FAKE_IP_OUT": GOOD_SCANNER_IP, "LAB_FAKE_CHRONY": chrony_text("0.000012345"), "LAB_FAKE_PING_RC": "1"}
    done = run_with_input([BASH, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "d"], cwd=LAB_DIR,
                          env=_env(sandbox, env, dry=False), stdin="co\n")
    assert "ping đánh dấu không thành công" in done.stderr
    assert "BÂY GIỜ dừng tcpdump bên target (Ctrl+C)" in done.stdout


@needs_bash
def test_scanner_real_mode_full_script_refuses_offset_just_above_threshold(tmp_path: Path, sandbox: dict) -> None:
    """Chạy cả script (hằng số thật của script): chrony lệch 0,06 giây thì từ chối, không tạo gì, không gọi sudo -v/ping."""
    ping_log, sudo_log = tmp_path / "ping.log", tmp_path / "sudo.log"
    env = make_fake_tools(tmp_path, sandbox) | {
        "LAB_FAKE_IP_OUT": GOOD_SCANNER_IP, "LAB_FAKE_CHRONY": chrony_text("0.06"),
        "LAB_FAKE_PING_LOG": ping_log.as_posix(), "LAB_FAKE_SUDO_LOG": sudo_log.as_posix()}
    done = run_with_input([BASH, "scanner_session.sh", "dev", "scan-closed-8p-5pps", "e"], cwd=LAB_DIR,
                          env=_env(sandbox, env, dry=False), stdin="co\n")
    assert done.returncode == 2 and "chrony" in done.stderr
    assert not sandbox["sessions"].exists() and not sudo_log.exists() and not ping_log.exists()


GOOD_TARGET_IP = "3: eth1    inet 192.168.56.20/24 brd 192.168.56.255 scope global noprefixroute eth1"


def run_target_capture_real(tmp_path: Path, sandbox: dict, **fake_env):
    env = make_fake_tools(tmp_path, sandbox) | {
        "LAB_FAKE_IP_OUT": GOOD_TARGET_IP, "LAB_FAKE_CHRONY": chrony_text("0.000021"), "LAB_FAKE_TCPDUMP_SECONDS": "2"} | {key: str(value) for key, value in fake_env.items()}
    return run_script(sandbox, "target_capture.sh", "dev_scan-closed-8p-5pps_a", extra_env=env, dry=False)


@needs_bash
def test_target_capture_real_mode_with_fake_tcpdump_that_exits_by_itself(tmp_path: Path, sandbox: dict) -> None:
    """tcpdump giả tự thoát mã 0: script phải lấy đúng mã (không phải 127), tính sha256 và ghi target.json."""
    done = run_target_capture_real(tmp_path, sandbox)
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert "mã 127" not in done.stderr and "CẢNH BÁO" not in done.stderr
    pcap = sandbox["captures"] / "dev_scan-closed-8p-5pps_a.pcap"
    document = lm.parse_json_strict(
        (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.target.json").read_text(encoding="utf-8"), "target.json")
    assert tuple(document) == lc.TARGET_KEYS and document["pcap_size_bytes"] == 24 == pcap.stat().st_size
    assert document["pcap_sha256"] == hashlib.sha256(pcap.read_bytes()).hexdigest()
    assert document["capture_stop_ns"] > document["capture_start_ns"] > 0
    assert document["tcpdump_version"].startswith("tcpdump version 4.99.4")
    assert "data/raw/lab/dev/dev_scan-closed-8p-5pps_a.pcap" in done.stdout
    assert "data/raw/lab/sessions/dev_scan-closed-8p-5pps_a/target.json" in done.stdout
    assert [call for call in shim_calls(sandbox)] == []


@needs_bash
def test_target_capture_real_mode_runs_tcpdump_with_exact_arguments(tmp_path: Path, sandbox: dict) -> None:
    """M40: tcpdump giả ghi lại đối số; phải đúng `-i eth1 -s 0 -nn -Z root -w <pcap>`, không có `-i any`."""
    args_file = tmp_path / "tcpdump.args"
    done = run_target_capture_real(tmp_path, sandbox, LAB_FAKE_TCPDUMP_ARGS=args_file.as_posix())
    assert done.returncode == 0, (done.stdout, done.stderr)
    args = args_file.read_text(encoding="utf-8").splitlines()
    pcap = (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.pcap").as_posix()
    assert args == ["-i", "eth1", "-s", "0", "-nn", "-Z", "root", "-w", pcap]
    assert "any" not in args


@needs_bash
def test_target_capture_real_mode_reports_nonzero_tcpdump_exit(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_capture_real(tmp_path, sandbox, LAB_FAKE_TCPDUMP_EXIT=5)
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert "tcpdump thoát với mã 5" in done.stderr


@needs_bash
def test_target_capture_real_mode_refuses_tiny_pcap_and_writes_no_json(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_capture_real(tmp_path, sandbox, LAB_FAKE_PCAP_BYTES=3)
    assert done.returncode == 2 and "PCAP quá nhỏ" in done.stderr
    assert not (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.target.json").exists()


@needs_bash
def test_target_capture_real_mode_warns_when_target_clock_is_skewed(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_capture_real(tmp_path, sandbox, LAB_FAKE_CHRONY=chrony_text("0.2"))
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert "độ lệch chrony của target là 0.2" in done.stderr and "LAB_ALLOW_CLOCK_SKEW=1" in done.stderr
    assert "chỉ cảnh báo" in done.stderr
    # Chú thích trong mã phải mô tả đúng hành vi của lab_collect: ALLOW bỏ kiểm chrony + Leap của CẢ HAI máy
    source = (LAB_DIR / "target_capture.sh").read_text(encoding="utf-8")
    assert "CẢ HAI máy" in source and "Leap status" in source


@needs_bash
def test_target_capture_real_mode_refuses_when_sudo_unavailable(tmp_path: Path, sandbox: dict) -> None:
    env = make_fake_tools(tmp_path, sandbox) | {"LAB_FAKE_IP_OUT": GOOD_TARGET_IP}
    (tmp_path / "fake" / "sudo").write_bytes(b"#!/usr/bin/env bash\nexit 1\n")
    done = run_script(sandbox, "target_capture.sh", "dev_scan-closed-8p-5pps_a", extra_env=env, dry=False)
    assert done.returncode == 2 and "sudo" in done.stderr
    assert not (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.pcap").exists()


# --------------------------------------------------------------------------
# Dừng tcpdump có giới hạn thời gian (N4). Ctrl+C thật không gửi được trên Windows, nên test cho script tự gửi SIGINT cho chính
# nó (LAB_FAKE_INT_ONCE) ở lần `sleep` đầu tiên; từ đó đường dừng chạy y như khi người dùng nhấn Ctrl+C.
# "SIGINT" tới tcpdump giả được đổi thành SIGUSR1 (xem chú thích trong sudo giả). Còn LẠI chỉ khóa bằng test tĩnh: hành vi
# thật của sudo/tcpdump/Ctrl+C bàn phím trên Kali.
# --------------------------------------------------------------------------
def run_target_stop(tmp_path: Path, sandbox: dict, **fake_env):
    logs = {name: tmp_path / f"{name}.log" for name in ("tcpdump", "sudo")}
    pcap = (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.pcap").as_posix()
    base = {"LAB_FAKE_INT_ONCE": (tmp_path / "int_once.flag").as_posix(), "LAB_FAKE_REAL_SLEEP": "1",
            "LAB_FAKE_TCPDUMP_SECONDS": "60", "LAB_FAKE_PIDFILE": (tmp_path / "tcpdump.pid").as_posix(),
            "LAB_FAKE_SUDO_PIDFILE": (tmp_path / "sudo.pid").as_posix(), "LAB_FAKE_PCAP_PATH": pcap,
            "LAB_FAKE_PGREP_LOG": (tmp_path / "pgrep.log").as_posix(),
            "LAB_FAKE_PGREP_DECOY_LOG": (tmp_path / "decoy.log").as_posix(),
            "LAB_FAKE_TCPDUMP_LOG": logs["tcpdump"].as_posix(), "LAB_FAKE_SUDO_LOG": logs["sudo"].as_posix()}
    started = time.monotonic()
    done = run_target_capture_real(tmp_path, sandbox, **(base | fake_env))
    done.elapsed = time.monotonic() - started
    done.tcpdump_log = logs["tcpdump"].read_text(encoding="utf-8").splitlines() if logs["tcpdump"].exists() else []
    done.sudo_log = logs["sudo"].read_text(encoding="utf-8").splitlines() if logs["sudo"].exists() else []
    done.sudo_kills = [line for line in done.sudo_log if line.startswith("kill ")]
    done.pgrep_calls = _read_lines(tmp_path / "pgrep.log")
    done.decoy_hits = _read_lines(tmp_path / "decoy.log")
    done.tcpdump_pid = _read_text(tmp_path / "tcpdump.pid")
    done.sudo_pid = _read_text(tmp_path / "sudo.pid")
    return done


def _read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip() if path.exists() else ""


def _target_json_exists(sandbox: dict) -> bool:
    return (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.target.json").exists()


@needs_bash
def test_target_stop_sends_sigint_to_the_real_tcpdump_pid_not_to_sudo(tmp_path: Path, sandbox: dict) -> None:
    """sudo giả KHÔNG chuyển tiếp tín hiệu: chỉ qua được nếu script tìm đúng PID tcpdump thật và gửi `sudo kill -INT` tới nó."""
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert done.tcpdump_pid
    assert done.sudo_kills[0] == f"kill -INT {done.tcpdump_pid}"
    assert not any(" -TERM " in line or " -KILL " in line for line in done.sudo_kills)
    assert done.tcpdump_log == ["INT"]
    assert _target_json_exists(sandbox) and "KHÔNG hợp lệ" not in done.stderr


@needs_bash
def test_target_stop_waits_for_slow_tcpdump_without_escalating(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1", LAB_FAKE_STOP_DELAY="3")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert done.elapsed >= 3
    assert done.tcpdump_log == ["INT"] and not any(" -TERM " in line for line in done.sudo_kills)
    assert _target_json_exists(sandbox)


@needs_bash
def test_target_stop_falls_back_to_sudo_pid_when_pgrep_finds_nothing(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_PGREP_FAIL="1")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert len(done.sudo_kills) == 1 and done.sudo_kills[0].startswith("kill -INT ")
    assert done.sudo_kills[0] != f"kill -INT {done.tcpdump_pid}"             # PID của sudo, không phải của tcpdump
    assert done.tcpdump_log == ["INT"]                                        # sudo giả chuyển tiếp cho tcpdump
    assert _target_json_exists(sandbox)


@needs_bash
def test_target_stop_escalates_int_term_kill_then_marks_run_invalid(tmp_path: Path, sandbox: dict) -> None:
    """tcpdump không chịu thoát: INT -> TERM -> KILL, mỗi bước chờ có hạn; run KHÔNG hợp lệ (không target.json, thoát mã 3)."""
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1", LAB_FAKE_STUBBORN="1",
                           LAB_STOP_INT_WAIT_S="2", LAB_STOP_TERM_WAIT_S="2")
    assert done.returncode == 3, (done.stdout, done.stderr)
    signals = [line.split()[1] for line in done.sudo_kills]
    real = [line for line in done.sudo_kills if line.endswith(done.tcpdump_pid)]
    assert [line.split()[1] for line in real] == ["-INT", "-TERM", "-KILL"], done.sudo_kills
    assert signals.index("-INT") < signals.index("-TERM") < signals.index("-KILL")
    assert "INT-ignored" in done.tcpdump_log and "TERM-ignored" in done.tcpdump_log
    assert "SIGTERM" in done.stderr and "SIGKILL" in done.stderr and "KHÔNG hợp lệ" in done.stderr
    assert not _target_json_exists(sandbox)
    assert done.elapsed < 40                                                   # có giới hạn, không chờ vô hạn
    assert "data/raw/lab" not in done.stdout.split("Đang dừng tcpdump")[-1]    # không in hướng dẫn chép tệp cho run hỏng


@needs_bash
def test_target_stop_term_stage_is_enough_but_still_marks_run_invalid(tmp_path: Path, sandbox: dict) -> None:
    """tcpdump bỏ qua INT nhưng thoát khi nhận TERM: không cần KILL, nhưng PCAP có thể cụt nên run vẫn KHÔNG hợp lệ."""
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1", LAB_FAKE_IGNORE_INT="1",
                           LAB_STOP_INT_WAIT_S="2", LAB_STOP_TERM_WAIT_S="5")
    assert done.returncode == 3, (done.stdout, done.stderr)
    assert not any(" -KILL " in line for line in done.sudo_kills)
    assert any(" -TERM " in line for line in done.sudo_kills)
    assert not _target_json_exists(sandbox)


# --- MINOR-1: số giây bắt đầu bằng 0 không được bị hiểu là bát phân ---
@needs_bash
def test_target_stop_octal_looking_wait_does_not_write_target_json_while_tcpdump_still_runs(tmp_path: Path,
                                                                                         sandbox: dict) -> None:
    """Tái hiện lỗi cũ: LAB_STOP_INT_WAIT_S=08 làm `$(( SECONDS + 08 ))` lỗi, bash bỏ cả khối dừng, script ghi target.json
    và thoát 0 trong khi tcpdump (bỏ qua INT) vẫn chạy. Nay "08" = 8 giây thập phân: hết hạn -> TERM -> run KHÔNG hợp lệ."""
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1", LAB_FAKE_IGNORE_INT="1",
                           LAB_STOP_INT_WAIT_S="08", LAB_STOP_TERM_WAIT_S="09")
    assert "value too great" not in done.stderr and "base" not in done.stderr
    assert done.returncode == 3, (done.stdout, done.stderr)
    assert not _target_json_exists(sandbox) and "KHÔNG hợp lệ" in done.stderr
    assert any(" -TERM " in line for line in done.sudo_kills)
    assert done.elapsed >= 8                                            # thật sự chờ 8 giây thập phân, không bỏ qua


@needs_bash
@pytest.mark.parametrize("value", ["08", "09", "0008", "007", "2", "02", "abc", "", "-1", "1.5", "99999"])
def test_target_stop_wait_values_never_break_a_graceful_stop(tmp_path: Path, sandbox: dict, value: str) -> None:
    """Số bát phân giả ("08", "09") và giá trị không hợp lệ không được làm hỏng đường dừng bình thường."""
    done = run_target_stop(tmp_path, sandbox, LAB_STOP_INT_WAIT_S=value, LAB_STOP_TERM_WAIT_S=value)
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert "value too great" not in done.stderr
    assert done.tcpdump_log == ["INT"] and _target_json_exists(sandbox) and "KHÔNG hợp lệ" not in done.stderr


@needs_bash
def test_target_stop_zero_wait_escalates_immediately_and_marks_run_invalid(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1", LAB_FAKE_IGNORE_INT="1",
                           LAB_STOP_INT_WAIT_S="0", LAB_STOP_TERM_WAIT_S="0")
    assert done.returncode == 3, (done.stdout, done.stderr)
    assert not _target_json_exists(sandbox)
    assert [line.split()[1] for line in done.sudo_kills if line.endswith(done.tcpdump_pid)][:2] == ["-INT", "-TERM"]


# --- MINOR-2: pgrep giả kiểm đối số; nhánh -P và nhánh -f dự phòng đều được thử thật ---
@needs_bash
def test_target_stop_finds_real_pid_with_parent_and_exact_name_args(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert done.sudo_pid and done.sudo_pid != done.tcpdump_pid
    assert done.pgrep_calls == [f"-P {done.sudo_pid} -x tcpdump"], done.pgrep_calls         # tìm xong ở đường 1, không dùng -f
    assert done.sudo_kills[0] == f"kill -INT {done.tcpdump_pid}"


@needs_bash
def test_target_stop_pty_mode_uses_run_specific_pattern_and_never_matches_other_tcpdump(tmp_path: Path, sandbox: dict) -> None:
    """sudo bật use_pty: tcpdump là cháu, `pgrep -P` rỗng, nhánh -f là đường chạy thật. Mẫu phải gắn với PCAP của run."""
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_NO_RELAY="1", LAB_FAKE_PGREP_MODE="pty")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert done.decoy_hits == [], done.decoy_hits                    # không khớp `sudo tcpdump`, run khác, card khác, .old...
    assert done.sudo_kills[0] == f"kill -INT {done.tcpdump_pid}" and done.tcpdump_log == ["INT"]
    assert len(done.pgrep_calls) == 2 and done.pgrep_calls[0].startswith(f"-P {done.sudo_pid} -x tcpdump")
    second = done.pgrep_calls[1]
    assert second.startswith("-n -f -- ^") and second.endswith("$")
    assert "dev_scan-closed-8p-5pps_a\\.pcap" in second              # tên tệp PCAP của run, dấu chấm đã thoát
    assert _target_json_exists(sandbox)


@needs_bash
def test_fake_pgrep_itself_rejects_broad_patterns(tmp_path: Path, sandbox: dict) -> None:
    """Tự kiểm tra công cụ giả: mẫu rộng (`tcpdump`, không neo, không gắn PCAP) phải bị phát hiện qua dòng lệnh "mồi"."""
    env = make_fake_tools(tmp_path, sandbox)
    fake = tmp_path / "fake" / "pgrep"
    pcap = (sandbox["captures"] / "dev_scan-closed-8p-5pps_a.pcap").as_posix()
    base = _env(sandbox, env, dry=False) | {"LAB_FAKE_PGREP_MODE": "pty", "LAB_FAKE_PCAP_PATH": pcap,
                                           "LAB_FAKE_PIDFILE": (tmp_path / "p.pid").as_posix()}
    (tmp_path / "p.pid").write_text("4242", encoding="utf-8")
    specific = "^([^ ]*/)?tcpdump -i eth1 -s 0 -nn -Z root -w " + re.sub(r"([.\[\]()*+?{}|^$\\])", r"\\\1", pcap) + "$"
    for pattern, expect_ok in [(specific, True), ("tcpdump", False), ("tcpdump -i eth1 .*-w " + pcap, False),
                               ("^tcpdump -i eth1", False), (specific.replace("^([^ ]*/)?", ""), False)]:
        decoy = tmp_path / f"decoy_{abs(hash(pattern))}.log"
        done = subprocess.run([BASH, str(fake), "-n", "-f", "--", pattern], env=base | {"LAB_FAKE_PGREP_DECOY_LOG": decoy.as_posix()},
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        if expect_ok:
            assert done.stdout.strip() == "4242" and not decoy.exists(), (pattern, done.stdout)
        else:
            assert decoy.exists() and done.stdout.strip() != "4242", (pattern, done.stdout)


@needs_bash
@pytest.mark.parametrize("text", ["/tmp/captures/dev_scan-closed-8p-5pps_a.pcap", "/home/kali/a+b (1)/x[1].pcap",
                                  "/h/o^m$e/{a}|b*c?d.pcap", "/h/back\\slash/f.pcap"])
def test_ere_escape_matches_itself_exactly_and_nothing_else(tmp_path: Path, sandbox: dict, text: str) -> None:
    prelude = "set -uo pipefail\n" + extract_functions("target_capture.sh", ["lab_ere_escape"])
    harness = tmp_path / "h.sh"
    harness.write_bytes(prelude.encode("utf-8"))
    body = (r'source "$1"; s="$2"; pat="^$(lab_ere_escape "$s")\$"; '
            r'[[ "$s" =~ $pat ]] && echo SELF=1 || echo SELF=0; '
            r'v="${s/\.pcap/Xpcap}"; [[ "$v" =~ $pat ]] && echo OTHER=1 || echo OTHER=0')
    done = run_with_input([BASH, "-c", body, "_", harness.as_posix(), text], cwd=tmp_path, env=_env(sandbox, dry=False), stdin="")
    assert "SELF=1" in done.stdout and "OTHER=0" in done.stdout, (done.stdout, done.stderr)


# --- NIT-1: lời nhắc mật khẩu sudo có giới hạn thời gian ---
@needs_bash
def test_target_stop_with_expired_sudo_prompts_once_and_still_stops_tcpdump(tmp_path: Path, sandbox: dict) -> None:
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_EXPIRED="1", LAB_STOP_SUDO_PROMPT_WAIT_S="02")
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert "quyền sudo đã hết hạn" in done.stderr
    assert done.sudo_kills == [f"kill -INT {done.tcpdump_pid}"] and done.tcpdump_log == ["INT"]    # chỉ hỏi MỘT lần
    assert _target_json_exists(sandbox)


@needs_bash
def test_target_stop_with_expired_sudo_and_no_password_is_bounded_and_marks_failure(tmp_path: Path, sandbox: dict) -> None:
    """Người dùng không gõ mật khẩu: lời nhắc treo bị `timeout` cắt sau 2 giây (không chờ 60 giây), không ghi target.json."""
    done = run_target_stop(tmp_path, sandbox, LAB_FAKE_SUDO_EXPIRED="1", LAB_FAKE_SUDO_PROMPT_HANG="1",
                           LAB_STOP_SUDO_PROMPT_WAIT_S="2", LAB_STOP_INT_WAIT_S="2", LAB_STOP_TERM_WAIT_S="2",
                           LAB_FAKE_TCPDUMP_SECONDS="8")
    assert done.returncode == 3, (done.stdout, done.stderr)
    assert done.sudo_log.count("prompt-hang kill -INT " + done.tcpdump_pid) == 1 and len(
        [line for line in done.sudo_log if line.startswith("prompt-hang")]) == 1          # chỉ hỏi đúng một lần
    assert not _target_json_exists(sandbox)
    assert "quyền sudo đã hết hạn" in done.stderr
    assert done.elapsed < 40


# --------------------------------------------------------------------------
# target_capture.sh: kiểm tra tĩnh các dòng sống còn (tín hiệu Ctrl+C không thể thử trên Windows)
# --------------------------------------------------------------------------
def _target_capture_real_section() -> str:
    text = (LAB_DIR / "target_capture.sh").read_text(encoding="utf-8")
    return text[text.index("# --- Chế độ thật ---"):]


def test_target_capture_traps_int_and_term_and_resets_them_after_tcpdump() -> None:
    real = _target_capture_real_section()
    assert re.search(r"^trap \w+ INT TERM$", real, re.M)
    assert re.search(r"^trap - INT TERM$", real, re.M)
    assert re.search(r"^on_stop_signal\(\) \{\n  STOP_REQUESTED=1\n\}$", real, re.M)


def test_target_capture_stops_tcpdump_with_bounded_sudo_kill_escalation() -> None:
    real = _target_capture_real_section()
    # Tín hiệu gửi bằng `sudo kill` (qua lab_signal) tới PID tcpdump THẬT, theo thứ tự INT -> TERM -> KILL, mỗi bước có hạn
    assert 'sudo -n kill "-$1" "$2"' in real
    order = [real.index(f'lab_signal {name} "$TCPDUMP_REAL_PID"') for name in ("INT", "TERM", "KILL")]
    assert order == sorted(order)
    assert real.count("lab_wait_gone") == 4 and "STOP_KILL_WAIT_S=5" in real
    assert 'STOP_INT_WAIT_S="$(lab_seconds_from_env LAB_STOP_INT_WAIT_S 15)"' in real
    assert 'STOP_TERM_WAIT_S="$(lab_seconds_from_env LAB_STOP_TERM_WAIT_S 10)"' in real
    assert "STOP_FORCED=1" in real and "exit 3" in real
    # Không dùng `kill -0` (EPERM với tiến trình root) và không còn `kill -TERM "$TCPDUMP_PID"` không qua sudo
    assert "kill -0" not in re.sub(r"(?m)^\s*#.*$", "", real)
    assert 'kill -TERM "$TCPDUMP_PID"' not in real
    assert "jobs -rp" in real and 'pgrep -P "$TCPDUMP_PID" -x tcpdump' in real


def test_target_capture_wait_seconds_are_decimal_validated_and_forced_to_base_ten() -> None:
    """MINOR-1 (tĩnh): mọi giá trị giây đều qua lab_seconds_from_env (regex 1-4 chữ số + 10#), lab_wait_gone cũng ép 10#."""
    real = _target_capture_real_section()
    assert "num_re='^[0-9]{1,4}$'" in real and '$(( 10#$value ))' in real
    assert "$(( SECONDS + 10#$1 ))" in real
    code = re.sub(r"(?m)^\s*#.*$", "", real)
    assert not re.search(r"\$\(\(\s*SECONDS\s*\+\s*\$[A-Za-z_{]", code)         # không cộng thẳng biến chưa ép cơ số
    assert "LAB_STOP_INT_WAIT_S:-" not in real and "LAB_STOP_TERM_WAIT_S:-" not in real     # không còn đọc thẳng biến (regex cũ nhận "08")
    for name in ("STOP_INT_WAIT_S", "STOP_TERM_WAIT_S", "SUDO_PROMPT_WAIT_S"):
        assert f'{name}="$(lab_seconds_from_env LAB_' in real, name


def test_target_capture_refuses_to_write_target_json_when_tcpdump_may_still_run() -> None:
    """MINOR-1 (tĩnh): lớp phòng thủ cuối đứng SAU giai đoạn 2 và TRƯỚC chmod/sha256sum/ghi target.json, thoát mã 3."""
    real = _target_capture_real_section()
    guard = '[[ -z "$TCPDUMP_EXIT" ]] || lab_tcpdump_alive'
    assert guard in real
    block = real[real.index(guard):]
    inner = block[:block.index("\nfi\n")]                                      # thân khối `if` phòng thủ
    assert "exit 3" in inner and "không ghi target.json" in inner
    assert inner.index("trap - INT TERM") < inner.index("exit 3")
    assert "CAPTURE_STOP_NS=" in block[len(inner):]                            # mốc dừng chỉ lấy khi đã qua lớp phòng thủ
    assert real.index(guard) < real.index('sudo chmod 644 "$PCAP_FILE"') < real.index("lab_target_json \"$CAPTURE_START_NS\"")
    assert real.index("# Giai đoạn 2") < real.index(guard)


def test_target_capture_pgrep_fallback_pattern_is_tied_to_this_runs_pcap() -> None:
    """MINOR-2 (tĩnh): mẫu `-f` neo đầu/cuối dòng, chứa đường dẫn PCAP của run (đã thoát ký tự ERE), không phải mẫu rộng."""
    real = _target_capture_real_section()
    assert 'pattern="^([^ ]*/)?tcpdump -i ${LAB_IFACE} -s 0 -nn -Z root -w $(lab_ere_escape "$PCAP_FILE")\\$"' in real
    assert 'pgrep -n -f -- "$pattern"' in real
    code = re.sub(r"(?m)^\s*#.*$", "", real)
    assert not re.search(r"pgrep[^\n]*-f[^\n]*['\"]tcpdump['\"]", code)         # cấm `pgrep -f tcpdump` rộng
    assert 'num_re=\'^[0-9]+$\'' in real and 'if [[ ! "$pid" =~ $num_re ]]' in real     # chỉ nhận PID số


def test_target_capture_sudo_prompt_retry_is_time_bounded() -> None:
    """NIT-1 (tĩnh): lời nhắc mật khẩu sudo chỉ thử một lần, bọc `timeout --foreground`, không thì chỉ hướng dẫn chạy tay."""
    real = _target_capture_real_section()
    assert 'timeout --foreground "$SUDO_PROMPT_WAIT_S" sudo kill "-$1" "$2"' in real
    assert "command -v timeout" in real and "SUDO_PROMPT_TRIED=1" in real
    code = re.sub(r"(?m)^\s*#.*$", "", real)
    lines = [line.strip() for line in code.splitlines()
             if re.search(r"\bsudo kill\b", line) and not line.strip().startswith("printf")]
    assert lines and all(line.startswith("timeout --foreground") for line in lines), lines   # không còn `sudo kill` trần


def test_target_capture_never_waits_unbounded_after_a_stop_request() -> None:
    real = _target_capture_real_section()
    after_phase2 = real[real.index("# Giai đoạn 2"):]
    # `wait` chỉ được gọi khi tcpdump ĐÃ thoát (đứng sau phép kiểm lab_tcpdump_alive), không chờ treo
    waits = [m.start() for m in re.finditer(r'wait "\$TCPDUMP_PID"', after_phase2)]
    assert len(waits) == 1
    before = after_phase2[:waits[0]]
    assert "if lab_tcpdump_alive; then\n    trap - INT TERM" in before
    # vòng chờ giai đoạn 1 chỉ chạy khi chưa có yêu cầu dừng
    assert "(( STOP_REQUESTED == 0 ))" in real


def test_target_capture_fixes_pcap_permissions_before_hashing() -> None:
    real = _target_capture_real_section()
    assert re.search(r'^sudo chmod 644 "\$PCAP_FILE"$', real, re.M)
    assert real.index('sudo chmod 644 "$PCAP_FILE"') < real.index('sha256sum "$PCAP_FILE"')
    assert real.rindex('wait "$TCPDUMP_PID"') < real.index('sudo chmod 644 "$PCAP_FILE"')


def test_target_capture_asks_for_sudo_before_starting_tcpdump_in_background() -> None:
    real = _target_capture_real_section()
    assert re.search(r"^sudo -v \|\| die ", real, re.M)
    assert real.index("sudo -v ||") < real.index("sudo tcpdump -i") and real.index("sudo -v ||") < real.index("trap on_stop_signal")


def test_target_capture_dry_run_mentions_sudo_prompt() -> None:
    text = (LAB_DIR / "target_capture.sh").read_text(encoding="utf-8")
    assert "lab_exec sudo -v" in text


# --------------------------------------------------------------------------
# Hướng dẫn chép tệp (MINOR 1): đích khớp bố cục mà lab_collect đọc
# --------------------------------------------------------------------------
def _relative(path: Path) -> str:
    return path.relative_to(lc._REPO_ROOT).as_posix()


@needs_bash
@pytest.mark.parametrize("set_name", ["dev", "test"])
def test_scanner_dry_run_prints_exact_copy_destinations(sandbox: dict, set_name: str) -> None:
    run_id = f"{set_name}_scan-closed-8p-5pps_a"
    done = run_script(sandbox, "scanner_session.sh", set_name, "scan-closed-8p-5pps", "a")
    assert done.returncode == 0, done.stderr
    sessions = _relative(lc.DEFAULT_SESSIONS_DIR)
    base = _relative(lc.DEFAULT_PCAP_BASE_DIR)
    for expected in (f"-> {sessions}/{run_id}/scanner.json", f"-> {sessions}/{run_id}/command.log",
                     f"-> {sessions}/{run_id}/target.json", f"-> {base}/{set_name}/{run_id}.pcap", "ĐỔI TÊN"):
        assert expected in done.stdout, expected
    assert done.stdout.index("BÂY GIỜ dừng tcpdump bên target (Ctrl+C)") < done.stdout.index("chép về Windows")


@needs_bash
@pytest.mark.parametrize("set_name", ["dev", "test"])
def test_target_capture_dry_run_prints_exact_copy_destinations(sandbox: dict, set_name: str) -> None:
    run_id = f"{set_name}_scan-closed-8p-5pps_a"
    done = run_script(sandbox, "target_capture.sh", run_id)
    assert done.returncode == 0, done.stderr
    sessions = _relative(lc.DEFAULT_SESSIONS_DIR)
    base = _relative(lc.DEFAULT_PCAP_BASE_DIR)
    assert f"-> {base}/{set_name}/{run_id}.pcap" in done.stdout
    assert f"-> {sessions}/{run_id}/target.json" in done.stdout and "ĐỔI TÊN" in done.stdout
    assert f"-> {sessions}/{run_id}/" in done.stdout            # scanner.json và command.log từ ps-scanner


# --------------------------------------------------------------------------
# target_prepare.sh: cảnh báo thiếu cổng 22
# --------------------------------------------------------------------------
def _prepare_ssh_harness(tmp_path: Path, sandbox: dict, ss_out: str):
    prelude = ("set -uo pipefail\nss() { printf '%b\\n' \"$STUB_SS_OUT\"; }\n"
               + extract_functions("target_prepare.sh", ["lab_port_listening", "lab_check_ssh_listening"]))
    return run_harness(tmp_path, sandbox, prelude, 'source "$1"; lab_check_ssh_listening; echo "RC=$?"',
                       extra_env={"STUB_SS_OUT": ss_out})


@needs_bash
@pytest.mark.parametrize("ss_out", [
    "State Recv-Q Send-Q Local Address:Port Peer Address:Port\\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*",
    "LISTEN 0 128 [::]:22 [::]:*\\nLISTEN 0 5 192.168.56.20:80 0.0.0.0:*",
])
def test_prepare_no_warning_when_port_22_listens(tmp_path: Path, sandbox: dict, ss_out: str) -> None:
    done = _prepare_ssh_harness(tmp_path, sandbox, ss_out)
    assert "RC=0" in done.stdout and "CẢNH BÁO" not in done.stderr
    assert shim_calls(sandbox) == []


@needs_bash
@pytest.mark.parametrize("ss_out", [
    "LISTEN 0 5 192.168.56.20:80 0.0.0.0:*\\nLISTEN 0 5 192.168.56.20:8080 0.0.0.0:*",
    "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*",                              # :2222 không được tính là :22
    "LISTEN 0 128 0.0.0.0:8022 0.0.0.0:*",
    "",
])
def test_prepare_warns_with_ssh_hint_but_does_not_start_ssh(tmp_path: Path, sandbox: dict, ss_out: str) -> None:
    done = _prepare_ssh_harness(tmp_path, sandbox, ss_out)
    assert "RC=0" in done.stdout                                        # chỉ cảnh báo, không làm script dừng
    assert "CẢNH BÁO" in done.stderr and "sudo systemctl start ssh" in done.stderr
    assert shim_calls(sandbox) == []                                    # không có systemctl nào được gọi


@needs_bash
def test_prepare_dry_run_mentions_ssh_hint(sandbox: dict) -> None:
    done = run_script(sandbox, "target_prepare.sh")
    assert "sudo systemctl start ssh" in done.stdout
    assert shim_calls(sandbox) == []


# --------------------------------------------------------------------------
# target_prepare.sh: chín cổng http phụ 8081-8089 cho normal-multi-*
# --------------------------------------------------------------------------
EXTRA_HTTP_PORTS = list(range(8081, 8090))


@needs_bash
def test_prepare_dry_run_plans_all_extra_http_ports_without_sudo(sandbox: dict) -> None:
    done = run_script(sandbox, "target_prepare.sh")
    assert done.returncode == 0, done.stderr
    lines = dry_lines(done.stdout)
    for port in EXTRA_HTTP_PORTS:
        matches = [line for line in lines if f"http.server {port} --bind 192.168.56.20 --directory " in line]
        assert len(matches) == 1, port
        assert matches[0].startswith("nohup python3 -m http.server"), matches[0]      # không sudo
        assert f"bỏ qua nếu cổng {port} đã có người lắng nghe" in matches[0]
    assert len([line for line in lines if " http.server " in line]) == 11              # 80, 8080 và 9 cổng phụ, không hơn
    assert "8090" not in done.stdout
    assert "8081-8089" in done.stdout                                                 # dòng thông báo cuối
    assert shim_calls(sandbox) == []


def test_prepare_header_documents_extra_ports() -> None:
    text = (LAB_DIR / "target_prepare.sh").read_text(encoding="utf-8")
    header = text[:text.index("\nset -euo pipefail")]
    assert "8081-8089" in header and "normal-multi-slow" in header and "normal-multi-fast" in header
    assert "22/80/8080" in header


def _prepare_real(tmp_path: Path, sandbox: dict, listening: list[int]):
    """Chạy target_prepare.sh THẬT ở chế độ không khô nhưng mọi lệnh ngoài (ip, ss, sudo, nohup) là HÀM GIẢ qua BASH_ENV:
    không server nào thật được khởi chạy, không đụng iptables. FAKE_LOG ghi lại lệnh nohup/sudo mà script muốn chạy."""
    home = tmp_path / "home"
    (home / "www").mkdir(parents=True)
    ss_file = tmp_path / "ss.txt"
    ss_file.write_bytes(("State Recv-Q Send-Q Local Address:Port Peer Address:Port\n" + "".join(
        f"LISTEN 0 5 192.168.56.20:{port} 0.0.0.0:*\n" for port in listening)).encode("utf-8"))
    fake_log = tmp_path / "fake_calls.log"
    env_file = tmp_path / "fake_env.sh"
    env_file.write_bytes(
        b"ip() { printf '3: eth1    inet 192.168.56.20/24 brd 192.168.56.255 scope global eth1\\n'; }\n"
        b"ss() { cat \"$STUB_SS_FILE\"; }\n"
        b"sudo() { echo \"sudo $*\" >> \"$FAKE_LOG\"; return 0; }\n"
        b"nohup() { echo \"nohup $*\" >> \"$FAKE_LOG\"; return 0; }\n")
    done = run_script(sandbox, "target_prepare.sh", dry=False, extra_env={
        "BASH_ENV": env_file.as_posix(), "HOME": home.as_posix(), "STUB_SS_FILE": ss_file.as_posix(),
        "FAKE_LOG": fake_log.as_posix()})
    expected = 11 - len([port for port in listening if port in [80, 8080] + EXTRA_HTTP_PORTS])
    deadline = time.time() + 10
    nohups: list[str] = []
    while time.time() < deadline:                                   # nohup chạy nền nên ghi log hơi trễ một chút
        calls = fake_log.read_text(encoding="utf-8").splitlines() if fake_log.exists() else []
        nohups = [line for line in calls if line.startswith("nohup ")]
        if len(nohups) >= expected:
            break
        time.sleep(0.1)
    return done, nohups, home


@needs_bash
def test_prepare_real_mode_starts_every_missing_http_port_once_without_sudo_for_extras(tmp_path: Path, sandbox: dict) -> None:
    done, nohups, _home = _prepare_real(tmp_path, sandbox, [22])
    assert done.returncode == 0, (done.stdout, done.stderr)
    expected = [f"nohup sudo python3 -m http.server 80 --bind 192.168.56.20 --directory ",
                f"nohup python3 -m http.server 8080 --bind 192.168.56.20 --directory "] + [
        f"nohup python3 -m http.server {port} --bind 192.168.56.20 --directory " for port in EXTRA_HTTP_PORTS]
    # Đường dẫn ~/www có thể bị Git Bash đổi dạng (C:/... thành /tmp/...), nên chỉ so phần lệnh và đuôi /home/www
    assert all(line.endswith("/home/www") for line in nohups), nohups
    assert sorted(line[:-len("/home/www")].rsplit("--directory ", 1)[0] + "--directory " for line in nohups) == sorted(expected)
    assert shim_calls(sandbox) == []


@needs_bash
def test_prepare_real_mode_is_idempotent_when_every_port_already_listens(tmp_path: Path, sandbox: dict) -> None:
    done, nohups, _home = _prepare_real(tmp_path, sandbox, [22, 80, 8080] + EXTRA_HTTP_PORTS)
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert nohups == []
    for port in [80, 8080] + EXTRA_HTTP_PORTS:
        assert f"Cổng {port} đã có tiến trình lắng nghe, bỏ qua." in done.stdout, port
    assert "Đã chạy http.server" not in done.stdout
    assert shim_calls(sandbox) == []


@needs_bash
def test_prepare_real_mode_starts_only_the_missing_port(tmp_path: Path, sandbox: dict) -> None:
    done, nohups, home = _prepare_real(tmp_path, sandbox, [22, 80, 8080] + EXTRA_HTTP_PORTS[:-1])      # thiếu 8089
    assert done.returncode == 0, (done.stdout, done.stderr)
    assert len(nohups) == 1 and nohups[0].startswith("nohup python3 -m http.server 8089 --bind 192.168.56.20 --directory ")
    assert nohups[0].endswith("/home/www")
    assert "Cổng 8088 đã có tiến trình lắng nghe, bỏ qua." in done.stdout
    assert "Đã chạy http.server cổng 8089" in done.stdout


# --------------------------------------------------------------------------
# Nit và ghi chú an toàn
# --------------------------------------------------------------------------
def test_dead_function_lab_scenario_exists_is_gone() -> None:
    for name in SCRIPTS:
        assert "lab_scenario_exists" not in (LAB_DIR / name).read_text(encoding="utf-8"), name


def test_scanner_header_says_iptables_rule_is_not_an_absolute_barrier() -> None:
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    header = text[:text.index("\nset -euo pipefail")]
    assert "KHÔNG phải rào" in header and "tuyệt đối" in header and "-e eth1" in header
    for name in SCRIPTS:
        content = (LAB_DIR / name).read_text(encoding="utf-8").lower()
        for banned in ("đảm bảo tuyệt đối", "an toàn tuyệt đối", "không thể lọt", "chắc chắn không"):
            assert banned not in content, (name, banned)


def test_curl_binds_to_lab_source_address() -> None:
    text = (LAB_DIR / "scenarios.sh").read_text(encoding="utf-8")
    assert '--interface "$LAB_SRC_IP"' in text
    assert "--interface eth" not in text


@needs_bash
def test_normal_burst_description_marks_rate_as_estimate(sandbox: dict) -> None:
    done = subprocess.run([BASH, "-c", "source ./scenarios.sh; lab_list_scenarios"], cwd=LAB_DIR, env=_env(sandbox),
                          capture_output=True, text=True, encoding="utf-8", timeout=120)
    row = next(line.split("\t") for line in done.stdout.splitlines() if line.startswith("normal-burst\t"))
    assert "ƯỚC TÍNH" in row[7] and row[4] == "open"
    retry = next(line.split("\t") for line in done.stdout.splitlines() if line.startswith("normal-retry-closed\t"))
    assert retry[2] == "2" and retry[4] == "mixed" and retry[6] == "80,20000" and "20000" in retry[7]


# Bốn thư mục dữ liệu có mã băm (sha256) phải giữ nguyên byte (``-text``), không bị Git đổi cuối dòng.
EXPECTED_NO_EOL_CONVERSION_RULES = {
    "data/labels/** -text",
    "data/raw/lab/** -text",
    "data/fixtures/** -text",
    "experiments/results/** -text",
}


def check_gitattributes_text(text: str) -> None:
    """Kiểm nội dung ``.gitattributes``: quy tắc LF cho ``*.sh`` + đúng 4 quy tắc ``-text``, có comment giải thích."""
    assert chr(13) not in text
    lines = [line for line in text.splitlines() if line.strip()]
    rules = [line.strip() for line in lines if not line.startswith("#")]
    comments = [line for line in lines if line.startswith("#")]
    assert "*.sh text eol=lf" in rules
    # Ngoài quy tắc *.sh, tập quy tắc còn lại phải đúng bằng 4 dòng ``-text`` (so bằng tập, không phụ thuộc thứ tự, không trùng lặp).
    others = [rule for rule in rules if rule != "*.sh text eol=lf"]
    assert set(others) == EXPECTED_NO_EOL_CONVERSION_RULES and len(others) == len(EXPECTED_NO_EOL_CONVERSION_RULES)
    assert comments and any("autocrlf" in line for line in comments)
    assert any("-text" in line or "sha256" in line for line in comments)


def test_gitattributes_forces_lf_for_shell_scripts() -> None:
    path = h.EXPERIMENTS_DIR.parent / ".gitattributes"
    check_gitattributes_text(path.read_bytes().decode("utf-8"))


def test_gitattributes_check_rejects_unknown_rule_or_missing_rule() -> None:
    """Chứng minh test trên đủ chặt: thêm quy tắc lạ, bớt quy tắc, hoặc có CR đều làm phép kiểm thất bại."""
    good = (h.EXPERIMENTS_DIR.parent / ".gitattributes").read_bytes().decode("utf-8")
    check_gitattributes_text(good)                                                # bản thật phải qua
    with pytest.raises(AssertionError):
        check_gitattributes_text(good + "*.json -text" + chr(10))                  # quy tắc lạ
    with pytest.raises(AssertionError):
        check_gitattributes_text(good.replace("experiments/results/** -text", ""))   # thiếu một quy tắc
    with pytest.raises(AssertionError):
        check_gitattributes_text(good.replace(chr(10), chr(13) + chr(10)))          # có CR


@needs_bash
def test_sandbox_trap_functions_beat_real_tools_on_path(sandbox: dict) -> None:
    """Chứng minh bẫy hoạt động: curl/sleep/timeout thật của Git Bash nằm trước PATH nhưng HÀM bẫy vẫn thắng."""
    done = subprocess.run([BASH, "-c", "curl --version; sleep 0; timeout 1 true; nmap -V"], cwd=LAB_DIR, env=_env(sandbox),
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert shim_calls(sandbox) == ["curl --version", "sleep 0", "timeout 1 true", "nmap -V"], (done.stdout, done.stderr)


def test_retry_closed_description_does_not_claim_it_is_hard_for_trw() -> None:
    """N3: chuỗi mô tả đi vào manifest nên không được nói sai về TRW (TRW chỉ xét quan sát đầu tiên của mỗi cổng)."""
    text = (LAB_DIR / "scenarios.sh").read_text(encoding="utf-8")
    line = next(item for item in text.splitlines() if "lab_normal_define normal-retry-closed" in item)
    assert "khó cho TRW" not in line and "tình huống khó" not in line
    assert "dễ" in line and "Nhãn normal vì" in line


def test_scanner_real_mode_requests_sudo_after_confirmation_and_before_scan_start() -> None:
    """N5: sudo -v sau khi xác nhận (chưa tạo gì) và TRƯỚC khi ghi scan_start_ns, để sudo không hỏi mật khẩu giữa chừng."""
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    real = text[text.index("# --- Chế độ thật ---"):]
    markers = ["\nlab_check_safety\n", "\nlab_confirm_capture ||", '\nsudo -v || die ', '\nmkdir -p "$SESSIONS_DIR"',
               '\nsleep "$PRE_ROLL_S"', '\nSCAN_START_NS="$(date +%s%N)"']
    order = [real.index(marker) for marker in markers]
    assert order == sorted(order) and len(set(order)) == len(order)


def test_scanner_tail_marker_is_sent_after_quiet_tail_with_hard_coded_addresses() -> None:
    text = (LAB_DIR / "scanner_session.sh").read_text(encoding="utf-8")
    real = text[text.index("# --- Chế độ thật ---"):]
    assert 'ping -c 1 -W 2 -I "$LAB_SRC_IP" "$LAB_DST_IP"' in real
    assert real.index('sleep "$QUIET_TAIL_S"') < real.index('ping -c 1 -W 2 -I "$LAB_SRC_IP" "$LAB_DST_IP"') \
        < real.index("BÂY GIỜ dừng tcpdump")
    assert real.count("ping ") >= 1 and len(re.findall(r"^\s*(?:if ! )?ping ", real, re.M)) == 1       # đúng một lệnh ping
    quiet = int(re.search(r"^readonly QUIET_TAIL_S=(\d+)", text, re.M).group(1))
    assert quiet >= 4                                      # >= 3,05 giây sau SYN cuối trước khi ping
    assert "3,05" in text                                  # lý do được ghi trong chú thích
