"""Kiểm thử chuỗi analyze_pcap bằng PCAP tổng hợp (không phải capture lab thực)."""

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.metadata
import ipaddress
from io import BytesIO
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

import pytest

import portscan_lab
from portscan_lab import analysis
from portscan_lab.analysis import AnalysisRun, analyze_pcap, read_git_commit
from portscan_lab.export import export_csv, export_json
from portscan_lab.models import (
    Algorithm,
    ConfigError,
    DetectorConfig,
    InputError,
    ParseStatus,
)
from portscan_lab.normalize import TrialOutcome


SCANNER = "192.0.2.10"
TARGET = "198.51.100.20"
FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SECOND_NS = 1_000_000_000


# ---------------------------------------------------------------------------
# Hàm dựng PCAP tổng hợp bằng struct (tự định nghĩa lại, không import từ test khác)
# ---------------------------------------------------------------------------

def _tcp_frame(flags: int, src: str, dst: str, sport: int, dport: int,
               seq: int, ack: int) -> bytes:
    """Dựng một khung Ethernet/IPv4/TCP tối thiểu với cờ TCP cho trước."""
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, 65535, 0, 0)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )
    ethernet = bytes.fromhex("00112233445566778899aabb") + struct.pack("!H", 0x0800)
    return ethernet + ip_header + tcp


_PCAP_HEADER = b"\x4d\x3c\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65_535, 1)


def _pcap_bytes(packets: list[tuple[int, bytes]]) -> bytes:
    """Ghép PCAP cổ điển độ chính xác nano giây từ danh sách (timestamp_ns, khung)."""
    data = bytearray(_PCAP_HEADER)
    for timestamp_ns, frame in packets:
        seconds, nanoseconds = divmod(timestamp_ns, SECOND_NS)
        data.extend(struct.pack("<IIII", seconds, nanoseconds, len(frame), len(frame)))
        data.extend(frame)
    return bytes(data)


def _syn(timestamp_ns: int, sport: int, dport: int, seq: int) -> tuple[int, bytes]:
    return timestamp_ns, _tcp_frame(0x02, SCANNER, TARGET, sport, dport, seq, 0)


def _reply(timestamp_ns: int, sport: int, dport: int, seq: int, *, open_port: bool) -> tuple[int, bytes]:
    """Phản hồi của máy đích: SYN-ACK nếu cổng mở, RST-ACK nếu cổng đóng."""
    flags = 0x12 if open_port else 0x14
    return timestamp_ns, _tcp_frame(flags, TARGET, SCANNER, dport, sport, 5000, seq + 1)


def _scan_pcap(port_count: int = 20) -> bytes:
    """PCAP quét dọc: 20 cổng cách nhau 50 ms, cổng thứ 5, 11, 17 mở, còn lại đóng."""
    packets: list[tuple[int, bytes]] = []
    for index in range(port_count):
        start = SECOND_NS + index * 50_000_000
        sport, dport, seq = 40_000 + index, 100 + index, 1_000 + index
        packets.append(_syn(start, sport, dport, seq))
        packets.append(_reply(start + 1_000_000, sport, dport, seq, open_port=index % 6 == 5))
    return _pcap_bytes(packets)


def _single_attempt_pcap(reply_delay_ns: int) -> bytes:
    """Một SYN và một RST-ACK đến sau ``reply_delay_ns`` nano giây."""
    start = SECOND_NS
    return _pcap_bytes([
        _syn(start, 40_000, 80, 1_000),
        _reply(start + reply_delay_ns, 40_000, 80, 1_000, open_port=False),
    ])


def _all_configs() -> list[DetectorConfig]:
    """Tham số tự chọn cho test; không phải tham số mặc định của dự án."""
    return [
        DetectorConfig(Algorithm.SW, threshold=10, window_ns=5 * SECOND_NS),
        DetectorConfig(Algorithm.CUSUM, threshold=5, bin_width_ns=SECOND_NS, kappa=1),
        DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99,
                       p_false_alarm=0.01, response_timeout_ns=2 * SECOND_NS),
    ]


def _sw_config() -> DetectorConfig:
    return DetectorConfig(Algorithm.SW, threshold=10, window_ns=5 * SECOND_NS)


def _trw_config(timeout_ns: int) -> DetectorConfig:
    return DetectorConfig(Algorithm.TRW, theta_normal=0.8, theta_scan=0.2, p_detect=0.99,
                          p_false_alarm=0.01, response_timeout_ns=timeout_ns)


def _fake_commit() -> str:
    return "a" * 40


def _run(source, configs=None, **kwargs) -> AnalysisRun:
    """Gọi analyze_pcap với giờ và commit cố định để kết quả xác định."""
    kwargs.setdefault("now", FIXED_NOW)
    kwargs.setdefault("commit_provider", _fake_commit)
    return analyze_pcap(source, _all_configs() if configs is None else configs, **kwargs)


# ---------------------------------------------------------------------------
# Chuỗi đầy đủ
# ---------------------------------------------------------------------------

def test_full_chain_all_algorithms_alert_and_export(tmp_path: Path) -> None:
    data = _scan_pcap()
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(data)

    run = _run(path)

    assert isinstance(run, AnalysisRun)
    assert run.summary.status is ParseStatus.OK
    assert run.summary.packet_count == 40
    assert set(run.results) == {Algorithm.SW, Algorithm.CUSUM, Algorithm.TRW}
    for algorithm, items in run.results.items():
        assert len(items) == 1
        assert items[0].pair == (SCANNER, TARGET)
        assert items[0].first_alert is not None, algorithm
    # TRW dùng trials: 20 trial, đủ cả SUCCESS lẫn FAILURE (3 cổng mở, 17 cổng đóng).
    outcomes = [trial.outcome for trial in run.normalization.trials]
    assert outcomes.count(TrialOutcome.SUCCESS) == 3
    assert outcomes.count(TrialOutcome.FAILURE) == 17
    assert len(run.normalization.attempts) == 20

    assert run.metadata.input_sha256 == hashlib.sha256(data).hexdigest()
    assert run.metadata.commit == "a" * 40
    assert run.metadata.created_at == "2026-01-02T03:04:05Z"

    exported_json = export_json(
        run.summary, run.normalization, run.metadata.configs, run.metadata, run.results
    )
    exported_csv = export_csv(
        run.summary, run.normalization, run.metadata.configs, run.metadata, run.results
    )
    assert run.metadata.input_sha256 in exported_json
    assert exported_csv.startswith("record_type,algorithm_id,")
    assert exported_csv.count("\nresult,") == 3


def test_metadata_fields_and_dependencies(tmp_path: Path) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())

    run = _run(path)

    dependencies = dict(run.metadata.dependencies)
    assert dependencies["portscan-lab"] == portscan_lab.__version__
    assert dependencies["scapy"] == importlib.metadata.version("scapy")
    assert re.fullmatch(r"[0-9a-f]{64}", run.metadata.input_sha256)
    assert run.metadata.runtime.startswith("Python ")


def test_default_now_uses_utc_format(tmp_path: Path) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())

    run = analyze_pcap(path, [_sw_config()], commit_provider=_fake_commit)

    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", run.metadata.created_at)


# ---------------------------------------------------------------------------
# Xác định và thứ tự configs
# ---------------------------------------------------------------------------

def _export(run: AnalysisRun) -> str:
    return export_json(run.summary, run.normalization, run.metadata.configs,
                       run.metadata, run.results)


def test_same_input_gives_identical_export(tmp_path: Path) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())

    assert _export(_run(path)) == _export(_run(path))


def test_config_order_does_not_change_result(tmp_path: Path) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())
    configs = _all_configs()

    forward = _run(path, configs)
    backward = _run(path, list(reversed(configs)))

    assert _export(forward) == _export(backward)
    assert forward.metadata.configs == backward.metadata.configs
    values = [config.algorithm_id.value for config in forward.metadata.configs]
    assert values == sorted(values)


# ---------------------------------------------------------------------------
# Tập con configs
# ---------------------------------------------------------------------------

def test_only_sw_runs_only_sw(tmp_path: Path) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())

    run = _run(path, [_sw_config()])

    assert set(run.results) == {Algorithm.SW}
    assert run.metadata.configs == (_sw_config(),)
    assert _export(run)  # export vẫn hợp lệ với tập con


def test_only_trw_runs_only_trw(tmp_path: Path) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())

    run = _run(path, [_trw_config(2 * SECOND_NS)])

    assert set(run.results) == {Algorithm.TRW}
    assert run.results[Algorithm.TRW][0].first_alert is not None
    assert _export(run)


# ---------------------------------------------------------------------------
# Timeout dùng một nguồn duy nhất
# ---------------------------------------------------------------------------

def test_timeout_comes_from_trw_config() -> None:
    data = _single_attempt_pcap(3 * SECOND_NS)

    short = _run(BytesIO(data), [_trw_config(2 * SECOND_NS)])
    long = _run(BytesIO(data), [_trw_config(5 * SECOND_NS)])

    assert [t.outcome for t in short.normalization.trials] == [TrialOutcome.TIMEOUT]
    assert [t.outcome for t in long.normalization.trials] == [TrialOutcome.FAILURE]


def test_response_timeout_conflicting_with_trw_raises_config_error() -> None:
    data = _single_attempt_pcap(3 * SECOND_NS)

    with pytest.raises(ConfigError):
        _run(BytesIO(data), [_trw_config(2 * SECOND_NS)], response_timeout_ns=5 * SECOND_NS)


def test_response_timeout_equal_to_trw_is_accepted() -> None:
    data = _single_attempt_pcap(3 * SECOND_NS)

    run = _run(BytesIO(data), [_trw_config(2 * SECOND_NS)], response_timeout_ns=2 * SECOND_NS)

    assert [t.outcome for t in run.normalization.trials] == [TrialOutcome.TIMEOUT]


def test_without_trw_uses_parameter_then_default() -> None:
    data = _single_attempt_pcap(3 * SECOND_NS)

    with_parameter = _run(BytesIO(data), [_sw_config()], response_timeout_ns=2 * SECOND_NS)
    with_default = _run(BytesIO(data), [_sw_config()])  # mặc định 5 giây

    assert [t.outcome for t in with_parameter.normalization.trials] == [TrialOutcome.TIMEOUT]
    assert [t.outcome for t in with_default.normalization.trials] == [TrialOutcome.FAILURE]


# ---------------------------------------------------------------------------
# configs không hợp lệ
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "bad_configs",
    [
        [],
        (),
        [_sw_config(), DetectorConfig(Algorithm.SW, threshold=3, window_ns=SECOND_NS)],
        ["SW"],
        [_sw_config(), None],
        "SW",
        None,
        {Algorithm.SW: _sw_config()},
    ],
)
def test_invalid_configs_raise_config_error(bad_configs) -> None:
    # Gọi analyze_pcap trực tiếp vì _run biến None thành "dùng cả ba cấu hình".
    with pytest.raises(ConfigError):
        analyze_pcap(BytesIO(_scan_pcap()), bad_configs, now=FIXED_NOW,
                     commit_provider=_fake_commit)


# ---------------------------------------------------------------------------
# PCAP rỗng
# ---------------------------------------------------------------------------

def test_header_only_pcap_is_empty_but_valid() -> None:
    run = _run(BytesIO(_PCAP_HEADER))

    assert run.summary.status is ParseStatus.EMPTY
    assert run.normalization.attempts == ()
    assert run.normalization.trials == ()
    assert set(run.results) == {Algorithm.SW, Algorithm.CUSUM, Algorithm.TRW}
    assert all(items == () for items in run.results.values())
    assert run.metadata.input_sha256 == hashlib.sha256(_PCAP_HEADER).hexdigest()
    assert _export(run)


# ---------------------------------------------------------------------------
# Lỗi đầu vào
# ---------------------------------------------------------------------------

def test_missing_file_raises_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputError):
        _run(tmp_path / "does-not-exist.pcap")


def test_non_pcap_content_raises_input_error(tmp_path: Path) -> None:
    path = tmp_path / "not-a-pcap.pcap"
    path.write_bytes(b"day khong phai PCAP, chi la van ban thuong." * 4)

    with pytest.raises(InputError):
        _run(path)


@pytest.mark.parametrize("bad_source", [12345, None, b"raw bytes", object(), 3.5])
def test_wrong_source_type_raises_input_error(bad_source) -> None:
    with pytest.raises(InputError):
        _run(bad_source)


def test_size_and_packet_limits_are_forwarded() -> None:
    data = _scan_pcap()

    with pytest.raises(InputError):
        _run(BytesIO(data), max_bytes=100)
    with pytest.raises(InputError):
        _run(BytesIO(data), max_packets=1)


# ---------------------------------------------------------------------------
# Luồng BinaryIO và đường dẫn
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("position", [0, 7, "end"])
def test_bytesio_position_is_preserved_and_stream_stays_open(position) -> None:
    data = _scan_pcap()
    stream = BytesIO(data)
    stream.seek(len(data) if position == "end" else position)
    expected_position = stream.tell()

    run = _run(stream)

    assert not stream.closed
    assert stream.tell() == expected_position
    # Hash luôn tính từ byte 0, dù luồng đang ở vị trí nào.
    assert run.metadata.input_sha256 == hashlib.sha256(data).hexdigest()


def test_bytesio_position_is_restored_after_error() -> None:
    stream = BytesIO(b"khong phai PCAP" * 5)
    stream.seek(3)

    with pytest.raises(InputError):
        _run(stream)

    assert not stream.closed
    assert stream.tell() == 3


def test_str_and_path_sources_give_same_hash(tmp_path: Path) -> None:
    data = _scan_pcap()
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(data)

    from_path = _run(path)
    from_str = _run(str(path))

    assert from_path.metadata.input_sha256 == from_str.metadata.input_sha256
    assert from_path.metadata.input_sha256 == hashlib.sha256(data).hexdigest()
    assert _export(from_path) == _export(from_str)


def _track_opened_handles(monkeypatch: pytest.MonkeyPatch) -> list:
    """Bọc ``open`` trong module analysis để ghi lại mọi handle được mở."""
    handles: list = []
    real_open = open

    def tracking_open(*args, **kwargs):
        handle = real_open(*args, **kwargs)
        handles.append(handle)
        return handle

    monkeypatch.setattr(analysis, "open", tracking_open, raising=False)
    return handles


@pytest.mark.parametrize("as_text", [False, True])
def test_path_source_closes_handle_after_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, as_text: bool
) -> None:
    path = tmp_path / "synthetic-scan.pcap"
    path.write_bytes(_scan_pcap())
    handles = _track_opened_handles(monkeypatch)

    _run(str(path) if as_text else path)

    assert len(handles) == 1 and handles[0].closed
    # Trên Windows, handle rò rỉ sẽ khiến việc xóa tệp thất bại.
    path.unlink()
    assert not path.exists()


def test_path_source_closes_handle_when_read_pcap_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "not-a-pcap.pcap"
    path.write_bytes(b"day khong phai PCAP, chi la van ban thuong." * 4)
    handles = _track_opened_handles(monkeypatch)

    with pytest.raises(InputError):
        _run(path)

    assert len(handles) == 1 and handles[0].closed
    path.unlink()
    assert not path.exists()


def test_hash_is_correct_with_many_small_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    data = _scan_pcap()
    assert len(data) > 7 * 100  # dữ liệu dài hơn khối rất nhiều lần
    monkeypatch.setattr(analysis, "_HASH_CHUNK_BYTES", 7)

    run = _run(BytesIO(data))

    assert run.metadata.input_sha256 == hashlib.sha256(data).hexdigest()


class _FailingRestoreStream(BytesIO):
    """BytesIO mà việc tua về vị trí ``fail_at`` luôn thất bại (mô phỏng luồng hỏng)."""

    fail_at = 7

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0 and offset == self.fail_at and getattr(self, "armed", False):
            raise OSError("không tua được")
        return super().seek(offset, whence)


def test_restore_failure_does_not_mask_original_error(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = _FailingRestoreStream(_scan_pcap())
    stream.seek(7)
    stream.armed = True

    def failing_read_pcap(*args, **kwargs):
        raise InputError("loi goc tu read_pcap")

    monkeypatch.setattr(analysis, "read_pcap", failing_read_pcap)

    with pytest.raises(InputError, match="loi goc tu read_pcap"):
        _run(stream)


def test_restore_failure_after_success_raises_input_error(monkeypatch: pytest.MonkeyPatch) -> None:
    data = _scan_pcap()
    stream = _FailingRestoreStream(data)
    stream.seek(7)
    real_read_pcap = analysis.read_pcap

    def read_on_copy(_stream, **kwargs):
        # Đọc trên bản sao để read_pcap không tự tua luồng hỏng.
        return real_read_pcap(BytesIO(data), **kwargs)

    monkeypatch.setattr(analysis, "read_pcap", read_on_copy)
    stream.armed = True

    with pytest.raises(InputError, match="vị trí ban đầu"):
        _run(stream)


# ---------------------------------------------------------------------------
# Mốc kết thúc capture quyết định CENSORED hay TIMEOUT
# ---------------------------------------------------------------------------

def _syn_then_unrelated_packet(gap_ns: int) -> bytes:
    """Một SYN không phản hồi, rồi một gói ACK không liên quan sau ``gap_ns``."""
    start = SECOND_NS
    unrelated = _tcp_frame(0x10, SCANNER, TARGET, 50_000, 443, 1, 1)
    return _pcap_bytes([_syn(start, 40_000, 80, 1_000), (start + gap_ns, unrelated)])


def test_unanswered_syn_before_deadline_is_censored() -> None:
    # Capture kết thúc sau 2 giây, còn hạn TRW là 5 giây -> chưa biết kết quả.
    data = _syn_then_unrelated_packet(2 * SECOND_NS)

    run = _run(BytesIO(data), [_trw_config(5 * SECOND_NS)])

    assert run.summary.end_ns == 3 * SECOND_NS
    assert [t.outcome for t in run.normalization.trials] == [TrialOutcome.CENSORED]


@pytest.mark.parametrize("gap_seconds", [5, 8])
def test_unanswered_syn_at_or_after_deadline_is_timeout(gap_seconds: int) -> None:
    # Capture kết thúc đúng hạn (5 giây) hoặc sau hạn -> TIMEOUT.
    data = _syn_then_unrelated_packet(gap_seconds * SECOND_NS)

    run = _run(BytesIO(data), [_trw_config(5 * SECOND_NS)])

    assert [t.outcome for t in run.normalization.trials] == [TrialOutcome.TIMEOUT]


# ---------------------------------------------------------------------------
# Tham số now
# ---------------------------------------------------------------------------

def test_naive_now_raises_input_error() -> None:
    with pytest.raises(InputError):
        _run(BytesIO(_scan_pcap()), now=datetime(2026, 1, 2, 3, 4, 5))


def test_non_datetime_now_raises_input_error() -> None:
    with pytest.raises(InputError):
        _run(BytesIO(_scan_pcap()), now="2026-01-02T03:04:05Z")


def test_now_with_other_timezone_is_converted_to_utc() -> None:
    local = datetime(2026, 1, 2, 3, 4, 5, 987_654, tzinfo=timezone(timedelta(hours=7)))

    run = _run(BytesIO(_scan_pcap()), now=local)

    assert run.metadata.created_at == "2026-01-01T20:04:05Z"


# ---------------------------------------------------------------------------
# read_git_commit
# ---------------------------------------------------------------------------

_GIT_AVAILABLE = shutil.which("git") is not None


def _git(repo: Path, *args: str) -> str:
    """Chạy git trong repo tạm của test (có danh tính tạm, không ký commit).

    Môi trường được làm sạch để test không bị ảnh hưởng bởi cấu hình git của máy:
    bỏ mọi biến ``GIT_*`` thừa hưởng, tắt cấu hình hệ thống và trỏ hook sang thư
    mục rỗng.
    """
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    empty_hooks = repo.parent / "no-hooks"
    empty_hooks.mkdir(exist_ok=True)
    completed = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={empty_hooks.as_posix()}", *args],
        cwd=repo, env=env, capture_output=True, text=True, check=True, timeout=30,
    )
    return completed.stdout.strip()


def _init_repo(path: Path) -> Path:
    path.mkdir()
    _git(path, "init", "-q")
    return path


def _commit_file(repo: Path) -> str:
    """Tạo một tệp được theo dõi, commit và trả về SHA của commit."""
    (repo / "tracked.txt").write_bytes(b"noi dung ban dau\n")
    _git(repo, "add", "tracked.txt")
    _git(repo, "commit", "-q", "--no-verify", "-m", "commit thu nghiem")
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture
def need_git() -> None:
    if not _GIT_AVAILABLE:
        pytest.skip("Máy không có git trong PATH.")


def test_git_commit_none_outside_repository(tmp_path: Path, need_git: None) -> None:
    folder = tmp_path / "not-a-repo"
    folder.mkdir()

    assert read_git_commit(folder) is None


def test_git_commit_none_for_repo_without_commits(tmp_path: Path, need_git: None) -> None:
    repo = _init_repo(tmp_path / "empty-repo")

    assert read_git_commit(repo) is None


def test_git_commit_returns_sha_for_clean_repo(tmp_path: Path, need_git: None) -> None:
    repo = _init_repo(tmp_path / "clean-repo")
    sha = _commit_file(repo)

    assert re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha)
    assert read_git_commit(repo) == sha


def test_git_commit_marks_modified_tracked_file_dirty(tmp_path: Path, need_git: None) -> None:
    repo = _init_repo(tmp_path / "dirty-tracked")
    sha = _commit_file(repo)
    (repo / "tracked.txt").write_bytes(b"noi dung da sua\n")

    assert read_git_commit(repo) == f"{sha}+dirty"


def test_git_commit_marks_untracked_file_dirty(tmp_path: Path, need_git: None) -> None:
    repo = _init_repo(tmp_path / "dirty-untracked")
    sha = _commit_file(repo)
    (repo / "new-file.txt").write_bytes(b"tep moi chua theo doi\n")

    assert read_git_commit(repo) == f"{sha}+dirty"


def test_git_commit_marks_untracked_dirty_even_if_config_hides_untracked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, need_git: None
) -> None:
    repo = _init_repo(tmp_path / "hidden-untracked")
    sha = _commit_file(repo)
    (repo / "new-module.py").write_bytes(b"# tep moi chua theo doi\n")
    # Cấu hình git toàn cục giả: ẩn tệp chưa theo dõi khỏi `git status`.
    config = tmp_path / "global-gitconfig"
    config.write_bytes(b"[status]\n\tshowUntrackedFiles = no\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")

    # Kiểm tra giả định: với cấu hình này, lệnh status thường thật sự không thấy tệp mới.
    plain_status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True,
        check=True, timeout=30,
    )
    assert plain_status.stdout.strip() == ""

    assert read_git_commit(repo) == f"{sha}+dirty"


def test_git_commit_does_not_climb_to_parent_repository(tmp_path: Path, need_git: None) -> None:
    parent = _init_repo(tmp_path / "parent-repo")
    _commit_file(parent)
    child = parent / "child-folder"
    child.mkdir()

    # Thư mục con không phải gốc repo: không được dùng commit của repo cha.
    assert read_git_commit(child) is None


def test_git_missing_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit(tmp_path) is None


def test_git_timeout_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="git", timeout=10)

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit(tmp_path) is None


def test_invalid_sha_output_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout="HEAD\n", stderr="")

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit(tmp_path) is None


def test_status_failure_returns_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        if command[1] == "rev-parse":
            return subprocess.CompletedProcess(command, 0, stdout="b" * 40 + "\n", stderr="")
        return subprocess.CompletedProcess(command, 128, stdout="", stderr="loi")

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit(tmp_path) is None


def test_git_runs_without_shell_and_with_ceiling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        stdout = "c" * 40 + "\n" if command[1] == "rev-parse" else ""
        return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit(tmp_path) == "c" * 40
    assert [call[0] for call in calls] == [["git", "rev-parse", "HEAD"],
                                           ["git", "status", "--porcelain",
                                            "--untracked-files=normal"]]
    for _command, kwargs in calls:
        assert isinstance(_command, list) and not kwargs.get("shell")
        assert Path(kwargs["cwd"]) == tmp_path
        assert kwargs["env"]["GIT_CEILING_DIRECTORIES"] == str(tmp_path.parent)
        assert kwargs["env"]["GIT_OPTIONAL_LOCKS"] == "0"
        assert kwargs["timeout"] == 10 and kwargs["check"] is False


def test_git_env_drops_redirect_variables_and_keeps_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    redirect_names = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                      "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY")
    for name in redirect_names:
        monkeypatch.setenv(name, "/duong-dan-gia")
    # Biến không liên quan phải được giữ nguyên; GIT_OPTIONAL_LOCKS bị ép về "0".
    monkeypatch.setenv("PORTSCAN_TEST_MARKER", "giu-nguyen")
    monkeypatch.setenv("GIT_OPTIONAL_LOCKS", "1")
    seen_envs = []

    def fake_run(command, **kwargs):
        seen_envs.append(kwargs["env"])
        stdout = "d" * 40 + "\n" if command[1] == "rev-parse" else ""
        return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit(tmp_path) == "d" * 40
    assert len(seen_envs) == 2
    for env in seen_envs:
        assert all(name not in env for name in redirect_names)
        assert env["PORTSCAN_TEST_MARKER"] == "giu-nguyen"
        assert env["GIT_OPTIONAL_LOCKS"] == "0"
        assert env["GIT_CEILING_DIRECTORIES"] == str(tmp_path.parent)


def test_git_commit_ignores_redirecting_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, need_git: None
) -> None:
    """Với biến GIT_DIR trỏ sang repo khác, kết quả vẫn là repo ở ``repo_dir``."""
    other = _init_repo(tmp_path / "other-repo")
    _commit_file(other)
    plain = tmp_path / "plain-folder"
    plain.mkdir()
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))

    assert read_git_commit(plain) is None


def test_default_repo_dir_is_project_root_not_pcap_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def fake_run(command, **kwargs):
        seen.append(Path(kwargs["cwd"]))
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="")

    monkeypatch.setattr(analysis.subprocess, "run", fake_run)

    assert read_git_commit() is None
    assert seen == [Path(analysis.__file__).resolve().parents[2]]
