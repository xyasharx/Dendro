"""Protocol-level and security hardening tests for Component 12 (Polkit helpers & runners).

Intentionally free of ``PyQt6.QtGui`` / ``PyQt6.QtWidgets`` imports so every
test executes in headless sandbox environments without ``libxkbcommon``.
"""

from __future__ import annotations

import ast
import errno
import importlib
import importlib.util
import io
import os
import stat
import sys
import threading
import tomllib
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any
from urllib.request import Request

import defusedxml.ElementTree as DefusedET
import pytest
from PyQt6.QtCore import QCoreApplication, QEventLoop, QProcess, QTimer

from dendro.core import (
    mark_runner,
    repository_addition,
    repository_deletion,
    versionlock,
    versionlock_runner,
)
from dendro.core.dnf5daemon import Dnf5DaemonValidationError
from dendro.core.host_environment import HostEnvironment
from dendro.core.mark_runner import (
    DEFAULT_MARK_HELPER_PATH,
    MarkRunner,
    describe_mark_helper_exit,
    validate_mark_inputs,
)
from dendro.core.operation_gate import HostOperationGate
from dendro.core.repository_addition import (
    COPR_HOST,
    MAX_REPOSITORY_CONFIGURATION_BYTES,
    DownloadedRepositoryConfiguration,
    RepositoryAdditionRunner,
    RepositoryConfigDownloadError,
    RepositoryConfigFetchWorker,
    detect_fedora_releasever,
    repository_filename_for_url,
    resolve_copr_shorthand,
    resolve_repository_input,
)
from dendro.core.repository_deletion import (
    DEFAULT_HELPER_PATH,
    RepositoryDeletionRunner,
    _create_sanitized_helper_process,
    can_delete_repository_file,
    is_package_owned_repository_file,
    validate_repository_file_path,
)
from dendro.core.versionlock import (
    MAX_VERSIONLOCK_BYTES,
    VersionlockCondition,
    VersionlockRule,
    load_versionlock_snapshot,
    parse_versionlock_toml,
    serialize_versionlock_toml,
    validate_delete_mutation_inputs,
    validate_lock_mutation_inputs,
)
from dendro.core.versionlock_runner import (
    DEFAULT_VERSIONLOCK_HELPER_PATH,
    VersionlockRunner,
    describe_versionlock_helper_exit,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _load_tool_module(filename: str, module_name: str) -> ModuleType:
    path = PROJECT_ROOT / "tools" / filename
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_mark_helper() -> ModuleType:
    return _load_tool_module("dendro-mark-helper.py", "c12_dendro_mark_helper")


def _load_repo_helper() -> ModuleType:
    return _load_tool_module("dendro-repo-helper.py", "c12_dendro_repo_helper")


def _load_versionlock_helper() -> ModuleType:
    return _load_tool_module(
        "dendro-versionlock-helper.py", "c12_dendro_versionlock_helper"
    )


def _valid_repo_bytes(repo_id: str = "community-tools") -> bytes:
    return (
        f"[{repo_id}]\n"
        f"name={repo_id}\n"
        "baseurl=https://packages.example.test/fedora/$releasever/$basearch/\n"
        "enabled=1\n"
        "gpgcheck=1\n"
        "gpgkey=https://packages.example.test/keys/RPM-GPG-KEY\n"
    ).encode()


@pytest.fixture(scope="module")
def qcore_app() -> QCoreApplication:
    existing: QCoreApplication | None = QCoreApplication.instance()
    if isinstance(existing, QCoreApplication):
        return existing
    return QCoreApplication([])


def _spin_until(
    app: QCoreApplication,
    predicate: Any,
    *,
    timeout_ms: int = 3000,
) -> bool:
    if predicate():
        return True
    loop = QEventLoop()
    timer = QTimer()
    timer.setSingleShot(True)
    timer.timeout.connect(loop.quit)
    poll = QTimer()
    poll.setInterval(10)

    def _check() -> None:
        if predicate():
            loop.quit()

    poll.timeout.connect(_check)
    timer.start(timeout_ms)
    poll.start()
    loop.exec()
    poll.stop()
    timer.stop()
    return bool(predicate())


def _write_exec_script(path: Path, body: str) -> Path:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# 1. Polkit policy, helper shebangs, stdlib-only isolation, and __all__
# ---------------------------------------------------------------------------


def test_polkit_policy_and_helper_packaging_contract() -> None:
    policy_path = PROJECT_ROOT / "data" / "org.dendro.policy"
    raw_xml = policy_path.read_text(encoding="utf-8")
    assert "policyconfig.dtd" in raw_xml
    # defusedxml blocks DTD/entity expansion unless forbid_dtd=False; the
    # standard Polkit DOCTYPE declaration carries no internal entity definitions.
    root = DefusedET.fromstring(raw_xml, forbid_dtd=False)
    assert root.tag == "policyconfig"

    expected = {
        "org.dendro.repo-helper": DEFAULT_HELPER_PATH,
        "org.dendro.versionlock-helper": DEFAULT_VERSIONLOCK_HELPER_PATH,
        "org.dendro.mark-helper": DEFAULT_MARK_HELPER_PATH,
    }
    actions = {action.attrib["id"]: action for action in root.findall("action")}
    assert set(actions) == set(expected)

    for action_id, expected_path in expected.items():
        action = actions[action_id]
        defaults = action.find("defaults")
        assert defaults is not None
        for tag in ("allow_any", "allow_inactive", "allow_active"):
            elem = defaults.find(tag)
            assert elem is not None and elem.text == "auth_admin", (action_id, tag)
        annotations = {
            ann.attrib["key"]: ann.text for ann in action.findall("annotate")
        }
        assert annotations.get("org.freedesktop.policykit.exec.path") == expected_path
        assert "org.freedesktop.policykit.exec.allow_gui" not in annotations

    for helper_name in (
        "dendro-mark-helper.py",
        "dendro-repo-helper.py",
        "dendro-versionlock-helper.py",
    ):
        source = (PROJECT_ROOT / "tools" / helper_name).read_text(encoding="utf-8")
        assert source.startswith("#!/usr/bin/python3\n"), helper_name
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("dendro"), (
                        helper_name,
                        alias.name,
                    )
            elif isinstance(node, ast.ImportFrom):
                assert not (node.module or "").startswith("dendro"), (
                    helper_name,
                    node.module,
                )


def test_all_c12_modules_define_valid_all_exports() -> None:
    modules = (
        repository_addition,
        repository_deletion,
        versionlock,
        versionlock_runner,
        mark_runner,
        _load_mark_helper(),
        _load_repo_helper(),
        _load_versionlock_helper(),
    )
    for mod in modules:
        exports = getattr(mod, "__all__", None)
        assert isinstance(exports, tuple) and exports, mod.__name__
        for symbol in exports:
            assert hasattr(mod, symbol), (mod.__name__, symbol)


# ---------------------------------------------------------------------------
# 2. tools/dendro-mark-helper.py hardening
# ---------------------------------------------------------------------------


def test_mark_helper_immutable_host_parity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mod = _load_mark_helper()
    absent = tmp_path / "absent"
    monkeypatch.setattr(mod, "_OSTREE_BOOTED_PATH", absent)
    monkeypatch.setattr(mod, "_OSTREE_DIR_PATH", absent)
    monkeypatch.setattr(mod, "_BOOTC_RUNTIME_PATH", absent)
    monkeypatch.setattr(mod, "_SYSROOT_PATH", absent)
    monkeypatch.setattr(mod, "_SYSROOT_COMPOSEFS_PATH", absent)
    monkeypatch.setattr(mod, "_PROC_MOUNTINFO_PATH", absent)
    monkeypatch.setattr(mod, "_is_distinct_mountpoint", lambda _p: False)
    monkeypatch.setattr(mod, "_statvfs", lambda _p: SimpleNamespace(f_flag=0))

    assert mod._immutable_host_rejection_reason() == ""

    # /ostree + distinct /sysroot mountpoint
    ostree = tmp_path / "ostree"
    sysroot = tmp_path / "sysroot"
    ostree.mkdir()
    sysroot.mkdir()
    monkeypatch.setattr(mod, "_OSTREE_DIR_PATH", ostree)
    monkeypatch.setattr(mod, "_SYSROOT_PATH", sysroot)
    monkeypatch.setattr(mod, "_is_distinct_mountpoint", lambda p: p == sysroot)
    assert "OSTree" in mod._immutable_host_rejection_reason()

    # /sysroot/composefs + distinct /sysroot mountpoint
    monkeypatch.setattr(mod, "_OSTREE_DIR_PATH", absent)
    composefs_dir = sysroot / "composefs"
    composefs_dir.mkdir()
    monkeypatch.setattr(mod, "_SYSROOT_COMPOSEFS_PATH", composefs_dir)
    assert "composefs bootc" in mod._immutable_host_rejection_reason()

    # /proc/self/mountinfo composefs variants
    monkeypatch.setattr(mod, "_SYSROOT_COMPOSEFS_PATH", absent)
    mountinfo = tmp_path / "mountinfo"
    monkeypatch.setattr(mod, "_PROC_MOUNTINFO_PATH", mountinfo)
    for line in (
        "1 0 0:25 / / ro - composefs /sysroot/composefs/img ro\n",
        "1 0 0:25 / / rw - overlay composefs:abc lowerdir=/x\n",
        "1 0 0:25 / / rw - overlay transient:composefs=abc lowerdir=/x\n",
    ):
        mountinfo.write_text(line, encoding="utf-8")
        assert "composefs bootc" in mod._immutable_host_rejection_reason()

    mountinfo.write_text("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n", encoding="utf-8")
    assert mod._immutable_host_rejection_reason() == ""

    # /run/bootc
    bootc = tmp_path / "bootc"
    bootc.mkdir()
    monkeypatch.setattr(mod, "_BOOTC_RUNTIME_PATH", bootc)
    assert "bootc" in mod._immutable_host_rejection_reason()
    monkeypatch.setattr(mod, "_BOOTC_RUNTIME_PATH", absent)

    # Read-only /usr
    monkeypatch.setattr(
        mod, "_statvfs", lambda _p: SimpleNamespace(f_flag=mod._ST_RDONLY)
    )
    assert "read-only" in mod._immutable_host_rejection_reason()


def test_mark_helper_distinguishes_missing_from_broken_libdnf5(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_mark_helper()

    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: None)
    with pytest.raises(mod.MarkHelperError, match="not installed"):
        mod._import_libdnf5()

    monkeypatch.setattr(importlib.util, "find_spec", lambda _name: object())

    def _broken_transitive(_name: str) -> Any:
        exc = ModuleNotFoundError("No module named 'libdnf5._base'")
        exc.name = "libdnf5._base"
        raise exc

    monkeypatch.setattr(importlib, "import_module", _broken_transitive)
    with pytest.raises(mod.MarkHelperError, match="Failed to import installed"):
        mod._import_libdnf5()

    def _broken_so(_name: str) -> Any:
        raise ImportError("libdnf5.so.2: cannot open shared object file")

    monkeypatch.setattr(importlib, "import_module", _broken_so)
    with pytest.raises(mod.MarkHelperError, match="Failed to import installed"):
        mod._import_libdnf5()


def _make_fake_libdnf5(
    events: list[str],
    *,
    lock_ok: bool = True,
    problems: int = 0,
    tx_pkgs: list[str] | None = None,
    run_result: int = 0,
    raise_on_resolve: Exception | None = None,
) -> SimpleNamespace:
    class _FakeGoal:
        def __init__(self, _base: Any) -> None:
            pass

        def add_rpm_reason_change(self, spec: str, reason: int) -> None:
            events.append(f"add:{spec}:{reason}")

        def resolve(self) -> Any:
            if raise_on_resolve is not None:
                raise raise_on_resolve
            return SimpleNamespace(
                get_problems=lambda: problems,
                get_resolve_logs_as_strings=lambda: ["no match"] if problems else [],
                get_transaction_packages=lambda: (
                    ["bash"] if tx_pkgs is None else tx_pkgs
                ),
                set_description=lambda d: events.append(f"desc:{d}"),
                run=lambda: run_result,
                get_transaction_problems=lambda: ["rpm error"] if run_result else [],
            )

    class _FakeBase:
        def load_config(self) -> None:
            events.append("load_config")

        def setup(self) -> None:
            events.append("setup")

        def lock_system_repo(self, _access: int, _blocking: int) -> bool:
            events.append("lock")
            return lock_ok

        def unlock_system_repo(self) -> None:
            events.append("unlock")

        def get_repo_sack(self) -> Any:
            return SimpleNamespace(
                create_repos_from_system_configuration=lambda: events.append(
                    "create_repos"
                ),
                load_repos=lambda rt: events.append(f"load_repos:{rt}"),
            )

    return SimpleNamespace(
        base=SimpleNamespace(
            Base=_FakeBase,
            Goal=_FakeGoal,
            GoalProblem_NO_PROBLEM=0,
            Transaction=SimpleNamespace(TransactionRunResult_SUCCESS=0),
        ),
        repo=SimpleNamespace(Repo=SimpleNamespace(Type_SYSTEM=99)),
        utils=SimpleNamespace(LockAccess_WRITE=1, LockBlocking_BLOCKING=2),
        transaction=SimpleNamespace(
            TransactionItemReason_USER=10,
            TransactionItemReason_DEPENDENCY=20,
            TransactionItemReason_WEAK_DEPENDENCY=30,
        ),
    )


def test_mark_helper_unlocks_system_repo_on_all_exit_paths() -> None:
    mod = _load_mark_helper()

    # Success
    ev: list[str] = []
    assert "Marked 1" in mod.apply_libdnf5_mark(
        "user", ("bash",), libdnf5_module=_make_fake_libdnf5(ev)
    )
    assert ev.count("unlock") == 1

    # Already matches (empty tx)
    ev = []
    assert "already matches" in mod.apply_libdnf5_mark(
        "user", ("bash",), libdnf5_module=_make_fake_libdnf5(ev, tx_pkgs=[])
    )
    assert ev.count("unlock") == 1

    # Resolve problem
    ev = []
    with pytest.raises(mod.MarkHelperError, match="no match"):
        mod.apply_libdnf5_mark(
            "user", ("bash",), libdnf5_module=_make_fake_libdnf5(ev, problems=1)
        )
    assert ev.count("unlock") == 1

    # Transaction run failure
    ev = []
    with pytest.raises(mod.MarkHelperError, match="rpm error"):
        mod.apply_libdnf5_mark(
            "user", ("bash",), libdnf5_module=_make_fake_libdnf5(ev, run_result=2)
        )
    assert ev.count("unlock") == 1

    # Unexpected exception mid-resolve
    ev = []
    with pytest.raises(RuntimeError, match="boom"):
        mod.apply_libdnf5_mark(
            "user",
            ("bash",),
            libdnf5_module=_make_fake_libdnf5(
                ev, raise_on_resolve=RuntimeError("boom")
            ),
        )
    assert ev.count("unlock") == 1

    # Lock acquisition failed -> do not call unlock
    ev = []
    with pytest.raises(mod.MarkHelperError, match="write lock"):
        mod.apply_libdnf5_mark(
            "user", ("bash",), libdnf5_module=_make_fake_libdnf5(ev, lock_ok=False)
        )
    assert "unlock" not in ev


def test_mark_validation_rejects_strings_and_trailing_control_chars() -> None:
    mod = _load_mark_helper()
    with pytest.raises(mod.MarkHelperError):
        mod.validate_specs("bash")
    with pytest.raises(mod.MarkHelperError):
        mod.validate_specs(["bash\n"])
    with pytest.raises(mod.MarkHelperError):
        mod.validate_specs(["\x00bash"])
    with pytest.raises(mod.MarkHelperError):
        mod.validate_reason("user\n")
    with pytest.raises(mod.MarkHelperError):
        mod.run_helper("mark user bash")
    assert mod.main("mark user bash") == 1

    with pytest.raises(ValueError):
        validate_mark_inputs("user", "bash")
    with pytest.raises(ValueError):
        validate_mark_inputs("user", ["bash\n"])
    with pytest.raises(ValueError):
        validate_mark_inputs("user\r", ["bash"])


# ---------------------------------------------------------------------------
# 3. tools/dendro-repo-helper.py hardening
# ---------------------------------------------------------------------------


def test_repo_helper_closes_fd_on_fstat_failure_and_sets_cloexec(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mod = _load_repo_helper()
    opened_flags: list[int] = []
    closed_fds: list[int] = []
    real_open = os.open
    real_close = os.close

    def _rec_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        opened_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    def _rec_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def _boom_fstat(_fd: int) -> Any:
        raise OSError("fstat failed")

    fake_os = SimpleNamespace(
        O_RDONLY=os.O_RDONLY,
        O_DIRECTORY=os.O_DIRECTORY,
        O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0),
        O_CLOEXEC=getattr(os, "O_CLOEXEC", 0),
        open=_rec_open,
        fstat=_boom_fstat,
        close=_rec_close,
    )
    monkeypatch.setattr(mod, "os", fake_os)
    with pytest.raises(OSError, match="fstat failed"):
        mod._open_trusted_directory(str(tmp_path))
    assert len(closed_fds) == 1
    if hasattr(os, "O_CLOEXEC"):
        assert opened_flags[0] & os.O_CLOEXEC


def test_repo_helper_reads_short_chunks_and_locks_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    mod = _load_repo_helper()
    raw = _valid_repo_bytes("chunked-repo")

    class _ShortChunkStream:
        def __init__(self, data: bytes) -> None:
            self._data = data
            self._pos = 0

        def read(self, _n: int = -1) -> bytes:
            chunk = self._data[self._pos : self._pos + 7]
            self._pos += len(chunk)
            return chunk

    assert mod._read_bounded_stream(_ShortChunkStream(raw), len(raw)) == raw
    over = mod._read_bounded_stream(_ShortChunkStream(raw), len(raw) - 1)
    assert len(over) == len(raw)

    class _StrStream:
        def read(self, _n: int = -1) -> str:
            return "[x]\n"

    with pytest.raises(ValueError, match="bytes"):
        mod._read_bounded_stream(_StrStream(), 1024)

    lock_calls: list[tuple[int, int]] = []
    real_flock = mod.fcntl.flock

    def _rec_flock(fd: int, op: int) -> None:
        lock_calls.append((fd, op))
        real_flock(fd, op)

    real_fstat = os.fstat
    monkeypatch.setattr(mod.fcntl, "flock", _rec_flock)
    monkeypatch.setattr(mod, "_ADD_DIRECTORY", str(tmp_path))
    monkeypatch.setattr(mod, "_KNOWN_REPOSITORY_DIRECTORIES", (str(tmp_path),))
    monkeypatch.setattr(mod, "_immutable_host_rejection_reason", lambda: None)
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mod.os, "fchown", lambda *_a: None)
    monkeypatch.setattr(
        mod.os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=real_fstat(fd).st_mode, st_uid=0, st_size=real_fstat(fd).st_size
        ),
    )

    dest = repository_filename_for_url("https://packages.example.test/chunked.repo")
    assert mod.add_repository_file(dest, _ShortChunkStream(raw)) == 0
    assert len(lock_calls) == 1
    assert lock_calls[0][1] == mod.fcntl.LOCK_EX
    assert (tmp_path / dest).read_bytes() == raw

    # ENOSYS / EOPNOTSUPP on flock are treated as non-fatal
    def _enosys(_fd: int, _op: int) -> None:
        raise OSError(errno.EOPNOTSUPP, "not supported")

    monkeypatch.setattr(mod.fcntl, "flock", _enosys)
    dest2 = repository_filename_for_url("https://packages.example.test/chunked2.repo")
    assert mod.add_repository_file(dest2, io.BytesIO(_valid_repo_bytes("other"))) == 0

    # Target control characters & str argv rejected
    with pytest.raises(ValueError):
        mod._validate_target("/etc/yum.repos.d/bad\nname.repo")
    assert mod.main("delete /etc/yum.repos.d/a.repo") == 2


# ---------------------------------------------------------------------------
# 4. versionlock helper & parser hardening
# ---------------------------------------------------------------------------


def test_versionlock_rejects_float_version_non_strings_and_non_ascii_epoch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap_float = parse_versionlock_toml("version = 1.0\n")
    assert snap_float.parse_error and "Unsupported" in snap_float.parse_error

    snap_int = parse_versionlock_toml("version = 1\n")
    assert snap_int.parse_error

    snap_non_str = parse_versionlock_toml(123)  # type: ignore[arg-type]
    assert snap_non_str.parse_error

    cond_bool = VersionlockCondition.from_raw(
        {"key": True, "comparator": "=", "value": "1"}
    )
    assert not cond_bool.is_valid and "string" in cond_bool.errors[0]

    cond_int_val = VersionlockCondition.from_raw(
        {"key": "epoch", "comparator": "=", "value": 1}
    )
    assert not cond_int_val.is_valid

    assert not VersionlockCondition.validated("epoch", "=", "²").is_valid
    assert not VersionlockCondition.validated("epoch", "=", "٢").is_valid
    assert VersionlockCondition.validated("epoch", "=", "2").is_valid

    rule_bad_name = VersionlockRule.from_raw(
        0, {"name": 42, "conditions": [{"key": "evr", "comparator": "=", "value": "1"}]}
    )
    assert not rule_bad_name.is_valid

    rule_bad_comment = VersionlockRule.from_raw(
        0,
        {
            "name": "bash",
            "comment": ["nope"],
            "conditions": [{"key": "evr", "comparator": "=", "value": "1"}],
        },
    )
    assert not rule_bad_comment.is_valid

    # Mutation validators
    with pytest.raises(ValueError):
        validate_lock_mutation_inputs("bash", "-1")
    with pytest.raises(ValueError):
        validate_lock_mutation_inputs("bash", "0:5.2-1", comment="ok\n")
    with pytest.raises(ValueError):
        validate_lock_mutation_inputs(123, "0:5.2-1")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        validate_delete_mutation_inputs("-rf")
    with pytest.raises(ValueError):
        validate_delete_mutation_inputs("bash", index=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        serialize_versionlock_toml([VersionlockRule(index=0, name="")])

    # Snapshot path validation & st_size short-circuit
    bad_snap = load_versionlock_snapshot("/tmp/a\x00b.toml")
    assert bad_snap.parse_error and not bad_snap.exists

    big_file = tmp_path / "big.toml"
    big_file.write_bytes(b"a")
    real_fstat = os.fstat
    monkeypatch.setattr(
        os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=real_fstat(fd).st_mode, st_size=MAX_VERSIONLOCK_BYTES + 1
        ),
    )
    big_snap = load_versionlock_snapshot(str(big_file))
    assert big_snap.parse_error and "maximum supported size" in big_snap.parse_error


def test_versionlock_helper_ownership_mode_locking_and_dash_comments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    mod = _load_versionlock_helper()
    dnf_dir = tmp_path / "dnf"
    dnf_dir.mkdir(mode=0o755)
    toml_path = dnf_dir / "versionlock.toml"

    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mod, "_immutable_host_rejection_reason", lambda: None)
    monkeypatch.setattr(mod.os, "fchown", lambda *_a: None)

    real_fstat = os.fstat
    file_uid = {"uid": 0}
    file_mode_override: dict[str, int | None] = {"mode": None}
    dir_fd = os.open(dnf_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        dir_stat = real_fstat(dir_fd)
    finally:
        os.close(dir_fd)

    def _fake_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        if st.st_ino == dir_stat.st_ino:
            return SimpleNamespace(
                st_mode=st.st_mode, st_uid=0, st_size=st.st_size, st_ino=st.st_ino
            )
        return SimpleNamespace(
            st_mode=(
                file_mode_override["mode"]
                if file_mode_override["mode"] is not None
                else st.st_mode
            ),
            st_uid=file_uid["uid"],
            st_size=st.st_size,
            st_ino=st.st_ino,
        )

    monkeypatch.setattr(mod.os, "fstat", _fake_fstat)

    # Reject non-root-owned existing versionlock.toml
    toml_path.write_text('version = "1.0"\n', encoding="utf-8")
    file_uid["uid"] = 1000
    assert mod.add_versionlock("bash", "0:5.2-1", target_dir=str(dnf_dir)) == 1
    assert "not owned by root" in capsys.readouterr().err
    file_uid["uid"] = 0

    # Reject group-writable existing versionlock.toml
    file_mode_override["mode"] = stat.S_IFREG | 0o664
    assert mod.add_versionlock("bash", "0:5.2-1", target_dir=str(dnf_dir)) == 1
    assert "writable by a non-root" in capsys.readouterr().err
    file_mode_override["mode"] = None

    # Reject float version = 1.0
    toml_path.write_text("version = 1.0\n", encoding="utf-8")
    assert mod.add_versionlock("bash", "0:5.2-1", target_dir=str(dnf_dir)) == 1
    assert "unsupported" in capsys.readouterr().err

    # Start clean and test locking + leading-dash comment + exclude merge comment
    toml_path.unlink()
    lock_count = {"n": 0}
    real_flock = mod.fcntl.flock

    def _rec_flock(fd: int, op: int) -> None:
        lock_count["n"] += 1
        real_flock(fd, op)

    monkeypatch.setattr(mod.fcntl, "flock", _rec_flock)
    monkeypatch.setattr(mod, "_TARGET_DIRECTORY", str(dnf_dir))

    # Exercise real argparse using VersionlockRunner's --option=value + -- form
    assert (
        mod.main(
            [
                "add",
                "--arch=x86_64",
                "--comment=--help",
                "--",
                "bash",
                "0:5.2.15-5.fc44",
            ]
        )
        == 0
    )
    assert (
        mod.main(
            [
                "exclude",
                "--",
                "kernel-core",
                "0:6.11.1-300.fc44",
            ]
        )
        == 0
    )
    assert (
        mod.main(
            [
                "exclude",
                "--comment=- regression on wifi",
                "--",
                "kernel-core",
                "0:6.11.2-300.fc44",
            ]
        )
        == 0
    )
    doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert doc["packages"][0]["comment"] == "--help"
    assert doc["packages"][1]["comment"] == "- regression on wifi"
    assert lock_count["n"] == 3

    # bool index rejected, str argv rejected, leading-dash delete rejected
    assert mod.delete_versionlock("bash", index=True, target_dir=str(dnf_dir)) == 2  # type: ignore[arg-type]
    assert mod.delete_versionlock("-rf", target_dir=str(dnf_dir)) == 2
    assert mod.main("clear") == 2

    # Non-string field in existing file rejected on serialize
    with pytest.raises(ValueError, match="malformed"):
        mod._serialize_packages([{"name": 123, "conditions": []}])


# ---------------------------------------------------------------------------
# 5. Repository addition/deletion helpers, sanitized env & COPR validation
# ---------------------------------------------------------------------------


def test_sanitized_helper_process_strips_unsafe_vars(
    qcore_app: QCoreApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PYTHONSTARTUP", "/tmp/evil.py")
    monkeypatch.setenv("PYTHONUSERBASE", "/tmp/evil")
    monkeypatch.setenv("LD_LIBRARY_PATH_ORIG", "/tmp/evil")
    monkeypatch.setenv("QML_IMPORT_PATH", "/tmp/evil")
    monkeypatch.setenv("GCONV_PATH", "/tmp/evil")
    monkeypatch.setenv("DISPLAY", ":99")

    proc = _create_sanitized_helper_process(qcore_app)
    env = proc.processEnvironment()
    for var in (
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "LD_LIBRARY_PATH_ORIG",
        "QML_IMPORT_PATH",
        "GCONV_PATH",
    ):
        assert not env.contains(var), var
    assert env.value("DISPLAY") == ":99"
    proc.deleteLater()


def test_repo_path_and_copr_host_validation(tmp_path: Path) -> None:
    assert can_delete_repository_file("/etc/yum.repos.d/bad\n.repo") is False
    assert (
        is_package_owned_repository_file("/usr/share/dnf5/repos.d/a\rb.repo") is False
    )
    with pytest.raises(Dnf5DaemonValidationError):
        validate_repository_file_path("/etc/yum.repos.d/bad\t.repo")

    with pytest.raises(RepositoryConfigDownloadError):
        resolve_copr_shorthand("atim/starship", releasever="44", host="evil.com/x")
    with pytest.raises(RepositoryConfigDownloadError):
        resolve_copr_shorthand("atim/starship", releasever="44", host=" ")
    url, slug = resolve_repository_input(
        f"copr:{COPR_HOST}/atim/starship", releasever="44"
    )
    assert slug == "atim/starship" and url.startswith(f"https://{COPR_HOST}/")

    os_rel = tmp_path / "os-release"
    os_rel.write_text(
        "ID=fedora\nVERSION_ID=44\n" + ("# pad\n" * 20000), encoding="utf-8"
    )
    assert detect_fedora_releasever(os_release_path=str(os_rel)) == "44"


# ---------------------------------------------------------------------------
# 6. Protocol-level runner lifecycles (cancel, shutdown, real QProcess, gate)
# ---------------------------------------------------------------------------


def test_addition_worker_cancellation_always_emits_terminal_signal(
    qcore_app: QCoreApplication, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Pre-cancelled worker emits failed (does not stay silent)
    pre_cancel = threading.Event()
    pre_cancel.set()
    worker = RepositoryConfigFetchWorker(
        "https://packages.example.test/a.repo", pre_cancel
    )
    failures: list[tuple[str, str]] = []
    worker.signals.failed.connect(lambda t, d: failures.append((t, d)))
    worker.run()
    assert len(failures) == 1 and "cancelled" in failures[0][0].lower()

    # Mid-download cancellation via real RepositoryAdditionRunner -> finishes cleanly
    helper = _write_exec_script(
        tmp_path / "dendro-repo-helper", "import sys; sys.exit(0)\n"
    )
    started = threading.Event()
    release = threading.Event()

    class _BlockingResponse:
        status = 200

        def __init__(self) -> None:
            self.headers: dict[str, str] = {}

        def __enter__(self) -> _BlockingResponse:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def geturl(self) -> str:
            return "https://packages.example.test/a.repo"

        def read(self, _n: int) -> bytes:
            started.set()
            release.wait(timeout=2.0)
            return b"[x]\n"

    class _BlockingOpener:
        def open(self, _req: Request, timeout: int) -> _BlockingResponse:
            assert timeout == repository_addition.NETWORK_TIMEOUT_SECONDS
            return _BlockingResponse()

    monkeypatch.setattr(
        repository_addition, "build_opener", lambda *_h: _BlockingOpener()
    )
    runner = RepositoryAdditionRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
    )
    results: list[tuple[bool, str]] = []
    runner.finished.connect(lambda ok, msg: results.append((ok, msg)))
    runner.add_from_url("https://packages.example.test/a.repo")
    assert started.wait(timeout=2.0)
    assert runner.is_running is True

    runner.cancel()
    assert runner.is_running is True
    release.set()

    assert _spin_until(qcore_app, lambda: len(results) == 1)
    assert results == [(False, "Repository configuration download cancelled.")]
    assert runner.is_running is False
    assert runner.shutdown() is True


def test_addition_runner_shutdown_waits_for_process_and_blocks_restart(
    qcore_app: QCoreApplication, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Helper that handles SIGTERM cleanly after draining stdin
    helper = _write_exec_script(
        tmp_path / "dendro-repo-helper",
        "import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, lambda s, _f: sys.exit(143))\n"
        "sys.stdin.buffer.read()\n"
        "time.sleep(5)\n",
    )
    gate = HostOperationGate()
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    runner = RepositoryAdditionRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
        host_operation_gate=gate,
    )
    with pytest.raises(ValueError, match="timeout_ms"):
        runner.shutdown(timeout_ms=True)  # type: ignore[arg-type]

    results: list[tuple[bool, str]] = []
    runner.finished.connect(lambda ok, msg: results.append((ok, msg)))
    config = DownloadedRepositoryConfiguration(
        source_url="https://packages.example.test/a.repo",
        destination_filename="dendro-packages.example.test-0123456789abcdef.repo",
        payload=_valid_repo_bytes("slow-repo"),
    )
    runner._finished = False
    runner._phase = "downloading"
    runner._on_configuration_downloaded(config)
    assert runner._phase == "authorizing"
    assert gate.active is not None

    assert runner.shutdown(timeout_ms=2000) is True
    assert _spin_until(qcore_app, lambda: not runner.is_running)
    assert gate.active is None
    assert results and results[0][0] is False and "cancelled" in results[0][1].lower()

    # Restart after shutdown raises instead of stranding is_running=True
    with pytest.raises(Dnf5DaemonValidationError, match="shut down"):
        runner.add_from_url("https://packages.example.test/a.repo")
    assert runner.is_running is False


def test_addition_runner_shutdown_during_download_clears_running_state(
    qcore_app: QCoreApplication, tmp_path: Path
) -> None:
    helper = _write_exec_script(
        tmp_path / "dendro-repo-helper", "import sys; sys.exit(0)\n"
    )
    runner = RepositoryAdditionRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
    )
    runner._finished = False
    runner._phase = "downloading"
    runner._cancellation = threading.Event()
    assert runner.shutdown(timeout_ms=500) is True
    assert runner.is_running is False


@pytest.mark.parametrize(
    ("exit_code", "expected_ok", "expected_substr"),
    [
        (0, True, ""),
        (1, False, "boom from helper"),
        (126, False, "cancelled"),
        (127, False, "not granted"),
    ],
)
def test_mark_runner_real_qprocess_protocol_and_gate_release(
    qcore_app: QCoreApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    exit_code: int,
    expected_ok: bool,
    expected_substr: str,
) -> None:
    script = _write_exec_script(
        tmp_path / f"mark-{exit_code}",
        "import sys\n"
        f"if {exit_code} == 0:\n"
        "    print('Marked 1 package(s) as \\'user\\'.')\n"
        f"elif {exit_code} == 1:\n"
        "    print('boom from helper', file=sys.stderr)\n"
        f"sys.exit({exit_code})\n",
    )
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    gate = HostOperationGate()
    runner = MarkRunner(
        helper_path=str(script),
        environment_detector=HostEnvironment.traditional,
        host_operation_gate=gate,
    )
    results: list[tuple[bool, str]] = []
    runner.finished.connect(lambda ok, msg: results.append((ok, msg)))
    runner.mark_packages("user", ["bash"])
    assert _spin_until(qcore_app, lambda: len(results) == 1)
    assert runner.is_running is False
    assert gate.active is None
    assert results[0][0] is expected_ok
    if expected_substr:
        assert expected_substr in results[0][1].lower()
    # Transient state cleared in _finish
    assert runner._cancel_requested is False
    assert runner._process_failure_detail is None
    assert runner._last_error_output == ""
    assert runner._pending_reason == ""
    assert runner._pending_count == 0


def test_mark_runner_busy_call_does_not_clobber_pending_metadata(
    qcore_app: QCoreApplication, tmp_path: Path
) -> None:
    helper = _write_exec_script(tmp_path / "mark", "import sys; sys.exit(0)\n")
    runner = MarkRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
    )
    runner._process = QProcess(runner)
    runner._finished = False
    runner._pending_reason = "user"
    runner._pending_count = 3

    with pytest.raises(Dnf5DaemonValidationError, match="active install-reason"):
        runner.mark_packages("weak", ["vim"])
    assert runner._pending_reason == "user"
    assert runner._pending_count == 3

    # Timedout error does not taint subsequent exit 0
    results: list[tuple[bool, str]] = []
    runner.finished.connect(lambda ok, msg: results.append((ok, msg)))
    runner._on_process_error(QProcess.ProcessError.Timedout)
    assert runner._process_failure_detail is None
    runner._cancel_requested = True
    runner._on_process_finished(0, QProcess.ExitStatus.NormalExit)
    assert results == [(True, "Marked 3 package(s) as 'user'.")]

    with pytest.raises(ValueError, match="timeout_ms"):
        runner.shutdown(timeout_ms=False)  # type: ignore[arg-type]


def test_versionlock_runner_formats_flag_equals_args_and_handles_timeout_and_cancel(
    qcore_app: QCoreApplication, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captured_args: list[str] = []
    out_file = tmp_path / "argv.txt"
    helper = _write_exec_script(
        tmp_path / "vl-helper",
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(out_file)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        "sys.exit(0)\n",
    )
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    gate = HostOperationGate()
    runner = VersionlockRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
        host_operation_gate=gate,
    )
    results: list[tuple[bool, str]] = []
    runner.finished.connect(lambda ok, msg: results.append((ok, msg)))
    runner.add_lock("bash", "0:5.2-1", arch="x86_64", comment="--help")
    assert _spin_until(qcore_app, lambda: len(results) == 1)
    assert results == [(True, "Updated '/etc/dnf/versionlock.toml'.")]
    assert gate.active is None

    import json

    captured_args = json.loads(out_file.read_text(encoding="utf-8"))
    assert captured_args == [
        "add",
        "--arch=x86_64",
        "--comment=--help",
        "--",
        "bash",
        "0:5.2-1",
    ]

    # Cancel + crash reports cancelled, and Timedout is ignored on next run
    results.clear()
    runner._process = QProcess(runner)
    runner._finished = False
    runner._cancel_requested = True
    runner._on_process_finished(143, QProcess.ExitStatus.CrashExit)
    assert results == [(False, "Versionlock update was cancelled.")]
    assert runner._cancel_requested is False

    with pytest.raises(ValueError, match="timeout_ms"):
        runner.shutdown(timeout_ms=True)  # type: ignore[arg-type]


def test_deletion_runner_real_qprocess_and_cancel_handling(
    qcore_app: QCoreApplication, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    helper = _write_exec_script(
        tmp_path / "repo-helper",
        "import signal, sys, time\n"
        "signal.signal(signal.SIGTERM, lambda s, _f: sys.exit(143))\n"
        "print('ready', flush=True)\n"
        "time.sleep(5)\n",
    )
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    gate = HostOperationGate()
    runner = RepositoryDeletionRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
        host_operation_gate=gate,
    )
    with pytest.raises(ValueError, match="timeout_ms"):
        runner.shutdown(timeout_ms=False)  # type: ignore[arg-type]

    logs: list[str] = []
    results: list[tuple[bool, str]] = []
    runner.log_received.connect(logs.append)
    runner.finished.connect(lambda ok, msg: results.append((ok, msg)))
    runner.delete("/etc/yum.repos.d/example.repo")
    assert _spin_until(qcore_app, lambda: any("ready" in line for line in logs))
    runner.shutdown(timeout_ms=2000)
    assert _spin_until(qcore_app, lambda: len(results) == 1)
    assert results == [(False, "Repository-file deletion was cancelled.")]
    assert gate.active is None

    # FailedToStart emits terminal error and releases gate
    missing_pkexec_runner = RepositoryDeletionRunner(
        helper_path=str(helper),
        environment_detector=HostEnvironment.traditional,
        host_operation_gate=gate,
    )
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        repository_deletion, "DEFAULT_PKEXEC_PATH", str(tmp_path / "no-such-pkexec")
    )
    fail_results: list[tuple[bool, str]] = []
    missing_pkexec_runner.finished.connect(
        lambda ok, msg: fail_results.append((ok, msg))
    )
    missing_pkexec_runner.delete("/etc/yum.repos.d/example.repo")
    assert _spin_until(qcore_app, lambda: len(fail_results) == 1)
    assert fail_results[0][0] is False
    assert gate.active is None

    # Exit descriptions remain clean
    assert "cancelled" in describe_mark_helper_exit(126).lower()
    assert "not granted" in describe_versionlock_helper_exit(127).lower()


def test_real_qprocess_versionlock_end_to_end_helper_invocation(
    qcore_app: QCoreApplication, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Confirm VersionlockRunner argv passes through real dendro-versionlock-helper argparse."""
    helper_mod = _load_versionlock_helper()
    dnf_dir = tmp_path / "dnf"
    dnf_dir.mkdir(mode=0o755)
    real_fstat = os.fstat
    monkeypatch.setattr(helper_mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper_mod, "_immutable_host_rejection_reason", lambda: None)
    monkeypatch.setattr(helper_mod, "_TARGET_DIRECTORY", str(dnf_dir))
    monkeypatch.setattr(helper_mod.os, "fchown", lambda *_a: None)
    monkeypatch.setattr(
        helper_mod.os,
        "fstat",
        lambda fd: SimpleNamespace(
            st_mode=real_fstat(fd).st_mode, st_uid=0, st_size=real_fstat(fd).st_size
        ),
    )

    launched: list[list[str]] = []
    dummy = _write_exec_script(tmp_path / "dummy", "import sys; sys.exit(0)\n")
    runner = VersionlockRunner(
        helper_path=str(dummy), environment_detector=HostEnvironment.traditional
    )
    monkeypatch.setattr(
        runner, "_launch", lambda args, **_kw: launched.append(list(args))
    )
    runner.add_lock("bash", "0:5.2-1", comment="- pinned")
    runner.exclude_version("kernel", "0:6.11-1", arch="x86_64", comment="--version")
    runner.delete_rule("bash", index=0)
    assert len(launched) == 3
    for argv in launched:
        assert helper_mod.main(argv) == 0
    doc = tomllib.loads((dnf_dir / "versionlock.toml").read_text(encoding="utf-8"))
    assert len(doc["packages"]) == 1
    assert doc["packages"][0]["comment"] == "--version"
    assert MAX_REPOSITORY_CONFIGURATION_BYTES == 256 * 1024
