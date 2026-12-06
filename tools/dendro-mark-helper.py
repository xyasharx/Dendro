#!/usr/bin/env python3
"""Constrained Polkit helper for changing DNF5 package install reasons via libdnf5.

This helper is installed at ``/usr/libexec/dendro-mark-helper`` and invoked via
``pkexec`` under the ``org.dendro.mark-helper`` Polkit policy. It performs only
local system-state reason updates (``user``, ``dependency``, ``weak``) using
Fedora's official ``libdnf5`` Python API with the ``@System`` repository only:
- No ``dnf`` / ``dnf5`` CLI subprocesses or shell execution.
- No network I/O or remote repository loading.
- No raw editing of ``/usr/lib/sysimage/libdnf5/`` internal state files.
- Refuses on immutable / OSTree / composefs / read-only ``/usr`` hosts.
"""

from __future__ import annotations

import importlib
import os
import re
import signal
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

VALID_REASONS: Final[frozenset[str]] = frozenset({"user", "dependency", "weak"})
MAX_SPECS_PER_CALL: Final[int] = 64
PKG_SPEC_RE: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._+:~-]{0,255}$"
)


class MarkHelperError(RuntimeError):
    """Raised on validation, privilege, immutable-host, or libdnf5 failure."""


def validate_reason(reason: str) -> str:
    clean = str(reason or "").strip().lower()
    if clean not in VALID_REASONS:
        raise MarkHelperError(
            f"Unsupported install reason {reason!r}; expected one of: user, dependency, weak."
        )
    return clean


def validate_package_spec(spec: str) -> str:
    clean = str(spec or "").strip()
    if not clean:
        raise MarkHelperError("Package specification cannot be empty.")
    if clean.startswith("-"):
        raise MarkHelperError("Package specification cannot start with '-'.")
    if any(ch in clean for ch in ("*", "?", "[", "]", "/", "\\")):
        raise MarkHelperError(
            f"Wildcards and path separators are not permitted in {clean!r}."
        )
    if any(ch.isspace() or ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in clean):
        raise MarkHelperError(
            "Package specification cannot contain whitespace or control characters."
        )
    if not PKG_SPEC_RE.fullmatch(clean):
        raise MarkHelperError(f"Invalid RPM package specification: {clean!r}.")
    return clean


def validate_specs(specs: Sequence[str]) -> tuple[str, ...]:
    if not specs:
        raise MarkHelperError("At least one package specification is required.")
    if len(specs) > MAX_SPECS_PER_CALL:
        raise MarkHelperError(
            f"Too many packages ({len(specs)}); maximum per invocation is {MAX_SPECS_PER_CALL}."
        )
    deduped: list[str] = []
    seen: set[str] = set()
    for raw in specs:
        clean = validate_package_spec(raw)
        if clean not in seen:
            seen.add(clean)
            deduped.append(clean)
    return tuple(deduped)


def _immutable_host_rejection_reason() -> str:
    if Path("/run/ostree-booted").exists():
        return (
            "Changing DNF install reasons is disabled on OSTree/Atomic systems "
            "(image-based package state is managed by rpm-ostree/bootc)."
        )
    if Path("/run/bootc").exists():
        return "Changing DNF install reasons is disabled on bootc/composefs hosts."
    try:
        st_vfs = os.statvfs("/usr")
    except OSError:
        return ""
    if bool(st_vfs.f_flag & getattr(os, "ST_RDONLY", 1)):
        return (
            "Changing DNF install reasons is disabled when /usr is mounted read-only."
        )
    return ""


def apply_libdnf5_mark(
    reason: str,
    specs: tuple[str, ...],
    *,
    libdnf5_module: Any = None,
) -> str:
    """Apply ``reason`` to ``specs`` in-process via ``libdnf5.base.Goal``."""
    try:
        libdnf5 = libdnf5_module or importlib.import_module("libdnf5")
    except ImportError as error:
        raise MarkHelperError(
            "python3-libdnf5 is not installed on this system; install python3-libdnf5 to mark packages."
        ) from error

    reason_map = {
        "user": libdnf5.transaction.TransactionItemReason_USER,
        "dependency": libdnf5.transaction.TransactionItemReason_DEPENDENCY,
        "weak": libdnf5.transaction.TransactionItemReason_WEAK_DEPENDENCY,
    }
    target_reason = reason_map[reason]

    base = libdnf5.base.Base()
    base.load_config()
    base.setup()

    lock_ok = base.lock_system_repo(
        libdnf5.utils.LockAccess_WRITE,
        libdnf5.utils.LockBlocking_BLOCKING,
    )
    if not lock_ok:
        raise MarkHelperError(
            "Could not acquire write lock on the DNF5 system repository."
        )

    repo_sack = base.get_repo_sack()
    repo_sack.create_repos_from_system_configuration()
    # Load local @System installed state only — zero remote repo downloads.
    repo_sack.load_repos(libdnf5.repo.Repo.Type_SYSTEM)

    goal = libdnf5.base.Goal(base)
    for spec in specs:
        goal.add_rpm_reason_change(spec, target_reason)

    transaction = goal.resolve()
    problems = transaction.get_problems()
    if problems != libdnf5.base.GoalProblem_NO_PROBLEM:
        logs = []
        get_logs = getattr(transaction, "get_resolve_logs_as_strings", None)
        if callable(get_logs):
            logs = [str(line) for line in get_logs() if str(line).strip()]
        detail = "; ".join(logs) if logs else "Could not resolve install-reason change."
        raise MarkHelperError(detail)

    tx_pkgs = transaction.get_transaction_packages()
    if not tx_pkgs:
        return f"Install reason already matches '{reason}' for all selected package(s)."

    set_desc = getattr(transaction, "set_description", None)
    if callable(set_desc):
        set_desc(f"dendro-mark-helper mark {reason}")

    run_result = transaction.run()
    success_code = libdnf5.transaction.Transaction.TransactionRunResult_SUCCESS
    if run_result != success_code:
        tx_problems = []
        get_tx_problems = getattr(transaction, "get_transaction_problems", None)
        if callable(get_tx_problems):
            tx_problems = [str(p) for p in get_tx_problems() if str(p).strip()]
        detail = (
            "; ".join(tx_problems)
            if tx_problems
            else f"libdnf5 transaction failed with status {run_result}."
        )
        raise MarkHelperError(detail)

    count = len(tx_pkgs)
    return f"Marked {count} package(s) as '{reason}'."


def run_helper(
    argv: Sequence[str],
    *,
    euid_getter: Callable[[], int] = os.geteuid,
    immutable_check: Callable[[], str] = _immutable_host_rejection_reason,
    executor: Callable[[str, tuple[str, ...]], str] = apply_libdnf5_mark,
) -> str:
    """Validate CLI arguments and execute the constrained mark operation."""
    if len(argv) < 3 or argv[0] != "mark":
        raise MarkHelperError(
            "Usage: dendro-mark-helper mark <user|dependency|weak> <package-spec>..."
        )
    if euid_getter() != 0:
        raise MarkHelperError(
            "dendro-mark-helper must run with root privileges via Polkit."
        )
    immutable_reason = immutable_check()
    if immutable_reason:
        raise MarkHelperError(immutable_reason)

    reason = validate_reason(argv[1])
    specs = validate_specs(argv[2:])
    return executor(reason, specs)


def main(argv: Sequence[str] | None = None) -> int:
    def _handle_signal(signum: int, _frame: object) -> None:
        raise MarkHelperError(f"Aborted on signal {signum}.")

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    args = list(sys.argv[1:] if argv is None else argv)
    try:
        message = run_helper(args)
    except MarkHelperError as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception as error:  # pragma: no cover - defensive boundary
        print(
            f"Unexpected libdnf5 mark failure: {type(error).__name__}: {error}",
            file=sys.stderr,
        )
        return 1
    print(message, file=sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
