"""UI regression coverage for the Flatpak dialog (listing and scope)."""

from __future__ import annotations

import pytest
from PyQt6.QtCore import Qt, QThreadPool
from PyQt6.QtWidgets import QAbstractItemView

from dendro.core.flatpak_inventory import FlatpakEntry, FlatpakInventory
from dendro.ui import flatpak_dialog as fd
from dendro.ui.flatpak_dialog import (
    FlatpakInventoryDialog,
    start_flatpak_refresh,
)


def _entry(
    kind: str = "app",
    size: int | None = 312345678,
    size_text: str = "312.3 MB",
    **overrides,
) -> FlatpakEntry:
    values = {
        "kind": kind,
        "name": "Firefox",
        "application_id": "org.mozilla.firefox",
        "version": "141.0",
        "branch": "stable",
        "arch": "x86_64",
        "origin": "flathub",
        "installation": "system",
        "ref": f"{kind}/org.mozilla.firefox/x86_64/stable",
        "installed_size_text": size_text,
        "installed_size_bytes": size,
        "runtime": "",
    }
    values.update(overrides)
    return FlatpakEntry(**values)


def _inventory(*entries: FlatpakEntry) -> FlatpakInventory:
    return FlatpakInventory(entries=tuple(entries))


def test_size_is_shown_exactly_as_flatpak_printed_it(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_loading()

    dialog.show_inventory_if_current(
        serial, _inventory(_entry(size_text="1.0\u00a0kB", size=1000))
    )

    assert _text(dialog, 0, fd._SIZE_COLUMN) == "1.0\u00a0kB"


def test_table_is_not_editable_and_scope_is_marked_separate_from_rpm(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)

    assert dialog.table.editTriggers() == QAbstractItemView.EditTrigger.NoEditTriggers
    assert "not part of RPM categories" in fd.SCOPE_NOTICE
    assert "clean unused runtimes" in fd.SCOPE_NOTICE
    assert "per-user app permissions" in fd.SCOPE_NOTICE


def test_rows_render_with_kind_and_numeric_size_sort(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_loading()

    accepted = dialog.show_inventory_if_current(
        serial,
        _inventory(
            _entry("app", size=312345678),
            _entry(
                "runtime",
                size=2_000_000,
                size_text="2.0 MB",
                name="Freedesktop Platform",
                application_id="org.freedesktop.Platform",
                ref="runtime/org.freedesktop.Platform/x86_64/24.08",
            ),
        ),
    )

    assert accepted is True
    assert dialog.table.rowCount() == 2
    kinds = {_text(dialog, row, 2): _text(dialog, row, 0) for row in range(2)}
    assert kinds == {
        "org.mozilla.firefox": "App",
        "org.freedesktop.Platform": "Runtime",
    }
    # No placeholder plurals: real singular/plural wording.
    assert dialog.status_label.text() == "1 app, 1 runtime installed."
    assert dialog.refresh_btn.isEnabled()

    dialog.table.sortItems(fd._SIZE_COLUMN, Qt.SortOrder.AscendingOrder)
    assert _text(dialog, 0, fd._SIZE_COLUMN) == "2.0 MB"
    assert _text(dialog, 1, fd._SIZE_COLUMN) == "312.3 MB"


def _text(dialog: FlatpakInventoryDialog, row: int, column: int) -> str:
    item = dialog.table.item(row, column)
    assert item is not None
    return item.text()


def test_empty_inventory_is_explained_not_blank(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_loading()

    dialog.show_inventory_if_current(serial, _inventory())

    assert dialog.table.rowCount() == 0
    assert dialog.status_label.text() == "No Flatpak apps or runtimes are installed."


def test_stale_inventory_is_ignored_after_a_newer_refresh(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    old_serial = dialog.begin_loading()
    new_serial = dialog.begin_loading()

    assert dialog.show_inventory_if_current(old_serial, _inventory(_entry())) is False
    assert dialog.table.rowCount() == 0
    assert dialog.refresh_btn.isEnabled() is False  # still waiting on the newer refresh

    assert dialog.show_inventory_if_current(new_serial, _inventory()) is True
    assert dialog.refresh_btn.isEnabled() is True


def test_stale_error_is_ignored_after_a_newer_refresh(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    old_serial = dialog.begin_loading()
    dialog.begin_loading()

    assert dialog.show_error_if_current(old_serial, "old failure") is False
    assert "old failure" not in dialog.status_label.text()


def test_current_error_is_shown_with_full_tooltip(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_loading()

    dialog.show_error_if_current(
        serial, "Flatpak is not installed at /usr/bin/flatpak."
    )

    assert dialog.status_label.text() == "Flatpak is not installed at /usr/bin/flatpak."
    assert dialog.status_label.toolTip() == dialog.status_label.text()
    assert dialog.refresh_btn.isEnabled()


def test_refresh_error_clears_stale_inventory_and_masks(qtbot, monkeypatch) -> None:
    from dendro.core.flatpak_advanced import FlatpakMaskEntry

    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    monkeypatch.setattr(dialog, "_start_masks_refresh", lambda: None)
    serial = dialog.begin_loading()
    dialog.show_inventory_if_current(serial, _inventory(_entry()))
    dialog._masks = (FlatpakMaskEntry("org.mozilla.firefox", "system"),)
    assert dialog._entries
    assert dialog.update_all_btn.isEnabled()
    assert dialog.clean_unused_btn.isEnabled()

    failed_serial = dialog.begin_loading()
    dialog.show_error_if_current(failed_serial, "Flatpak broke")

    assert dialog._entries == ()
    assert dialog._masks == ()
    assert dialog.table.rowCount() == 0
    assert not dialog.update_all_btn.isEnabled()
    assert not dialog.clean_unused_btn.isEnabled()


class _RecordingPool:
    def __init__(self):
        self.started: list[object] = []

    def start(self, worker) -> None:
        self.started.append(worker)


class _BrokenPool:
    def start(self, worker) -> None:
        raise RuntimeError("pool is shutting down")


def test_refresh_hands_one_serialized_worker_to_the_pool(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    pool = _RecordingPool()

    start_flatpak_refresh(dialog, pool)  # type: ignore[arg-type]

    (worker,) = pool.started
    assert worker.request_serial == 1
    assert dialog.refresh_btn.isEnabled() is False


def test_refresh_surfaces_a_failure_to_start_the_worker(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)

    start_flatpak_refresh(dialog, _BrokenPool())  # type: ignore[arg-type]

    assert "Could not start Flatpak loading: RuntimeError" in dialog.status_label.text()
    assert dialog.refresh_btn.isEnabled()


def test_real_worker_result_reaches_dialog_through_the_pool(qtbot, monkeypatch) -> None:
    """End to end on the real pool: fake loader, real signal delivery to UI-thread slots."""
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    inventory = _inventory(_entry())
    monkeypatch.setattr(
        fd, "FlatpakInventoryWorker", _worker_with_loader(lambda: inventory)
    )

    start_flatpak_refresh(dialog, QThreadPool.globalInstance())

    qtbot.waitUntil(lambda: dialog.table.rowCount() == 1, timeout=5000)
    assert _text(dialog, 0, 2) == "org.mozilla.firefox"


def _worker_with_loader(loader):
    from dendro.core.flatpak_inventory import FlatpakInventoryWorker

    def factory(request_serial: int):
        return FlatpakInventoryWorker(request_serial, loader=loader)

    return factory


def test_header_button_emits_flatpak_request_and_is_labelled_separately(qtbot) -> None:
    from dendro.ui.header import HeaderBar

    header = HeaderBar()
    qtbot.addWidget(header)
    requests: list[bool] = []
    header.flatpak_clicked.connect(lambda: requests.append(True))

    header.flatpak_action.trigger()

    assert requests == [True]
    assert header.flatpak_action in header.packages_menu.actions()
    assert header.flatpak_action.text() == "Flatpak Apps…"
    assert "separate from RPM packages" in header.flatpak_action.toolTip()
    assert "read-only" not in header.flatpak_action.toolTip()


def test_main_window_opens_flatpak_dialog_with_one_refresh(monkeypatch) -> None:
    from types import SimpleNamespace

    from dendro.ui import main_window as main_window_module
    from dendro.ui.main_window import MainWindow

    created: list[object] = []
    refreshes: list[tuple[object, object]] = []
    executed: list[object] = []

    class _FakeDialog:
        def __init__(self, parent):
            self.parent_widget = parent
            self.scheduled_for_deletion = False
            created.append(self)

        def exec(self) -> int:
            executed.append(self)
            return 0

        def deleteLater(self) -> None:
            self.scheduled_for_deletion = True

    monkeypatch.setattr(main_window_module, "FlatpakInventoryDialog", _FakeDialog)
    monkeypatch.setattr(
        main_window_module,
        "start_flatpak_refresh",
        lambda dialog, pool: refreshes.append((dialog, pool)),
    )
    fake_window = SimpleNamespace(thread_pool=object())

    MainWindow._open_flatpak_dialog(fake_window)

    (dialog,) = created
    assert refreshes == [(dialog, fake_window.thread_pool)]
    assert executed == [dialog]
    assert dialog.scheduled_for_deletion is True  # no hidden window left behind


def _select_row_for(dialog: FlatpakInventoryDialog, entry: FlatpakEntry) -> None:
    serial = dialog.begin_loading()
    dialog.show_inventory_if_current(serial, _inventory(entry))
    dialog.table.selectRow(0)


def test_selected_runtime_explains_why_it_cannot_be_changed(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    runtime = _entry(
        kind="runtime",
        name="GNOME Platform",
        application_id="org.gnome.Platform",
        installation="user",
        ref="runtime/org.gnome.Platform/x86_64/47",
    )
    _select_row_for(dialog, runtime)

    assert not dialog.update_btn.isEnabled()
    assert not dialog.uninstall_btn.isEnabled()
    assert not dialog.hint_label.isHidden()
    assert "shared by several apps" in dialog.hint_label.text()
    assert "flatpak update" in dialog.hint_label.text()
    assert "flatpak uninstall --unused" in dialog.hint_label.text()
    assert dialog.update_btn.toolTip() == fd.RUNTIME_REASON
    assert dialog.uninstall_btn.toolTip() == fd.RUNTIME_REASON


def test_selected_user_app_hides_hint_and_keeps_normal_tooltips(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    _select_row_for(dialog, _entry(installation="user"))

    assert dialog.update_btn.isEnabled()
    assert dialog.uninstall_btn.isEnabled()
    assert dialog.hint_label.isHidden()
    assert dialog.hint_label.text() == ""
    assert dialog.update_btn.toolTip() == fd._UPDATE_TIP
    assert dialog.uninstall_btn.toolTip() == fd._UNINSTALL_TIP


def test_unknown_installation_app_gets_a_scope_reason_not_a_runtime_one(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    _select_row_for(dialog, _entry(installation="custom-named"))

    assert not dialog.update_btn.isEnabled()
    assert dialog.hint_label.text() == fd.UNSUPPORTED_REASON


def test_hint_does_not_hide_the_last_action_result(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    dialog._last_result = "Updated Firefox."
    _select_row_for(dialog, _entry(kind="runtime", installation="user"))

    assert dialog._last_result == "Updated Firefox."
    assert dialog.status_label.text() != fd.RUNTIME_REASON


def test_unavailable_reason_is_empty_when_nothing_is_selected() -> None:
    assert fd.unavailable_reason(None) == ""


# ----------------------------------------------------------------------
# Removing an app's unused runtime together with the app
# ----------------------------------------------------------------------
_PLATFORM_REF = "org.gnome.Platform/x86_64/47"


def _select_app_by_id(dialog: FlatpakInventoryDialog, application_id: str) -> None:
    for row in range(dialog.table.rowCount()):
        if dialog.table.item(row, fd._APP_ID_COLUMN).text() == application_id:
            dialog.table.selectRow(row)
            return
    raise AssertionError(f"{application_id} is not in the table")


def _platform_runtime(installation: str = "user") -> FlatpakEntry:
    return _entry(
        kind="runtime",
        name="GNOME Platform",
        application_id="org.gnome.Platform",
        branch="47",
        installation=installation,
        ref="runtime/org.gnome.Platform/x86_64/47",
        runtime="",
    )


def test_confirmation_offers_runtime_removal_unticked_only_when_given(qtbot) -> None:
    from dendro.ui.flatpak_dialog import _UninstallConfirmDialog

    app = _entry(installation="user", runtime=_PLATFORM_REF)
    with_runtime = _UninstallConfirmDialog(app, _platform_runtime(), None)
    qtbot.addWidget(with_runtime)
    assert with_runtime.runtime_box is not None
    assert not with_runtime.runtime_box.isChecked()
    assert "org.gnome.Platform 47" in with_runtime.runtime_box.text()
    assert with_runtime.choice() == fd.UninstallChoice(
        delete_data=False, remove_runtime=False
    )

    without = _UninstallConfirmDialog(app, None, None)
    qtbot.addWidget(without)
    assert without.runtime_box is None
    assert without.choice().remove_runtime is False


def test_confirmation_choice_reports_both_boxes(qtbot) -> None:
    from dendro.ui.flatpak_dialog import _UninstallConfirmDialog

    dialog = _UninstallConfirmDialog(
        _entry(installation="user"), _platform_runtime(), None
    )
    qtbot.addWidget(dialog)
    dialog.delete_box.setChecked(True)
    dialog.runtime_box.setChecked(True)

    assert dialog.choice() == fd.UninstallChoice(delete_data=True, remove_runtime=True)


def test_system_runtime_confirmation_says_everyone_and_password(qtbot) -> None:
    from dendro.ui.flatpak_dialog import _UninstallConfirmDialog

    dialog = _UninstallConfirmDialog(
        _entry(installation="system", runtime=_PLATFORM_REF),
        _platform_runtime(installation="system"),
        None,
    )
    qtbot.addWidget(dialog)
    text = dialog.findChildren(fd.QLabel)
    joined = " ".join(label.text() for label in text)

    assert "for everyone on this computer" in joined
    assert "administrator password" in joined


def test_uninstall_click_offers_only_the_runtime_the_app_leaves_unused(
    qtbot, monkeypatch
) -> None:
    app = _entry(installation="user", runtime=_PLATFORM_REF)
    platform = _platform_runtime()
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_loading()
    dialog.show_inventory_if_current(serial, _inventory(app, platform))
    _select_app_by_id(dialog, "org.mozilla.firefox")
    seen: dict = {}

    def fake_confirm(entry, parent, runtime=None):
        seen["runtime"] = runtime
        return fd.UninstallChoice(delete_data=False, remove_runtime=True)

    started: list[dict] = []
    monkeypatch.setattr(fd, "confirm_uninstall", fake_confirm)
    monkeypatch.setattr(
        fd,
        "start_flatpak_uninstall",
        lambda *a, delete_data, runtime=None: started.append(
            {"delete_data": delete_data, "runtime": runtime}
        ),
    )

    dialog._on_uninstall_clicked()

    assert seen["runtime"] == platform
    assert started == [{"delete_data": False, "runtime": platform}]


def test_uninstall_click_offers_no_runtime_when_another_app_shares_it(
    qtbot, monkeypatch
) -> None:
    app = _entry(installation="user", runtime=_PLATFORM_REF)
    other = _entry(
        application_id="org.gimp.GIMP",
        installation="user",
        runtime=_PLATFORM_REF,
        ref="app/org.gimp.GIMP/x86_64/stable",
    )
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    serial = dialog.begin_loading()
    dialog.show_inventory_if_current(
        serial, _inventory(app, other, _platform_runtime())
    )
    _select_app_by_id(dialog, "org.mozilla.firefox")
    seen: dict = {}
    monkeypatch.setattr(
        fd,
        "confirm_uninstall",
        lambda entry, parent, runtime=None: seen.setdefault("runtime", runtime),
    )

    dialog._on_uninstall_clicked()

    assert seen["runtime"] is None


class _SyncPool:
    """Runs a worker on the calling thread so the test sees its single result."""

    def __init__(self) -> None:
        self.started: list = []

    def start(self, worker) -> None:
        self.started.append(worker)
        worker.run()


def test_combined_uninstall_reports_app_and_runtime_through_the_dialog(
    qtbot, monkeypatch
) -> None:
    from dendro.core import flatpak_runtime_removal as rr

    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    app = _entry(installation="user", runtime=_PLATFORM_REF)
    _select_row_for(dialog, app)
    monkeypatch.setattr(fd, "start_flatpak_refresh", lambda *a, **k: None)
    monkeypatch.setattr(
        fd, "run_flatpak_uninstall", lambda *a, **k: "Uninstalled Firefox."
    )
    monkeypatch.setattr(
        rr,
        "run_flatpak_runtime_removal",
        lambda runtime, **k: "Removed the unused runtime org.gnome.Platform 47.",
    )
    pool = _SyncPool()

    fd.start_flatpak_uninstall(
        dialog, pool, app, delete_data=False, runtime=_platform_runtime()
    )

    assert len(pool.started) == 1
    assert dialog._last_result == (
        "Uninstalled Firefox. Removed the unused runtime org.gnome.Platform 47."
    )


def test_combined_uninstall_keeps_runtime_when_app_removal_fails(
    qtbot, monkeypatch
) -> None:
    from dendro.core import flatpak_runtime_removal as rr
    from dendro.core.flatpak_uninstall import FlatpakUninstallError

    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)
    app = _entry(installation="user", runtime=_PLATFORM_REF)
    _select_row_for(dialog, app)
    monkeypatch.setattr(fd, "start_flatpak_refresh", lambda *a, **k: None)

    def failing_uninstall(*a, **k):
        raise FlatpakUninstallError("Flatpak could not uninstall Firefox.")

    removed: list = []
    monkeypatch.setattr(fd, "run_flatpak_uninstall", failing_uninstall)
    monkeypatch.setattr(
        rr, "run_flatpak_runtime_removal", lambda runtime, **k: removed.append(runtime)
    )
    pool = _SyncPool()

    fd.start_flatpak_uninstall(
        dialog, pool, app, delete_data=False, runtime=_platform_runtime()
    )

    assert removed == []
    assert "could not uninstall Firefox" in dialog.status_label.text()


@pytest.mark.parametrize(
    ("count", "noun", "expected"),
    [
        (0, "app", "0 apps"),
        (1, "app", "1 app"),
        (2, "app", "2 apps"),
        (0, "runtime", "0 runtimes"),
        (1, "runtime", "1 runtime"),
        (12, "runtime", "12 runtimes"),
    ],
)
def test_inventory_counts_read_as_plain_words(count, noun, expected) -> None:
    """The status line must not show a placeholder plural such as ``app(s)``."""
    assert fd._count_label(count, noun) == expected


@pytest.mark.parametrize(
    ("locale", "count", "noun", "expected"),
    [
        ("de", 0, "app", "0 Anwendungen"),
        ("de", 1, "app", "1 Anwendung"),
        ("de", 2, "runtime", "2 Laufzeitumgebungen"),
        ("ru", 1, "app", "1 приложение"),
        ("ru", 2, "app", "2 приложения"),
        ("ru", 5, "app", "5 приложений"),
        ("ru", 21, "runtime", "21 среда выполнения"),
    ],
)
def test_inventory_counts_follow_cldr_plurals_per_locale(
    locale: str, count: int, noun: str, expected: str
) -> None:
    from dendro.core.i18n import active_locale, set_active_locale

    previous = active_locale()
    try:
        set_active_locale(locale)
        assert fd._count_label(count, noun) == expected
    finally:
        set_active_locale(previous)


def test_flatpak_workspace_tables_elide_instead_of_wrapping(qtbot) -> None:
    dialog = FlatpakInventoryDialog()
    qtbot.addWidget(dialog)

    assert dialog.table.wordWrap() is False
    header = dialog.table.horizontalHeader()
    assert header is not None
    assert header.stretchLastSection() is False

    remotes_header = dialog.remotes_widget.remotes_table.horizontalHeader()
    apps_header = dialog.remotes_widget.apps_table.horizontalHeader()
    assert dialog.remotes_widget.remotes_table.wordWrap() is False
    assert dialog.remotes_widget.apps_table.wordWrap() is False
    assert remotes_header is not None and remotes_header.stretchLastSection() is False
    assert apps_header is not None and apps_header.stretchLastSection() is False


def test_unused_runtimes_preview_does_not_dump_surplus_into_size(qtbot) -> None:
    from dendro.core.flatpak_maintenance import UnusedRuntimesPreview

    preview = UnusedRuntimesPreview(entries=(_entry(kind="runtime"),))
    dialog = fd._UnusedRuntimesDialog(preview, None)
    qtbot.addWidget(dialog)
    dialog.show()

    header = dialog.table.horizontalHeader()
    assert dialog.table.wordWrap() is False
    assert header is not None
    assert header.stretchLastSection() is False
    size_width = dialog.table.columnWidth(4)
    name_width = dialog.table.columnWidth(0)
    app_id_width = dialog.table.columnWidth(1)
    assert app_id_width >= size_width
    assert name_width > 0
