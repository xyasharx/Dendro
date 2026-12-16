"""Ask the user whether to trust one repository OpenPGP signing key.

``dnf5daemon`` blocks the call that loads repository metadata until its client
answers ``Repo.confirm_key_with_options``, so this dialog is shown from the
signal handler on the GUI thread while the resolve waits on a worker.  Trusting
a key is what makes every package a third-party repository ships installable, so
the default button is the safe one and the identifying details are shown rather
than a bare "yes/no".
"""

from __future__ import annotations

from PyQt6.QtCore import QEvent, QSettings, Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from dendro.core.dnf5daemon import AUTOMATIC_KEY_IMPORT_PREFERENCE, RepositoryKeyPrompt
from dendro.core.i18n import tr
from dendro.core.settings import get_app_settings
from dendro.ui.design_tokens import CARD_MARGINS, DIALOG_MARGINS, SPACE_MD, SPACE_SM
from dendro.ui.fonts import apply_labelled_fonts


def _format_fingerprint(value: str) -> str:
    """Group a fingerprint into uppercase four-character blocks.

    Keys are published in blocks; an unbroken 40-character run is where people
    stop being able to compare one character at a time.
    """
    compact = "".join(character for character in value if character.isalnum())
    if not compact:
        return ""
    blocks = [compact[index : index + 4] for index in range(0, len(compact), 4)]
    return " ".join(blocks).upper()


class RepositoryKeyImportDialog(QDialog):
    """One modal decision about trusting a repository's signing key."""

    def __init__(
        self, prompt: RepositoryKeyPrompt, parent: QWidget | None = None
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("Repository signing key"))
        self.setModal(True)
        self._prompt = prompt
        self._accepted = False
        self._settings = get_app_settings(QSettings)
        self._init_ui()
        apply_labelled_fonts(self)

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(*DIALOG_MARGINS)
        layout.setSpacing(SPACE_MD)

        heading = QLabel(tr("A repository wants to add its signing key"))
        heading.setObjectName("DialogTitleLabel")
        heading.setTextFormat(Qt.TextFormat.PlainText)
        heading.setWordWrap(True)
        layout.addWidget(heading)

        explanation = QLabel(
            tr(
                "The key signs the packages from this repository. If you trust it, "
                "packages the repository publishes can be installed. If you decline, "
                "the repository is left out of this transaction and nothing else "
                "changes."
            )
        )
        explanation.setTextFormat(Qt.TextFormat.PlainText)
        explanation.setWordWrap(True)
        explanation.setObjectName("SubtleHelpLabel")
        layout.addWidget(explanation)

        details = QFrame()
        details.setObjectName("StatsFrame")
        details_layout = QGridLayout(details)
        details_layout.setContentsMargins(*CARD_MARGINS)
        details_layout.setHorizontalSpacing(14)
        details_layout.setVerticalSpacing(SPACE_SM)

        rows: list[tuple[str, str]] = []
        user_ids = [
            uid.strip()
            for uid in self._prompt.user_ids
            if isinstance(uid, str) and uid.strip()
        ]
        if user_ids:
            rows.append((tr("Signed by"), "\n".join(user_ids)))
        formatted_fingerprint = _format_fingerprint(self._prompt.fingerprint or "")
        if formatted_fingerprint:
            rows.append((tr("Fingerprint"), formatted_fingerprint))
        key_url = (self._prompt.key_url or "").strip()
        if key_url:
            rows.append((tr("Downloaded from"), key_url))
        key_id = (self._prompt.key_id or "").strip()
        if key_id:
            rows.append((tr("Key ID"), key_id))

        for index, (label_text, value_text) in enumerate(rows):
            label = QLabel(label_text)
            label.setObjectName("SubtleHelpLabel")
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignTop)
            value = QLabel(value_text)
            # OpenPGP user IDs carry "<email@host>" and are untrusted metadata;
            # Qt's default AutoText would parse HTML tags inside them.
            value.setTextFormat(Qt.TextFormat.PlainText)
            value.setWordWrap(True)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            details_layout.addWidget(label, index, 0)
            details_layout.addWidget(value, index, 1)
        details_layout.setColumnStretch(1, 1)
        details.setVisible(bool(rows))
        self._details_frame = details
        layout.addWidget(details)

        verification = QLabel(
            tr(
                "Compare the fingerprint with the one the repository publishes. "
                "Importing a key is only as safe as the source you checked it against."
            )
        )
        verification.setTextFormat(Qt.TextFormat.PlainText)
        verification.setWordWrap(True)
        verification.setObjectName("SubtleHelpLabel")
        layout.addWidget(verification)

        self.remember_checkbox = QCheckBox(
            tr("Trust new repositories' signing keys without asking from now on")
        )
        self.remember_checkbox.setToolTip(
            tr(
                "Stores the automatic key import preference in Settings. Leave this "
                "off to decide again the next time a repository needs a key."
            )
        )
        layout.addWidget(self.remember_checkbox)

        buttons = QHBoxLayout()
        buttons.setSpacing(SPACE_SM)
        buttons.addStretch(1)

        self.decline_button = QPushButton(tr("Don't Trust"))
        self.decline_button.setToolTip(
            tr(
                "Leave the repository out of this transaction. Nothing is installed "
                "or removed from it."
            )
        )
        self.decline_button.clicked.connect(self.reject)
        buttons.addWidget(self.decline_button)

        self.trust_button = QPushButton(tr("Trust and Import"))
        self.trust_button.setObjectName("ApplyButton")
        # Trusting is the emphasised action but deliberately not the default:
        # an accidental Enter must decline.
        self.trust_button.setAutoDefault(False)
        self.trust_button.setDefault(False)
        self.trust_button.clicked.connect(self._on_trust_clicked)
        buttons.addWidget(self.trust_button)

        layout.addLayout(buttons)

        self.decline_button.setDefault(True)
        self.decline_button.setFocus()
        self.setTabOrder(self.remember_checkbox, self.decline_button)
        self.setTabOrder(self.decline_button, self.trust_button)

    def _on_trust_clicked(self) -> None:
        # Record the decision before accepting so apply_remembered_choice() can
        # tell a trusted key from a declined one.
        self._accepted = True
        self.accept()

    def reject(self) -> None:
        self._accepted = False
        super().reject()

    def changeEvent(self, event: QEvent | None) -> None:
        if event is None:
            return
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            apply_labelled_fonts(self)

    def apply_remembered_choice(self) -> None:
        """Persist the "stop asking" choice, but only for a trusted key.

        Declining while the checkbox is ticked must not turn on automatic trust:
        the user just said no to this key, and a rejected key is exactly the case
        where silently trusting the next one would be worst.
        """
        if (
            self._accepted
            and self.result() == QDialog.DialogCode.Accepted
            and self.remember_checkbox.isChecked()
        ):
            self._settings.setValue(AUTOMATIC_KEY_IMPORT_PREFERENCE, True)
            sync_fn = getattr(self._settings, "sync", None)
            if callable(sync_fn):
                sync_fn()


__all__ = (
    "RepositoryKeyImportDialog",
    "_format_fingerprint",
)
