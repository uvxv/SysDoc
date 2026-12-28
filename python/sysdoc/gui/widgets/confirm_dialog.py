"""Friendly Guard confirmation modal (`ReviewConfirmDialog`) with collapsed technical drawer."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from sysdoc.formatters import format_bytes
from sysdoc.gui.icons import load_svg_icon, load_svg_pixmap
from sysdoc.gui.settings import GuiPreferences
from sysdoc.gui.theme import ThemeTokens, resolve_theme_tokens
from sysdoc.gui.widgets.charts import StatusBadge
from sysdoc.protocol import QuarantinePreviewData, StoragePreviewData


def _format_epoch_ms_utc(epoch_ms: int) -> str:
    if epoch_ms <= 0:
        return "N/A"
    return datetime.fromtimestamp(epoch_ms / 1000.0, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _mask_token_prefix(token: str) -> str:
    if len(token) <= 20:
        return token
    return f"{token[:16]}…{token[-6:]}"


@dataclass(frozen=True)
class ReviewTargetRow:
    """Single human-readable target item shown in `ReviewConfirmDialog`."""

    target: str
    size_label: str
    detail: str


@dataclass(frozen=True)
class ReviewConfirmSpec:
    """Typed specification driving `ReviewConfirmDialog` for storage/quarantine mutations."""

    title: str
    subtitle: str
    icon_name: str
    item_count_label: str
    bytes_label: str
    reversibility_note: str
    confirm_button_label: str
    is_destructive: bool
    targets: tuple[ReviewTargetRow, ...]
    truncated_note: str | None
    approval_token: str
    token_id: str
    manifest_sha256: str
    expires_at_epoch_ms: int
    lock_mode: str
    skipped_breakdown: str

    @classmethod
    def from_storage_preview(cls, preview: StoragePreviewData) -> ReviewConfirmSpec:
        total_str = format_bytes(preview.estimated_reclaimable_bytes)
        if preview.profile:
            title = f"Clean Developer Build Artifacts ({preview.profile})"
            subtitle = (
                "Deletes marker-verified reproducible build/cache directories outside .git "
                "and protected deny zones."
            )
            rev_note = "Permanent file deletion (reproducible via your package/build tool)"
        else:
            title = "Clean Temporary & Cache Files"
            subtitle = (
                "Deletes eligible temporary and cache files inside allowlisted clean roots "
                "outside protected user folders."
            )
            rev_note = "Permanent deletion of temporary/cache files"

        rows: list[ReviewTargetRow] = []
        if preview.matched_artifacts:
            for art in preview.matched_artifacts[:250]:
                marker_txt = (
                    f"Verified ({art.verification_marker})"
                    if art.verification_marker
                    else art.artifact_kind
                )
                rows.append(
                    ReviewTargetRow(
                        target=art.path,
                        size_label=format_bytes(art.size_bytes),
                        detail=f"{marker_txt} \u2022 {art.file_count} file(s)",
                    )
                )
        else:
            for cand in preview.candidates[:250]:
                rows.append(
                    ReviewTargetRow(
                        target=cand.path,
                        size_label=format_bytes(cand.size_bytes),
                        detail=f"{cand.category} ({cand.kind})",
                    )
                )

        shown_n = len(rows)
        total_n = (
            len(preview.matched_artifacts)
            if preview.matched_artifacts
            else preview.total_candidates
        )
        trunc_note = (
            f"Showing first {shown_n} of {preview.total_candidates} eligible candidate items."
            if preview.total_candidates > shown_n
            else None
        )
        sk = preview.skipped
        skipped_str = (
            f"{sk.total_skipped} skipped (deny_zone={sk.deny_zone}, "
            f"recent/in_use={sk.in_use_or_recent}, symlink={sk.symlink_skipped}, "
            f"permission_denied={sk.permission_denied})"
        )
        return cls(
            title=title,
            subtitle=subtitle,
            icon_name="clean_up",
            item_count_label=f"{total_n} item(s)",
            bytes_label=total_str,
            reversibility_note=rev_note,
            confirm_button_label=f"Clean Now ({total_str})",
            is_destructive=False,
            targets=tuple(rows),
            truncated_note=trunc_note,
            approval_token=preview.approval_token,
            token_id=preview.token_id,
            manifest_sha256=preview.manifest_sha256,
            expires_at_epoch_ms=preview.expires_at_epoch_ms,
            lock_mode=preview.lock_mode,
            skipped_breakdown=skipped_str,
        )

    @classmethod
    def from_quarantine_preview(cls, preview: QuarantinePreviewData) -> ReviewConfirmSpec:
        act = preview.action.strip().lower()
        size_str = format_bytes(preview.file_size_bytes)
        if act == "quarantine":
            title = "Move File to Quarantine Vault"
            subtitle = (
                "Neutralizes the target file inside SysDoc's HMAC-authenticated .sdq vault "
                "using SHA-256-CTR keystream isolation."
            )
            icon_name = "protection"
            rev_note = "Reversible — can be restored later from the Quarantine Vault"
            confirm_lbl = "Quarantine File"
            destructive = False
        elif act == "restore":
            title = "Restore File from Quarantine Vault"
            subtitle = (
                "Verifies .sdq HMAC and SHA-256 integrity and restores the file to its original "
                "path without overwriting existing files."
            )
            icon_name = "restore"
            rev_note = "Reversible — restores original file bytes atomically"
            confirm_lbl = "Restore File"
            destructive = False
        else:
            title = "Permanently Delete Quarantined Item"
            subtitle = (
                "Permanently deletes the neutralized .sdq container from the Quarantine Vault. "
                "This item will no longer be restorable."
            )
            icon_name = "trash"
            rev_note = "Permanent deletion — cannot be undone"
            confirm_lbl = "Delete Permanently"
            destructive = True

        detail_parts = [preview.diff_summary]
        if preview.finding_id:
            detail_parts.append(f"Finding: {preview.finding_id}")
        row = ReviewTargetRow(
            target=preview.target_path,
            size_label=size_str,
            detail=" \u2022 ".join(p for p in detail_parts if p),
        )
        extra_guard = f"Content SHA-256: {preview.content_sha256}"
        if preview.quarantine_id:
            extra_guard += f" \u2022 Vault ID: {preview.quarantine_id}"

        return cls(
            title=title,
            subtitle=subtitle,
            icon_name=icon_name,
            item_count_label="1 item",
            bytes_label=size_str,
            reversibility_note=rev_note,
            confirm_button_label=confirm_lbl,
            is_destructive=destructive,
            targets=(row,),
            truncated_note=None,
            approval_token=preview.approval_token,
            token_id=preview.token_id,
            manifest_sha256=preview.manifest_sha256,
            expires_at_epoch_ms=preview.expires_at_epoch_ms,
            lock_mode=preview.lock_mode,
            skipped_breakdown=extra_guard,
        )


class ReviewConfirmDialog(QDialog):
    """Plain-English review dialog with a collapsed-by-default Guard & Token Details drawer."""

    def __init__(
        self,
        spec: ReviewConfirmSpec,
        *,
        tokens: ThemeTokens | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._spec = spec
        self._tokens = tokens or resolve_theme_tokens(GuiPreferences())
        t = self._tokens

        self.setWindowTitle(spec.title)
        self.setModal(True)
        self.setMinimumWidth(680)
        self.resize(740, 520)

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 22, 24, 22)
        root.setSpacing(14)

        # Header Row
        hdr_row = QHBoxLayout()
        hdr_row.setSpacing(12)
        icon_lbl = QLabel(self)
        icon_lbl.setFixedSize(36, 36)
        icon_color = t.crit_fg if spec.is_destructive else t.accent
        icon_lbl.setPixmap(load_svg_pixmap(spec.icon_name, icon_color, size_px=28))
        hdr_row.addWidget(icon_lbl, 0, Qt.AlignmentFlag.AlignTop)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        title_lbl = QLabel(spec.title, self)
        title_lbl.setProperty("textRole", "title")
        sub_lbl = QLabel(spec.subtitle, self)
        sub_lbl.setProperty("textRole", "secondary")
        sub_lbl.setWordWrap(True)
        title_col.addWidget(title_lbl)
        title_col.addWidget(sub_lbl)
        hdr_row.addLayout(title_col, 1)
        root.addLayout(hdr_row)

        # Impact Summary Strip
        impact_card = QFrame(self)
        impact_card.setProperty("cardRole", "inset")
        imp_lay = QHBoxLayout(impact_card)
        imp_lay.setContentsMargins(14, 10, 14, 10)
        imp_lay.setSpacing(10)

        imp_lay.addWidget(
            StatusBadge(spec.item_count_label, tone="info", tokens=t, parent=impact_card)
        )
        imp_lay.addWidget(StatusBadge(spec.bytes_label, tone="ok", tokens=t, parent=impact_card))
        rev_tone = "crit" if spec.is_destructive else "warn"
        imp_lay.addWidget(
            StatusBadge(spec.reversibility_note, tone=rev_tone, tokens=t, parent=impact_card)
        )
        imp_lay.addStretch(1)
        root.addWidget(impact_card)

        # Scrollable Human-Readable Target Preview Table
        self._target_table = QTableWidget(len(spec.targets), 3, self)
        self._target_table.setHorizontalHeaderLabels(["Target Path", "Size", "Details"])
        self._target_table.verticalHeader().setVisible(False)
        self._target_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._target_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._target_table.setAlternatingRowColors(True)
        self._target_table.setMinimumHeight(170)

        thdr = self._target_table.horizontalHeader()
        thdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        thdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        thdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)

        for r_idx, row in enumerate(spec.targets):
            self._target_table.setRowHeight(r_idx, t.table_row_height_px)
            p_item = QTableWidgetItem(row.target)
            p_item.setToolTip(row.target)
            s_item = QTableWidgetItem(row.size_label)
            s_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            d_item = QTableWidgetItem(row.detail)
            self._target_table.setItem(r_idx, 0, p_item)
            self._target_table.setItem(r_idx, 1, s_item)
            self._target_table.setItem(r_idx, 2, d_item)

        root.addWidget(self._target_table, 1)

        if spec.truncated_note:
            trunc_lbl = QLabel(spec.truncated_note, self)
            trunc_lbl.setProperty("textRole", "muted")
            root.addWidget(trunc_lbl)

        # Collapsed-by-default "Technical & Guard Details" Drawer
        self._drawer_toggle_btn = QPushButton("Technical && Guard Details", self)
        self._drawer_toggle_btn.setCheckable(True)
        self._drawer_toggle_btn.setChecked(False)
        self._drawer_toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._drawer_toggle_btn.setIcon(load_svg_icon("chevron_right", t.ink_secondary, size_px=15))
        self._drawer_toggle_btn.toggled.connect(self._on_drawer_toggled)
        root.addWidget(self._drawer_toggle_btn, 0, Qt.AlignmentFlag.AlignLeft)

        self._drawer_frame = QFrame(self)
        self._drawer_frame.setProperty("cardRole", "inset")
        self._drawer_frame.setVisible(False)
        d_grid = QGridLayout(self._drawer_frame)
        d_grid.setContentsMargins(14, 12, 14, 12)
        d_grid.setHorizontalSpacing(14)
        d_grid.setVerticalSpacing(6)

        tech_rows = (
            ("Manifest SHA-256:", spec.manifest_sha256),
            (
                "Approval Token:",
                f"{_mask_token_prefix(spec.approval_token)} (id={spec.token_id})",
            ),
            ("Token Expires:", _format_epoch_ms_utc(spec.expires_at_epoch_ms)),
            ("Guard LockMode:", spec.lock_mode),
            ("Guard Notes:", spec.skipped_breakdown),
        )
        for idx, (k_txt, v_txt) in enumerate(tech_rows):
            k_lbl = QLabel(k_txt, self._drawer_frame)
            k_lbl.setProperty("textRole", "secondary")
            v_lbl = QLabel(v_txt, self._drawer_frame)
            v_lbl.setProperty("textRole", "mono")
            v_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            v_lbl.setWordWrap(True)
            d_grid.addWidget(k_lbl, idx, 0, Qt.AlignmentFlag.AlignTop)
            d_grid.addWidget(v_lbl, idx, 1)
        d_grid.setColumnStretch(1, 1)
        root.addWidget(self._drawer_frame)

        # Action Buttons Footer (Zero inline elevation shortcuts)
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        btn_row.addStretch(1)

        self._cancel_btn = QPushButton("Cancel", self)
        self._cancel_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._cancel_btn.clicked.connect(self.reject)

        self._confirm_btn = QPushButton(spec.confirm_button_label, self)
        self._confirm_btn.setProperty("btnRole", "danger" if spec.is_destructive else "primary")
        self._confirm_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._confirm_btn.clicked.connect(self.accept)

        btn_row.addWidget(self._cancel_btn)
        btn_row.addWidget(self._confirm_btn)
        root.addLayout(btn_row)

    @property
    def spec(self) -> ReviewConfirmSpec:
        return self._spec

    @property
    def is_technical_drawer_expanded(self) -> bool:
        return not self._drawer_frame.isHidden()

    @property
    def drawer_toggle_button(self) -> QPushButton:
        return self._drawer_toggle_btn

    @property
    def confirm_button(self) -> QPushButton:
        return self._confirm_btn

    @property
    def cancel_button(self) -> QPushButton:
        return self._cancel_btn

    @property
    def technical_drawer_frame(self) -> QFrame:
        return self._drawer_frame

    def _on_drawer_toggled(self, expanded: bool) -> None:
        self._drawer_frame.setVisible(expanded)
        chevron = "chevron_down" if expanded else "chevron_right"
        self._drawer_toggle_btn.setIcon(
            load_svg_icon(chevron, self._tokens.ink_secondary, size_px=15)
        )
