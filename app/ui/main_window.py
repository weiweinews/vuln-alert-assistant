# -*- coding: utf-8 -*-
"""主窗口：漏洞列表、详情、筛选、导出与状态展示。"""

import csv
import html
import os
from datetime import datetime

from PyQt6.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt6.QtGui import QAction, QColor, QFont
from PyQt6.QtWidgets import (
    QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QSplitter, QTableWidget, QTableWidgetItem,
    QTextBrowser, QToolBar, QVBoxLayout, QWidget,
)

from .. import constants as C
from ..scheduler import PollWorker
from ..translator import Translator
from ..utils import open_url
from .about_dialog import AboutDialog
from .history_dialog import HistoryDialog
from .settings_dialog import SettingsDialog

_SEVERITY_COLOR = {
    C.SEVERITY_CRITICAL: "#c0392b",
    C.SEVERITY_HIGH: "#c0392b",
    C.SEVERITY_MEDIUM: "#b9770e",
    C.SEVERITY_LOW: "#1e8449",
    C.SEVERITY_UNKNOWN: "#7f8c8d",
}


def _esc(text) -> str:
    return html.escape(str(text or ""))


def _nl(text) -> str:
    return _esc(text).replace("\n", "<br>")


def _safe_url(url: str) -> str:
    """只允许 http/https，防止恶意数据注入伪协议。"""
    value = str(url or "").strip()
    return value if value.lower().startswith(("http://", "https://")) else ""


class TranslateWorker(QThread):
    """异步翻译，避免网络请求阻塞界面；完成/失败均通过信号回传。"""

    translated = pyqtSignal(str, bool, str)  # vul_id, ok, message

    def __init__(self, config, http, db, vul_id, text, logger, parent=None):
        super().__init__(parent)
        self.config = config
        self.http = http
        self.db = db
        self.vul_id = vul_id
        self.text = text
        self.logger = logger

    def run(self) -> None:
        try:
            Translator(self.config, self.http, self.db, self.logger).translate(
                self.vul_id, self.text
            )
            self.translated.emit(self.vul_id, True, "")
        except Exception as exc:
            message = getattr(exc, "message", str(exc))
            if self.logger:
                self.logger.warning("[翻译] %s: %s", self.vul_id, message)
            self.translated.emit(self.vul_id, False, str(message))


class MainWindow(QMainWindow):
    def __init__(self, config, db, http, logger):
        super().__init__()
        self.config = config
        self.db = db
        self.http = http
        self.logger = logger
        self.tray_manager = None
        self.notifier = None
        self._allow_close = False
        self._current_vul_id = ""
        self._last_update = ""
        self.worker = None
        self.translate_worker = None
        self._show_translation = False

        self.setWindowTitle(f"{C.APP_NAME} v{C.APP_VERSION}")
        self.resize(1180, 720)
        self._build_ui()
        self._setup_polling()
        self.refresh_table()

        # 启动后延迟触发一次检查，避免阻塞首屏绘制
        QTimer.singleShot(1500, self.start_poll)

    # ---------- 界面构建 ----------
    def _build_ui(self) -> None:
        toolbar = QToolBar("工具栏")
        self.addToolBar(toolbar)
        for text, slot in (
            ("立即检查", self.start_poll),
            ("全部标为已读", self.mark_all_read),
            ("导出", self.export_current),
            ("导入CNVD数据", self.import_cnvd_xml),
            ("补全历史数据", self.open_history_dialog),
            ("设置", self.open_settings),
            ("关于", self.open_about),
        ):
            action = QAction(text, self)
            action.triggered.connect(slot)
            toolbar.addAction(action)

        central = QWidget()
        root = QVBoxLayout(central)
        root.setContentsMargins(8, 8, 8, 4)

        # 筛选栏
        filter_bar = QHBoxLayout()
        self.combo_severity = QComboBox()
        self.combo_severity.addItem("全部等级", "")
        for level in C.SEVERITY_ORDER:
            self.combo_severity.addItem(level, level)
        self.combo_source = QComboBox()
        self.combo_source.addItem("全部来源", "")
        for key, label in C.SOURCE_LABELS.items():
            self.combo_source.addItem(label, key)
        self.combo_time = QComboBox()
        for text in ("全部", "今日", "近7天"):
            self.combo_time.addItem(text, text)
        self.le_search = QLineEdit()
        self.le_search.setPlaceholderText("搜索漏洞编号 / 名称 / 厂商 / 产品")
        filter_bar.addWidget(QLabel("等级"))
        filter_bar.addWidget(self.combo_severity)
        filter_bar.addWidget(QLabel("来源"))
        filter_bar.addWidget(self.combo_source)
        filter_bar.addWidget(QLabel("时间"))
        filter_bar.addWidget(self.combo_time)
        filter_bar.addWidget(self.le_search, 1)

        for combo in (self.combo_severity, self.combo_source, self.combo_time):
            combo.currentIndexChanged.connect(self.refresh_table)
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(300)
        self._search_timer.timeout.connect(self.refresh_table)
        self.le_search.textChanged.connect(lambda: self._search_timer.start())
        root.addLayout(filter_bar)

        # 列表 + 详情
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._build_table())
        splitter.addWidget(self._build_detail())
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        root.addWidget(splitter, 1)

        self.setCentralWidget(central)

        # 状态栏
        self.lbl_status = QLabel("就绪")
        self.lbl_count = QLabel("")
        self.lbl_last = QLabel("")
        self.statusBar().addWidget(self.lbl_status, 1)
        self.statusBar().addWidget(self.lbl_count)
        self.statusBar().addWidget(self.lbl_last)

    def _build_table(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "漏洞编号", "来源", "漏洞名称", "危害等级", "发布时间", "厂商/产品", "状态",
        ])
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for index, width in enumerate((150, 92, 360, 82, 150, 170, 62)):
            if index != 2:
                self.table.setColumnWidth(index, width)
        self.table.itemSelectionChanged.connect(self.on_selection_changed)
        # 增量加载：滚动接近底部时自动追加下一批，避免一次渲染上万行卡死界面
        self._PAGE_SIZE = 800
        self._loaded_rows = 0
        self._total_rows = 0
        self._loading_more = False
        self.table.verticalScrollBar().valueChanged.connect(self._on_table_scrolled)
        layout.addWidget(self.table)
        return container

    def _build_detail(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)

        self.detail_title = QLabel("选择一条漏洞查看详情")
        font = QFont()
        font.setBold(True)
        font.setPointSize(11)
        self.detail_title.setFont(font)
        self.detail_title.setWordWrap(True)
        layout.addWidget(self.detail_title)

        self.detail_browser = QTextBrowser()
        self.detail_browser.setOpenExternalLinks(True)
        layout.addWidget(self.detail_browser, 1)

        buttons = QHBoxLayout()
        self.btn_translate = QPushButton("翻译描述")
        self.btn_translate.setEnabled(False)
        self.btn_translate.clicked.connect(self.toggle_translation)
        self.btn_patch = QPushButton("查询厂商补丁状态")
        self.btn_patch.setEnabled(False)
        self.btn_patch.clicked.connect(self.open_patch_query)
        self.btn_open = QPushButton("打开官方页面")
        self.btn_open.setEnabled(False)
        self.btn_open.clicked.connect(self.open_detail_url)
        buttons.addWidget(self.btn_translate)
        buttons.addWidget(self.btn_patch)
        buttons.addWidget(self.btn_open)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        return container

    # ---------- 轮询 ----------
    def _setup_polling(self) -> None:
        self.poll_timer = QTimer(self)
        self.poll_timer.setSingleShot(True)
        self.poll_timer.timeout.connect(self.start_poll)
        self._apply_interval()

        self.worker = PollWorker(self.config, self.db, self.http, self.logger, self)
        self.worker.new_items.connect(self.on_new_items)
        self.worker.source_status.connect(self.on_source_status)
        self.worker.all_done.connect(self._schedule_next)

    def _apply_interval(self) -> None:
        minutes = max(C.MIN_POLL_INTERVAL, int(self.config.get("poll_interval_minutes", 5)))
        self.poll_timer.start(minutes * 60 * 1000)

    def start_poll(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return  # 上一轮未完成，避免重入
        self.lbl_status.setText("正在检查数据源更新...")
        self.worker.start()

    def _schedule_next(self) -> None:
        self._apply_interval()
        self._last_update = datetime.now().strftime("%H:%M:%S")
        self.lbl_last.setText(f"最近检查: {self._last_update}")

    def on_source_status(self, source: str, message: str, ok: bool, skipped: bool) -> None:
        label = C.SOURCE_LABELS.get(source, source or "系统")
        if skipped:
            text = f"{label}: {message[:110]}"
            self.lbl_status.setStyleSheet("color:#7f8c8d;")
        elif not ok:
            text = f"{label} 拉取失败: {message[:110]}"
            self.lbl_status.setStyleSheet("color:#c0392b;")
            if self.logger:
                self.logger.warning("[%s] 拉取失败: %s", label, message)
        else:
            text = f"{label}: {message[:110]}"
            self.lbl_status.setStyleSheet("color:#243040;")
        self.lbl_status.setText(text)

    def on_new_items(self, all_new: list, notify_new: list) -> None:
        self.refresh_table()
        if not all_new:
            return
        if notify_new:
            first = notify_new[0]
            title = f"发现 {len(notify_new)} 条新漏洞"
            message = f"[{first.severity}] {first.vul_id} {first.title[:70]}"
            url = _safe_url(first.detail_url or first.reference_url)
            if self.notifier:
                self.notifier.show(title, message, url)
            if self.tray_manager:
                self.tray_manager.notify_new()
            self.lbl_status.setText(f"新增 {len(all_new)} 条漏洞，已提醒 {len(notify_new)} 条")
        else:
            self.lbl_status.setText(f"新增 {len(all_new)} 条漏洞（未匹配订阅关键词，未提醒）")

    # ---------- 列表与详情 ----------
    def _query_kwargs(self) -> dict:
        """收集当前筛选条件，供查询与计数共用。"""
        return dict(
            severity=self.combo_severity.currentData(),
            source=self.combo_source.currentData(),
            keyword=self.le_search.text(),
            time_range=self.combo_time.currentData(),
        )

    def refresh_table(self) -> None:
        """重置列表并加载第一批（筛选条件变化时调用）。"""
        kwargs = self._query_kwargs()
        self._total_rows = self.db.count_query(**kwargs)
        self._loaded_rows = 0
        self.table.setRowCount(0)
        self._append_batch()
        self._update_count_label()

    def _on_table_scrolled(self, value: int) -> None:
        """滚动接近底部时加载下一批。"""
        bar = self.table.verticalScrollBar()
        if bar.maximum() <= 0 or value < bar.maximum() - 120:
            return
        self._append_batch()

    def _append_batch(self) -> None:
        """追加下一批数据到表格（增量渲染，避免一次性塞入上万行）。"""
        if self._loading_more or self._loaded_rows >= self._total_rows:
            return
        self._loading_more = True
        start_row = self.table.rowCount()
        self.table.setUpdatesEnabled(False)
        try:
            items = self.db.query_light(**self._query_kwargs(), limit=self._PAGE_SIZE,
                                        offset=self._loaded_rows)
            self.table.setRowCount(start_row + len(items))
            for offset, item in enumerate(items):
                row = start_row + offset
                values = [
                    item.vul_id,
                    C.SOURCE_LABELS.get(item.source, item.source),
                    item.title,
                    item.severity,
                    item.published[:19],
                    " / ".join(x for x in (item.vendor, item.product) if x)[:80],
                    "已读" if item.is_read else "未读",
                ]
                for col, value in enumerate(values):
                    cell = QTableWidgetItem(str(value))
                    cell.setData(Qt.ItemDataRole.UserRole, item.vul_id)
                    if col == 3:
                        cell.setForeground(QColor(_SEVERITY_COLOR.get(item.severity, "#7f8c8d")))
                    elif col == 6 and not item.is_read:
                        cell.setForeground(QColor("#2f6f9f"))
                        font = QFont()
                        font.setBold(True)
                        cell.setFont(font)
                    self.table.setItem(row, col, cell)
            self._loaded_rows += len(items)
        finally:
            self.table.setUpdatesEnabled(True)
            self._loading_more = False
        self._update_count_label()
        # 首批加载后恢复当前选中项高亮
        if self._current_vul_id and start_row == 0:
            for row in range(self.table.rowCount()):
                cell = self.table.item(row, 0)
                if cell and cell.data(Qt.ItemDataRole.UserRole) == self._current_vul_id:
                    self.table.selectRow(row)
                    break

    def _update_count_label(self) -> None:
        shown = self.table.rowCount()
        total = self._total_rows
        suffix = "" if shown >= total else f"（已载 {shown}，滚动继续）"
        self.lbl_count.setText(
            f"共 {total} 条{suffix} / 未读 {self.db.unread_count()} 条"
        )

    def on_selection_changed(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        cell = self.table.item(rows[0].row(), 0)
        if cell is None:
            return
        vul_id = str(cell.data(Qt.ItemDataRole.UserRole) or "")
        item = self.db.get(vul_id)
        if not item:
            return

        if self._current_vul_id != vul_id:
            self._show_translation = False  # 切换漏洞时回到原文视图
        self._current_vul_id = vul_id
        if not item.is_read:
            self.db.mark_read(vul_id)
            status_cell = self.table.item(rows[0].row(), 6)
            if status_cell:
                status_cell.setText("已读")
                status_cell.setForeground(QColor("#7f8c8d"))
                status_cell.setFont(QFont())
        self.lbl_count.setText(f"共 {self.table.rowCount()} 条 / 未读 {self.db.unread_count()} 条")
        self._render_detail(item)

    def _render_detail(self, item) -> None:
        self.detail_title.setText(f"{item.vul_id}  ·  {item.severity}")
        self.btn_patch.setEnabled(item.source == C.SOURCE_CVE)
        self.btn_open.setEnabled(bool(_safe_url(item.detail_url)))
        self.btn_translate.setEnabled(bool(item.description))

        translated = self.db.get_translation(item.vul_id) if self._show_translation else ""
        if self._show_translation and not translated:
            self._show_translation = False
        self.btn_translate.setText("显示原文" if self._show_translation else "翻译描述")

        def section(title: str, body: str) -> str:
            if not body:
                body = "官方数据未提供该字段。"
            return f"<h4 style='margin:12px 0 4px 0;color:#2f6f9f'>{title}</h4><div>{body}</div>"

        parts = [
            "<table cellpadding='3' style='color:#243040'>"
            f"<tr><td><b>来源平台</b></td><td>{_esc(C.SOURCE_LABELS.get(item.source, item.source))}</td></tr>"
            f"<tr><td><b>危害等级</b></td><td>{_esc(item.severity)}</td></tr>"
            f"<tr><td><b>发布时间</b></td><td>{_esc(item.published)}</td></tr>"
            f"<tr><td><b>厂商 / 产品</b></td><td>{_esc(item.vendor)} / {_esc(item.product)}</td></tr>"
            "</table>",
            section("漏洞描述", _nl(translated or item.description)),
            section("影响范围", _nl(item.scope)),
            section("漏洞原理", _nl(item.cause)),
            section("修复方案", _nl(item.fix_solution)),
            section("缓解措施", _nl(item.mitigation)),
        ]
        url = _safe_url(item.reference_url)
        if url:
            parts.append(section("参考链接", f"<a href='{_esc(url)}'>{_esc(url)}</a>"))
        self.detail_browser.setHtml("".join(parts))

    # ---------- 描述翻译（按需，不批量） ----------
    def toggle_translation(self) -> None:
        item = self.db.get(self._current_vul_id)
        if not item or not item.description:
            return
        if self._show_translation:
            self._show_translation = False
            self._render_detail(item)
            return
        if self.db.get_translation(item.vul_id):
            self._show_translation = True
            self._render_detail(item)
            return
        if self.translate_worker is not None and self.translate_worker.isRunning():
            return
        self.btn_translate.setEnabled(False)
        self.btn_translate.setText("翻译中...")
        self.lbl_status.setText("正在翻译漏洞描述...")
        self.translate_worker = TranslateWorker(
            self.config, self.http, self.db, item.vul_id, item.description,
            self.logger, self,
        )
        self.translate_worker.translated.connect(self.on_translated)
        self.translate_worker.start()

    def on_translated(self, vul_id: str, ok: bool, message: str) -> None:
        self.btn_translate.setEnabled(True)
        if ok and vul_id == self._current_vul_id:
            self._show_translation = True
            self.lbl_status.setText("描述已翻译为中文")
            item = self.db.get(vul_id)
            if item:
                self._render_detail(item)
        else:
            self._show_translation = False
            self.btn_translate.setText("翻译描述")
            self.lbl_status.setText(f"翻译失败: {message[:120]}")
            if self.logger:
                self.logger.warning("[翻译] 失败: %s", message[:200])

    def open_detail_url(self) -> None:
        item = self.db.get(self._current_vul_id)
        if item:
            open_url(_safe_url(item.detail_url))

    # ---------- 操作 ----------
    def mark_all_read(self) -> None:
        self.db.mark_all_read()
        self.refresh_table()
        self.lbl_status.setText("已将全部漏洞标记为已读")

    def open_history_dialog(self) -> None:
        dialog = HistoryDialog(self.config, self.db, self.http, self.logger, self)
        dialog.exec()
        self.refresh_table()  # 补全后刷新列表

    def open_settings(self) -> None:
        dialog = SettingsDialog(self.config, self)
        if dialog.exec():
            self._apply_interval()
            self.refresh_table()
            self.lbl_status.setText("设置已保存，将在下一轮轮询生效")

    def open_about(self) -> None:
        AboutDialog(self).exec()

    def open_patch_query(self) -> None:
        item = self.db.get(self._current_vul_id)
        if not item:
            return
        try:
            from ..patch.patch_dialog import PatchDialog

            PatchDialog(item, self.config, self.http, self.logger, self).exec()
        except Exception as exc:
            QMessageBox.warning(self, "补丁查询", f"补丁查询模块加载失败: {exc}")

    def export_current(self) -> None:
        """导出当前筛选结果为 CSV 或 Markdown（直接查库，含全部结果，不受滚动加载进度影响）。"""
        items = self.db.query(**self._query_kwargs())
        if not items:
            QMessageBox.information(self, "导出", "当前没有可导出的漏洞记录。")
            return
        path, selected_filter = QFileDialog.getSaveFileName(
            self, "导出漏洞", "漏洞清单.csv", "CSV 文件 (*.csv);;Markdown 文件 (*.md)",
        )
        if not path:
            return
        try:
            if "Markdown" in selected_filter or path.lower().endswith(".md"):
                self._export_markdown(path, items)
            else:
                self._export_csv(path, items)
            self.lbl_status.setText(f"已导出 {len(items)} 条到 {os.path.basename(path)}")
        except Exception as exc:
            QMessageBox.warning(self, "导出失败", str(exc))

    @staticmethod
    def _export_csv(path: str, items: list) -> None:
        with open(path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["漏洞编号", "来源", "危害等级", "发布时间", "厂商", "产品",
                             "漏洞名称", "漏洞描述", "修复方案", "参考链接", "官方详情"])
            for item in items:
                writer.writerow([
                    item.vul_id, item.source, item.severity, item.published,
                    item.vendor, item.product, item.title, item.description,
                    item.fix_solution, item.reference_url, item.detail_url,
                ])

    @staticmethod
    def _export_markdown(path: str, items: list) -> None:
        lines = [f"# 漏洞预警清单（{datetime.now():%Y-%m-%d %H:%M}）", "",
                 f"共 {len(items)} 条记录。", "",
                 "| 漏洞编号 | 来源 | 等级 | 发布时间 | 厂商/产品 |",
                 "| --- | --- | --- | --- | --- |"]
        for item in items:
            product = " / ".join(x for x in (item.vendor, item.product) if x).replace("|", "\\|")
            lines.append(
                f"| {item.vul_id} | {item.source} | {item.severity} | "
                f"{item.published} | {product} |"
            )
        lines.append("")
        for item in items:
            lines.extend([
                f"## {item.vul_id}", "",
                f"- 来源：{item.source}",
                f"- 等级：{item.severity}",
                f"- 发布时间：{item.published}",
                f"- 漏洞描述：{item.description}",
                f"- 修复方案：{item.fix_solution}",
                f"- 官方详情：{item.detail_url}",
                "",
            ])
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    def import_cnvd_xml(self) -> None:
        """导入用户从 CNVD 官网手动下载的共享 XML；本过程不发起任何网络请求。"""
        path, _ = QFileDialog.getOpenFileName(
            self, "选择 CNVD 官方共享 XML / 压缩包", "",
            "XML 或压缩包 (*.xml *.zip);;所有文件 (*.*)",
        )
        if not path:
            return
        try:
            from ..sources.cnvd_import import parse_cnvd_share_xml

            items, skipped = parse_cnvd_share_xml(path)
        except Exception as exc:
            QMessageBox.warning(self, "导入失败", f"无法解析文件: {exc}")
            return

        if not items:
            QMessageBox.information(
                self, "导入结果",
                "未解析到有效漏洞记录。请确认文件来自 CNVD 网站"
                "「统计查询 → 共享数据」下载的标准 XML。",
            )
            return

        added = self.db.upsert_many(items)
        self.refresh_table()
        message = (
            f"解析 {len(items)} 条，新增 {len(added)} 条，"
            f"重复跳过 {len(items) - len(added)} 条。"
        )
        if skipped:
            message += f"\n另有 {len(skipped)} 条无编号记录被跳过。"
        message += "\n导入的记录属于历史数据，不会触发新漏洞提醒。"
        QMessageBox.information(self, "导入完成", message)
        self.lbl_status.setText(f"CNVD 共享数据导入完成：新增 {len(added)} 条")

    # ---------- 托盘与退出 ----------
    def set_tray(self, tray_manager) -> None:
        self.tray_manager = tray_manager

    def set_notifier(self, notifier) -> None:
        self.notifier = notifier

    def show_and_focus(self, vul_id: str = "") -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()
        if vul_id:
            for row in range(self.table.rowCount()):
                cell = self.table.item(row, 0)
                if cell and cell.data(Qt.ItemDataRole.UserRole) == vul_id:
                    self.table.selectRow(row)
                    break
        elif self.table.rowCount() and not self.table.selectionModel().selectedRows():
            self.table.selectRow(0)

    def quit_app(self) -> None:
        self._allow_close = True
        if self.tray_manager:
            self.tray_manager.hide()
        self.close()
        from PyQt6.QtWidgets import QApplication

        QApplication.instance().quit()

    def closeEvent(self, event) -> None:
        if not self._allow_close:
            event.ignore()
            self.hide()
            self.lbl_status.setText("已最小化到系统托盘，后台继续监控")
            return
        self.poll_timer.stop()
        if self.worker and self.worker.isRunning():
            self.worker.wait(3000)
        if self.translate_worker and self.translate_worker.isRunning():
            self.translate_worker.wait(5000)  # 翻译线程会写库，必须先等它结束
        self.db.close()
        event.accept()
