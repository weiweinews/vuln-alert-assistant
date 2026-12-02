# -*- coding: utf-8 -*-
"""浅色运维工具风格样式表。"""

APP_STYLE = r"""
QWidget {
    font-family: "Microsoft YaHei", "Segoe UI", sans-serif;
    font-size: 12px;
    color: #243040;
    background: #f5f7fa;
}
QMainWindow, QDialog { background: #f5f7fa; }
QToolBar {
    background: #ffffff;
    border: none;
    border-bottom: 1px solid #dce3ea;
    spacing: 6px;
    padding: 5px 8px;
}
QToolBar QToolButton { padding: 4px 8px; border-radius: 3px; }
QToolBar QToolButton:hover { background: #e8f1f8; }
QPushButton {
    background: #ffffff;
    border: 1px solid #c8d2dc;
    border-radius: 3px;
    padding: 5px 12px;
    min-height: 20px;
}
QPushButton:hover { background: #eaf2f8; border-color: #7aa6c2; }
QPushButton:disabled { color: #9aa6b2; background: #f0f2f5; }
QTableWidget {
    background: #ffffff;
    alternate-background-color: #f8fafc;
    gridline-color: #e6ebf0;
    border: 1px solid #dce3ea;
    selection-background-color: #d3e6f5;
    selection-color: #16283a;
}
QHeaderView::section {
    background: #eef2f6;
    padding: 5px 4px;
    border: none;
    border-right: 1px solid #dce3ea;
    border-bottom: 1px solid #dce3ea;
    font-weight: bold;
}
QTextBrowser {
    background: #ffffff;
    border: 1px solid #dce3ea;
    padding: 8px;
}
QLineEdit, QSpinBox, QComboBox {
    background: #ffffff;
    border: 1px solid #c8d2dc;
    border-radius: 3px;
    padding: 4px 6px;
    min-height: 20px;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus { border-color: #4a8ab4; }
QCheckBox { spacing: 6px; }
QGroupBox {
    border: 1px solid #dce3ea;
    border-radius: 4px;
    margin-top: 12px;
    padding-top: 8px;
    background: #ffffff;
}
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; }
QTabWidget::pane { border: 1px solid #dce3ea; background: #ffffff; }
QTabBar::tab {
    background: #eef2f6; border: 1px solid #dce3ea;
    padding: 6px 16px; margin-right: 2px;
}
QTabBar::tab:selected { background: #ffffff; border-bottom-color: #ffffff; }
QStatusBar { background: #ffffff; border-top: 1px solid #dce3ea; }
QStatusBar QLabel { padding: 2px 6px; }
QSplitter::handle { background: #dce3ea; }
"""
