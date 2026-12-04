# 漏洞预警助手

[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-lightgrey.svg)](https://www.microsoft.com/windows/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.6-orange.svg)](app/constants.py)

Windows 平台漏洞实时监控工具。后台静默运行，发现新漏洞时通过 Windows 通知中心提醒。
技术栈：Python 3.11 + PyQt6 + SQLite + PyInstaller，最终输出**单文件 exe**（无需安装依赖）。

> **直接下载可用**：仓库 `dist/漏洞预警助手.exe` 是打包好的单文件程序，
> 下载后双击即可运行，无需安装 Python 或任何依赖。首次运行会自动拉取最近 7 天漏洞。

## 功能

- CVE / NVD 官方 API 2.0 拉取（开箱可用）
- CNNVD 官方 OpenAPI（需单位实名认证密钥）、CNVD 公开 RSS（需自行配置可用地址）
- CNVD 官方每周共享 XML 本地导入（用户手动下载，零网络请求，字段完整）
- NVD 历史数据按需补全（选 30 天 / 90 天 / 1 年 / 全部，分片限速、只补缺口、不触发通知）
- 数据源独立开关、最低 1 分钟轮询、增量去重、关键词订阅过滤
- 系统托盘后台运行、Toast 通知 / 托盘气泡、托盘闪烁、点击通知打开官方详情页
- 漏洞列表 + 详情面板、等级/来源/关键词/时间筛选、CSV / Markdown 导出
- 列表滚动增量加载（无条数上限，滚动到底自动加载下一批）；手动启动默认显示主界面，开机自启动才静默进托盘
- 发布时间统一按本机本地时区显示（NVD 的 UTC 时间自动转换，旧库升级时精确迁移一次）
- 漏洞描述**按需**中文翻译（MyMemory 公开 API，结果本地缓存，不做后台批量翻译）
- SQLite 本地历史（重启不丢失）、清除历史、开机自启动
- SQLite 性能调优：未读部分索引 + 发布时间复合索引 + 页缓存/内存映射，20 万条级大库点击详情毫秒响应；列表与详情查询跳过原始 JSON 大字段
- 厂商补丁状态**手动**查询：GitHub Advisory Database、Red Hat Security Data、开源项目官方通告入口
- 本地日志：`%APPDATA%\VulnAlertAssistant\logs\app.log`

## 目录结构

```
vuln_alert/
├── main.py                     程序入口
├── requirements.txt            运行与打包依赖
├── build_exe.bat               一键打包脚本
├── 使用说明.md                 面向最终用户的使用文档
└── app/
    ├── constants.py            版本、数据源地址与说明
    ├── config.py               配置读写 + DPAPI 密钥加密
    ├── database.py             SQLite 持久化
    ├── logger.py               本地日志
    ├── models.py               数据模型
    ├── network.py              限速 / 代理 / 重试 / 容错
    ├── translator.py           按需翻译（MyMemory 公开 API + 分段 + 缓存）
    ├── history.py              按需补全历史（120 天分片、找缺口、可取消）
    ├── scheduler.py            后台轮询工作线程
    ├── utils.py                自启动与打开链接
    ├── sources/                NVD / CNNVD / CNVD 适配器 + 官方共享 XML 导入器
    ├── patch/                  按需补丁查询
    └── ui/                     主窗口、托盘、通知、设置、关于、样式
```

## 开发环境运行

```bat
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
python main.py
```

> 推荐 Python 3.11：PyQt6 官方 wheel 对该版本支持最完整。

## 打包为单文件 exe

直接双击 `build_exe.bat`，或手工执行：

```bat
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --noconsole --noupx ^
  --name "漏洞预警助手" ^
  --exclude-module PyQt6.QtWebEngineCore ^
  --exclude-module PyQt6.QtWebEngineWidgets ^
  --exclude-module PyQt6.QtMultimedia ^
  --exclude-module PyQt6.QtQuick ^
  --exclude-module PyQt6.QtQml ^
  --exclude-module numpy ^
  main.py
```

产物：`dist\漏洞预警助手.exe`，复制到任意 Windows 10/11 机器即可运行。

### 关于杀毒误报

PyInstaller 的 `--onefile` 会在运行时解包到临时目录，少数杀毒软件会误报。已采取的缓解措施：

- 不使用 UPX（参数 `--noupx`）、不加壳、不混淆代码；
- 不使用隐藏的恶意特征 API，网络请求全部为标准 HTTPS 官方接口；
- 排除无关 Qt 模块，减少打包体积与扫描面。

若单位安全策略仍拦截，可改用目录模式（误报率更低）：

```bat
python -m PyInstaller --noconfirm --clean --onedir --noconsole --noupx --name "漏洞预警助手" main.py
```

对 exe 进行正规代码签名是消除误报最有效的方式。

## 数据与配置位置

| 内容 | 路径 |
| --- | --- |
| 配置 | `%APPDATA%\VulnAlertAssistant\config.json` |
| 漏洞历史 | `%APPDATA%\VulnAlertAssistant\vulns.sqlite3` |
| 日志 | `%APPDATA%\VulnAlertAssistant\logs\app.log` |

CNNVD APP_SECRET 与 NVD API Key 使用 Windows DPAPI 按当前用户加密后保存，不明文落盘。

## 合规与限制

- 仅调用官方公开接口或用户自行配置的公开 RSS；不登录、不破解、不绕过反爬。
- NVD 无密钥限速 5 次/30 秒，程序强制每次请求间隔 ≥6.2 秒；轮询间隔最低 1 分钟。
  数据按固定时间窗口分批拉取（每轮最多 3 页 × 2000 条），未拉完的进度落盘保存，
  下一轮从断点继续；v1.0.1 修复了旧版每轮重复拉取前 400 条、后续数据永不入库的问题。
- CNNVD OpenAPI 需要单位实名认证；未配置密钥时会明确提示并跳过，不会改用爬虫。
- CNVD 无公开 REST API，官方 `rss.xml` 实测 HTTP 521；程序只解析用户配置的公开 RSS，失败时在状态栏和日志提示。
  推荐渠道：注册用户从 CNVD「统计查询 → 共享数据」下载每周 XML，用工具栏【导入CNVD数据】本地导入，
  整个过程零网络请求；单位用户还可向 CNVD 秘书处申请全量共享接口。详见 `使用说明.md` 第七节。
- 厂商补丁查询只在用户点击按钮后发起，域名间隔 ≥5 秒；开源项目只提供官方安全通告链接，不抓取网页。
- NVD 数据来源声明：This product uses data from the NVD API but is not endorsed or certified by the NVD.

## 许可证

本项目采用 [MIT License](LICENSE)，可自由使用、修改和分发，商用亦无需付费，
只需保留版权声明。第三方数据源（CVE/NVD、CNVD、CNNVD、MyMemory 等）的使用需另行遵守各自平台的服务条款。
