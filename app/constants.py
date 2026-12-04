# -*- coding: utf-8 -*-
"""全局常量：应用信息、数据源元信息、配置默认值。

所有字符串集中在此，便于后续维护和多语言扩展。
"""

APP_NAME = "漏洞预警助手"
APP_VERSION = "1.0.6"
APP_ORGANIZATION = "VulnAlertAssistant"
# Windows AppUserModelID：进程与 Toast 通知关联使用
APP_AUMID = "VulnAlertAssistant.App.1"
CONFIG_DIR_NAME = "VulnAlertAssistant"

DEFAULT_POLL_INTERVAL = 5   # 分钟
MIN_POLL_INTERVAL = 1       # 分钟，硬性下限，禁止更高频请求
MAX_POLL_INTERVAL = 1440    # 分钟

SOURCE_CVE = "CVE"
SOURCE_CNVD = "CNVD"
SOURCE_CNNVD = "CNNVD"
SOURCE_LABELS = {
    SOURCE_CVE: "CVE / NVD",
    SOURCE_CNVD: "CNVD",
    SOURCE_CNNVD: "CNNVD",
}

SEVERITY_CRITICAL = "超危"
SEVERITY_HIGH = "高危"
SEVERITY_MEDIUM = "中危"
SEVERITY_LOW = "低危"
SEVERITY_UNKNOWN = "未知"
SEVERITY_ORDER = [SEVERITY_CRITICAL, SEVERITY_HIGH, SEVERITY_MEDIUM, SEVERITY_LOW, SEVERITY_UNKNOWN]

# 数据源说明：用于【关于】页面和拉取失败时的友好提示
SOURCE_NOTES = {
    SOURCE_CVE: (
        "美国国家漏洞库 NVD 官方 CVE API 2.0（免费公开接口）。"
        "无 API Key 时限速 5 次/30 秒，本程序强制限速并分批拉取（每轮最多 3 页 × 2000 条），"
        "未取完的部分会记住进度，下一轮接着拉，不会漏掉历史数据。"
    ),
    SOURCE_CNVD: (
        "国家信息安全漏洞共享平台（CNCERT 运营）。该平台没有面向公众的 REST API，"
        "官方 rss.xml 当前不可用（实测 HTTP 521）；批量数据需登录后在网站下载，"
        "全量接口需向 CNVD 秘书处申请。本程序仅支持配置可用的公开 RSS 地址，不做网页爬虫。"
    ),
    SOURCE_CNNVD: (
        "国家信息安全漏洞库（中国信息安全测评中心运营）。官方 OpenAPI 需要单位实名认证后申请 "
        "APP_ID / APP_SECRET；个人用户无接口权限。本程序按官方签名规范调用，"
        "未配置密钥时直接跳过，不使用任何绕过手段。"
    ),
}

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{vul_id}"
CNNVD_API_URL = "https://www.cnnvd.org.cn/cnnvdweb/2.0/openapi/vul/xml"
CNNVD_DETAIL_URL = "https://www.cnnvd.org.cn/vulnerability/show/cv_id/{vul_id}"
CNVD_DETAIL_URL = "https://www.cnvd.org.cn/flaw/show/{vul_id}"
DEFAULT_CNVD_RSS_URL = "https://www.cnvd.org.cn/rss.xml"

GITHUB_ADVISORY_API = "https://api.github.com/advisories"
REDHAT_CVE_API = "https://access.redhat.com/hydra/rest/securitydata/cve/{vul_id}.json"

# 厂商官方安全通告入口（仅提供链接，不抓取网页）
VENDOR_SECURITY_PAGES = {
    "nginx": "https://nginx.org/en/security_advisories.html",
    "apache": "https://httpd.apache.org/security/",
    "openssl": "https://www.openssl.org/news/vulnerabilities.html",
    "mysql": "https://www.oracle.com/security-alerts/",
    "php": "https://www.php.net/ChangeLog-8.php",
    "openssh": "https://www.openssh.com/security.html",
    "tomcat": "https://tomcat.apache.org/security.html",
}

USER_AGENT = "VulnAlertAssistant/1.0 (official API client; contact: local-user)"

NVD_NOTICE = "This product uses data from the NVD API but is not endorsed or certified by the NVD."
