# -*- coding: utf-8 -*-
"""SQLite 本地持久化层。

所有拉取到的漏洞均入库，重启不丢失。
INSERT OR IGNORE 保证同一 vul_id 只记录一次，用户已读状态不会被覆盖。
"""

import json
import sqlite3
import threading
from typing import Dict, List, Optional

from .models import Vulnerability, now_str


class Database:
    def __init__(self, path: str, logger=None):
        self.path = path
        self.logger = logger
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            # WAL + NORMAL：读写并发更好，落盘开销更低（异常断电最多丢最后一事务，可接受）
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            # 缓存与内存映射：20 万条 / 1GB 级库避免频繁磁盘 I/O
            self.conn.execute("PRAGMA cache_size=-65536")     # 64 MB 页缓存
            self.conn.execute("PRAGMA temp_store=MEMORY")     # 排序/临时表走内存
            self.conn.execute("PRAGMA mmap_size=268435456")   # 256 MB 内存映射
            self.conn.execute("PRAGMA busy_timeout=10000")
            self._create_tables()
            self.conn.commit()

    def _create_tables(self) -> None:
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                vul_id        TEXT PRIMARY KEY,
                source        TEXT NOT NULL,
                title         TEXT DEFAULT '',
                severity      TEXT DEFAULT '未知',
                published     TEXT DEFAULT '',
                vendor        TEXT DEFAULT '',
                product       TEXT DEFAULT '',
                description   TEXT DEFAULT '',
                scope         TEXT DEFAULT '',
                cause         TEXT DEFAULT '',
                fix_solution  TEXT DEFAULT '',
                mitigation    TEXT DEFAULT '',
                reference_url TEXT DEFAULT '',
                detail_url    TEXT DEFAULT '',
                raw_json      TEXT DEFAULT '',
                is_read       INTEGER DEFAULT 0,
                created_at    TEXT DEFAULT ''
            )
        """)
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vul_source ON vulnerabilities(source)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vul_published ON vulnerabilities(published DESC)"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vul_severity ON vulnerabilities(severity)"
        )
        # 20 万条以上时这两个索引是关键：
        # - 未读统计：未读通常只占少数，部分索引让它从全表扫描降到毫秒级
        # - 列表排序：published + vul_id 复合索引覆盖 ORDER BY，避免临时 B 树排序
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vul_unread ON vulnerabilities(is_read) WHERE is_read=0"
        )
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_vul_pub_id ON vulnerabilities(published DESC, vul_id DESC)"
        )
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS fetch_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                message TEXT DEFAULT '',
                count INTEGER DEFAULT 0
            )
        """)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT DEFAULT ''
            )
        """)
        # 描述译文缓存：按漏洞编号持久化，避免重复消耗翻译接口免费额度
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS translations (
                vul_id      TEXT PRIMARY KEY,
                translated  TEXT DEFAULT '',
                created_at  TEXT DEFAULT ''
            )
        """)

    # ---------- 漏洞记录 ----------
    _COLUMNS = (
        "vul_id", "source", "title", "severity", "published", "vendor", "product",
        "description", "scope", "cause", "fix_solution", "mitigation",
        "reference_url", "detail_url", "raw_json", "is_read", "created_at",
    )
    # 详情展示所需字段（排除 raw_json 大字段，避免每次点击读取几 KB~20KB 文本）
    _DETAIL_COLUMNS = tuple(c for c in _COLUMNS if c != "raw_json")
    # 列表展示所需字段（更精简：只有表格用到的 8 列）
    _LIST_COLUMNS = (
        "vul_id", "source", "title", "severity", "published", "vendor", "product", "is_read",
    )

    def upsert_many(self, items: List[Vulnerability]) -> List[Vulnerability]:
        """批量写入，返回真正新增的记录列表（用于判断哪些需要提醒）。"""
        if not items:
            return []
        added_items = []
        sql = (
            "INSERT OR IGNORE INTO vulnerabilities ("
            + ",".join(self._COLUMNS) + ") VALUES ("
            + ",".join("?" for _ in self._COLUMNS) + ")"
        )
        with self._lock:
            try:
                for item in items:
                    if not item.created_at:
                        item.created_at = now_str()
                    values = [
                        getattr(item, col) if col != "raw_json"
                        else str(item.raw_json or "")[:20000]
                        for col in self._COLUMNS
                    ]
                    cur = self.conn.execute(sql, values)
                    if max(cur.rowcount, 0) > 0:
                        added_items.append(item)
                self.conn.commit()
            except sqlite3.Error as exc:
                self.conn.rollback()
                if self.logger:
                    self.logger.error("写入数据库失败: %s", exc)
                return []
        return added_items

    def _build_where(
        self,
        severity: str = "",
        source: str = "",
        keyword: str = "",
        time_range: str = "全部",
        keyword_filter: Optional[List[str]] = None,
    ) -> tuple:
        """构造筛选 WHERE 子句，返回 (sql_fragment, params)。供 query/count 复用。"""
        clauses: List[str] = []
        params: List[str] = []

        if severity and severity != "全部":
            clauses.append("severity = ?")
            params.append(severity)
        if source and source != "全部":
            clauses.append("source = ?")
            params.append(source)
        if keyword:
            kw = f"%{keyword.strip()}%"
            clauses.append(
                "(vul_id LIKE ? OR title LIKE ? OR vendor LIKE ? OR product LIKE ?)"
            )
            params.extend([kw, kw, kw, kw])
        if time_range == "今日":
            clauses.append("date(published) = date('now','localtime')")
        elif time_range == "近7天":
            clauses.append("date(published) >= date('now','localtime','-7 days')")

        if keyword_filter:
            sub = []
            for kw in keyword_filter:
                sub.append("(vul_id LIKE ? OR title LIKE ? OR vendor LIKE ? OR product LIKE ?)")
                pattern = f"%{kw.strip()}%"
                params.extend([pattern] * 4)
            clauses.append("(" + " OR ".join(sub) + ")")

        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        return where, params

    def query(
        self,
        severity: str = "",
        source: str = "",
        keyword: str = "",
        time_range: str = "全部",
        keyword_filter: Optional[List[str]] = None,
        limit: int = 0,
        offset: int = 0,
        columns: Optional[tuple] = None,
    ) -> List[Vulnerability]:
        """按条件查询，按发布时间倒序。limit<=0 表示不限制条数。

        默认只取详情字段，不读 raw_json 大字段（20 万条库里这是主要体积来源）。
        ORDER BY 使用 published + vul_id，与 idx_vul_pub_id 复合索引匹配，
        避免大库上的临时 B 树排序。
        """
        cols = columns if columns is not None else self._DETAIL_COLUMNS
        where, params = self._build_where(
            severity, source, keyword, time_range, keyword_filter
        )
        sql = (
            "SELECT " + ",".join(cols) + " FROM vulnerabilities" + where
            + " ORDER BY published DESC, vul_id DESC"
        )
        if limit > 0:
            sql += " LIMIT ? OFFSET ?"
            params.extend([str(limit), str(offset)])
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [Vulnerability.from_row(r) for r in rows]

    def query_light(
        self,
        severity: str = "",
        source: str = "",
        keyword: str = "",
        time_range: str = "全部",
        keyword_filter: Optional[List[str]] = None,
        limit: int = 0,
        offset: int = 0,
    ) -> List[Vulnerability]:
        """列表专用查询：只取表格 8 列，进一步减少 I/O 与对象构造开销。"""
        return self.query(
            severity=severity, source=source, keyword=keyword,
            time_range=time_range, keyword_filter=keyword_filter,
            limit=limit, offset=offset, columns=self._LIST_COLUMNS,
        )

    def count_query(
        self,
        severity: str = "",
        source: str = "",
        keyword: str = "",
        time_range: str = "全部",
        keyword_filter: Optional[List[str]] = None,
    ) -> int:
        """返回当前筛选条件下的总条数（不受 limit 影响）。"""
        where, params = self._build_where(
            severity, source, keyword, time_range, keyword_filter
        )
        with self._lock:
            return int(self.conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities" + where, params
            ).fetchone()[0])

    def get(self, vul_id: str) -> Optional[Vulnerability]:
        """按编号取详情。排除 raw_json 大字段，点击漏洞时不再读取几 KB 原始数据。"""
        with self._lock:
            row = self.conn.execute(
                "SELECT " + ",".join(self._DETAIL_COLUMNS)
                + " FROM vulnerabilities WHERE vul_id = ?", (vul_id,)
            ).fetchone()
        return Vulnerability.from_row(row) if row else None

    def mark_read(self, vul_id: str) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE vulnerabilities SET is_read = 1 WHERE vul_id = ?", (vul_id,)
            )
            self.conn.commit()

    def mark_all_read(self) -> None:
        with self._lock:
            self.conn.execute("UPDATE vulnerabilities SET is_read = 1")
            self.conn.commit()

    def unread_count(self) -> int:
        with self._lock:
            return int(self.conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities WHERE is_read = 0"
            ).fetchone()[0])

    def total_count(self) -> int:
        with self._lock:
            return int(self.conn.execute(
                "SELECT COUNT(*) FROM vulnerabilities"
            ).fetchone()[0])

    def earliest_published(self, source: str = "") -> str:
        """返回指定来源最早的发布时间（本地时间字符串），用于历史补全找缺口。"""
        with self._lock:
            if source:
                row = self.conn.execute(
                    "SELECT MIN(published) FROM vulnerabilities WHERE source = ? AND published <> ''",
                    (source,),
                ).fetchone()
            else:
                row = self.conn.execute(
                    "SELECT MIN(published) FROM vulnerabilities WHERE published <> ''"
                ).fetchone()
        return str(row[0]) if row and row[0] else ""

    def clear_history(self, vul_id: str = "") -> None:
        with self._lock:
            if vul_id:
                self.conn.execute(
                    "DELETE FROM vulnerabilities WHERE vul_id = ?", (vul_id,)
                )
            else:
                self.conn.execute("DELETE FROM vulnerabilities")
                self.conn.execute("DELETE FROM translations")
            self.conn.commit()

    # ---------- 译文缓存 ----------
    def get_translation(self, vul_id: str) -> str:
        with self._lock:
            row = self.conn.execute(
                "SELECT translated FROM translations WHERE vul_id = ?", (vul_id,)
            ).fetchone()
        return str(row[0]) if row else ""

    def save_translation(self, vul_id: str, translated: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO translations (vul_id, translated, created_at) VALUES (?,?,?)",
                (vul_id, str(translated), now_str()),
            )
            self.conn.commit()

    # ---------- 时区迁移 ----------
    def migrate_published_timezone(self) -> int:
        """把旧版本按 UTC 误存的发布时间修正为本地时间。

        v1.0.4 之前 parse_iso_time 对 NVD 返回的无时区时间不做转换，
        导致库里 published 存的是 UTC。这里用 raw_json 里的官方原始值
        重新解析（assume_utc=True），精确且幂等，可重复执行不重复偏移。
        返回修正的记录数。
        """
        import json as _json
        from .models import parse_iso_time

        with self._lock:
            rows = self.conn.execute(
                "SELECT vul_id, published, raw_json FROM vulnerabilities "
                "WHERE raw_json <> '' AND raw_json IS NOT NULL"
            ).fetchall()
            changed = 0
            for vul_id, published, raw in rows:
                try:
                    data = _json.loads(raw)
                except (ValueError, TypeError):
                    continue
                raw_pub = data.get("published") if isinstance(data, dict) else None
                if not raw_pub:
                    continue
                fixed = parse_iso_time(raw_pub, assume_utc=True)
                if fixed and fixed != published:
                    self.conn.execute(
                        "UPDATE vulnerabilities SET published = ? WHERE vul_id = ?",
                        (fixed, vul_id),
                    )
                    changed += 1
            if changed:
                self.conn.commit()
            return changed

    # ---------- 拉取日志与元数据 ----------
    def add_fetch_log(self, source: str, status: str, message: str, count: int = 0) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO fetch_log (ts, source, status, message, count) VALUES (?,?,?,?,?)",
                (now_str(), source, status, message[:500], count),
            )
            self.conn.commit()

    def fetch_logs(self, limit: int = 100):
        with self._lock:
            return self.conn.execute(
                "SELECT * FROM fetch_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass
