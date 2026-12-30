from __future__ import annotations

import sqlite3
import threading
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS daily_totals (
    day TEXT PRIMARY KEY,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    direct_up INTEGER NOT NULL DEFAULT 0,
    direct_down INTEGER NOT NULL DEFAULT 0,
    proxy_up INTEGER NOT NULL DEFAULT 0,
    proxy_down INTEGER NOT NULL DEFAULT 0,
    reject_up INTEGER NOT NULL DEFAULT 0,
    reject_down INTEGER NOT NULL DEFAULT 0,
    fallback_up INTEGER NOT NULL DEFAULT 0,
    fallback_down INTEGER NOT NULL DEFAULT 0,
    core_up INTEGER NOT NULL DEFAULT 0,
    core_down INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_rules (
    day TEXT NOT NULL,
    flow_type TEXT NOT NULL,
    is_fallback INTEGER NOT NULL DEFAULT 0,
    policy_group TEXT NOT NULL,
    rule_label TEXT NOT NULL,
    raw_rule TEXT NOT NULL DEFAULT '',
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    conn_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, flow_type, policy_group, rule_label)
);

CREATE TABLE IF NOT EXISTS daily_rule_hosts (
    day TEXT NOT NULL,
    flow_type TEXT NOT NULL,
    policy_group TEXT NOT NULL,
    rule_label TEXT NOT NULL,
    host TEXT NOT NULL,
    process_name TEXT NOT NULL,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    conn_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, flow_type, policy_group, rule_label, host, process_name)
);

CREATE TABLE IF NOT EXISTS daily_nodes (
    day TEXT NOT NULL,
    flow_type TEXT NOT NULL,
    policy_group TEXT NOT NULL,
    outbound_node TEXT NOT NULL,
    up_bytes INTEGER NOT NULL DEFAULT 0,
    down_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, flow_type, policy_group, outbound_node)
);

CREATE TABLE IF NOT EXISTS hourly_totals (
    day TEXT NOT NULL,
    hour INTEGER NOT NULL,
    direct_bytes INTEGER NOT NULL DEFAULT 0,
    proxy_bytes INTEGER NOT NULL DEFAULT 0,
    fallback_bytes INTEGER NOT NULL DEFAULT 0,
    reject_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, hour)
);

CREATE INDEX IF NOT EXISTS idx_daily_rules_day ON daily_rules(day);
CREATE INDEX IF NOT EXISTS idx_daily_rule_hosts_lookup
    ON daily_rule_hosts(day, flow_type, policy_group, rule_label);
CREATE INDEX IF NOT EXISTS idx_daily_rule_hosts_day ON daily_rule_hosts(day);
"""


def _parse_iso_day(date_str: str | None) -> date:
    if date_str:
        try:
            return date.fromisoformat(date_str.strip())
        except ValueError:
            pass
    return date.today()


def resolve_range(mode: str = "day", date_str: str | None = None) -> tuple[str, str, str]:
    m = (mode or "day").strip().lower()
    anchor = _parse_iso_day(date_str)
    if m == "7d":
        start = anchor - timedelta(days=6)
        return start.isoformat(), anchor.isoformat(), "7d"
    if m == "30d":
        start = anchor - timedelta(days=29)
        return start.isoformat(), anchor.isoformat(), "30d"
    if m == "month":
        start = anchor.replace(day=1)
        return start.isoformat(), anchor.isoformat(), "month"
    return anchor.isoformat(), anchor.isoformat(), "day"


class TrafficDB:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        self._conn = self._open_conn()
        self.init_db()

    def _open_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _read_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def init_db(self) -> None:
        with self._write_lock:
            self._conn.executescript(SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._write_lock:
            self._conn.close()

    def flush_batch(self, batch: dict[str, Any]) -> None:
        if not batch:
            return
        totals = batch.get("daily_totals") or {}
        rules = batch.get("daily_rules") or {}
        hosts = batch.get("daily_rule_hosts") or {}
        nodes = batch.get("daily_nodes") or {}
        hourly = batch.get("hourly_totals") or {}
        if not (totals or rules or hosts or nodes or hourly):
            return

        now_iso = datetime.now().isoformat(timespec="seconds")
        with self._write_lock:
            with self._conn:
                for day, v in totals.items():
                    self._conn.execute(
                        """
                        INSERT INTO daily_totals (
                            day, up_bytes, down_bytes,
                            direct_up, direct_down,
                            proxy_up, proxy_down,
                            reject_up, reject_down,
                            fallback_up, fallback_down,
                            core_up, core_down,
                            updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(day) DO UPDATE SET
                            up_bytes = up_bytes + excluded.up_bytes,
                            down_bytes = down_bytes + excluded.down_bytes,
                            direct_up = direct_up + excluded.direct_up,
                            direct_down = direct_down + excluded.direct_down,
                            proxy_up = proxy_up + excluded.proxy_up,
                            proxy_down = proxy_down + excluded.proxy_down,
                            reject_up = reject_up + excluded.reject_up,
                            reject_down = reject_down + excluded.reject_down,
                            fallback_up = fallback_up + excluded.fallback_up,
                            fallback_down = fallback_down + excluded.fallback_down,
                            core_up = core_up + excluded.core_up,
                            core_down = core_down + excluded.core_down,
                            updated_at = excluded.updated_at
                        """,
                        (
                            day,
                            v["up_bytes"],
                            v["down_bytes"],
                            v["direct_up"],
                            v["direct_down"],
                            v["proxy_up"],
                            v["proxy_down"],
                            v["reject_up"],
                            v["reject_down"],
                            v["fallback_up"],
                            v["fallback_down"],
                            v["core_up"],
                            v["core_down"],
                            now_iso,
                        ),
                    )

                for (day, flow_type, policy_group, rule_label), v in rules.items():
                    self._conn.execute(
                        """
                        INSERT INTO daily_rules (
                            day, flow_type, is_fallback, policy_group, rule_label,
                            raw_rule, up_bytes, down_bytes, conn_count
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(day, flow_type, policy_group, rule_label) DO UPDATE SET
                            is_fallback = MAX(is_fallback, excluded.is_fallback),
                            raw_rule = CASE WHEN raw_rule = '' THEN excluded.raw_rule ELSE raw_rule END,
                            up_bytes = up_bytes + excluded.up_bytes,
                            down_bytes = down_bytes + excluded.down_bytes,
                            conn_count = conn_count + excluded.conn_count
                        """,
                        (
                            day,
                            flow_type,
                            v["is_fallback"],
                            policy_group,
                            rule_label,
                            v["raw_rule"],
                            v["up_bytes"],
                            v["down_bytes"],
                            v["conn_count"],
                        ),
                    )

                for (day, flow_type, policy_group, rule_label, host, process_name), v in hosts.items():
                    self._conn.execute(
                        """
                        INSERT INTO daily_rule_hosts (
                            day, flow_type, policy_group, rule_label, host, process_name,
                            up_bytes, down_bytes, conn_count
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(day, flow_type, policy_group, rule_label, host, process_name) DO UPDATE SET
                            up_bytes = up_bytes + excluded.up_bytes,
                            down_bytes = down_bytes + excluded.down_bytes,
                            conn_count = conn_count + excluded.conn_count
                        """,
                        (
                            day,
                            flow_type,
                            policy_group,
                            rule_label,
                            host,
                            process_name,
                            v["up_bytes"],
                            v["down_bytes"],
                            v["conn_count"],
                        ),
                    )

                for (day, flow_type, policy_group, outbound_node), v in nodes.items():
                    self._conn.execute(
                        """
                        INSERT INTO daily_nodes (
                            day, flow_type, policy_group, outbound_node, up_bytes, down_bytes
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(day, flow_type, policy_group, outbound_node) DO UPDATE SET
                            up_bytes = up_bytes + excluded.up_bytes,
                            down_bytes = down_bytes + excluded.down_bytes
                        """,
                        (
                            day,
                            flow_type,
                            policy_group,
                            outbound_node,
                            v["up_bytes"],
                            v["down_bytes"],
                        ),
                    )

                for (day, hour), v in hourly.items():
                    self._conn.execute(
                        """
                        INSERT INTO hourly_totals (
                            day, hour, direct_bytes, proxy_bytes, fallback_bytes, reject_bytes
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(day, hour) DO UPDATE SET
                            direct_bytes = direct_bytes + excluded.direct_bytes,
                            proxy_bytes = proxy_bytes + excluded.proxy_bytes,
                            fallback_bytes = fallback_bytes + excluded.fallback_bytes,
                            reject_bytes = reject_bytes + excluded.reject_bytes
                        """,
                        (
                            day,
                            hour,
                            v["direct_bytes"],
                            v["proxy_bytes"],
                            v["fallback_bytes"],
                            v["reject_bytes"],
                        ),
                    )

    def list_days(self) -> list[str]:
        conn = self._read_conn()
        try:
            rows = conn.execute("SELECT day FROM daily_totals ORDER BY day DESC").fetchall()
            return [str(r["day"]) for r in rows]
        finally:
            conn.close()

    def get_trend_range(self, start_day: str, end_day: str) -> list[dict[str, Any]]:
        conn = self._read_conn()
        try:
            rows = conn.execute(
                """
                SELECT day, up_bytes, down_bytes,
                       direct_up + direct_down AS direct_bytes,
                       proxy_up + proxy_down AS proxy_bytes,
                       reject_up + reject_down AS reject_bytes,
                       fallback_up + fallback_down AS fallback_bytes,
                       core_up + core_down AS core_bytes
                FROM daily_totals
                WHERE day BETWEEN ? AND ?
                ORDER BY day ASC
                """,
                (start_day, end_day),
            ).fetchall()
            by_day = {str(r["day"]): dict(r) for r in rows}
        finally:
            conn.close()

        cur = _parse_iso_day(start_day)
        end = _parse_iso_day(end_day)
        out: list[dict[str, Any]] = []
        while cur <= end:
            key = cur.isoformat()
            row = by_day.get(key)
            if row:
                up = int(row["up_bytes"] or 0)
                down = int(row["down_bytes"] or 0)
                out.append(
                    {
                        "day": key,
                        "up_bytes": up,
                        "down_bytes": down,
                        "total_bytes": up + down,
                        "direct_bytes": int(row["direct_bytes"] or 0),
                        "proxy_bytes": int(row["proxy_bytes"] or 0),
                        "reject_bytes": int(row["reject_bytes"] or 0),
                        "fallback_bytes": int(row["fallback_bytes"] or 0),
                        "core_bytes": int(row["core_bytes"] or 0),
                    }
                )
            else:
                out.append(
                    {
                        "day": key,
                        "up_bytes": 0,
                        "down_bytes": 0,
                        "total_bytes": 0,
                        "direct_bytes": 0,
                        "proxy_bytes": 0,
                        "reject_bytes": 0,
                        "fallback_bytes": 0,
                        "core_bytes": 0,
                    }
                )
            cur += timedelta(days=1)
        return out

    def get_summary(self, mode: str = "day", date_str: str | None = None) -> dict[str, Any]:
        start_day, end_day, norm_mode = resolve_range(mode, date_str)
        conn = self._read_conn()
        try:
            tot_row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(up_bytes), 0) AS up_bytes,
                    COALESCE(SUM(down_bytes), 0) AS down_bytes,
                    COALESCE(SUM(direct_up), 0) AS direct_up,
                    COALESCE(SUM(direct_down), 0) AS direct_down,
                    COALESCE(SUM(proxy_up), 0) AS proxy_up,
                    COALESCE(SUM(proxy_down), 0) AS proxy_down,
                    COALESCE(SUM(reject_up), 0) AS reject_up,
                    COALESCE(SUM(reject_down), 0) AS reject_down,
                    COALESCE(SUM(fallback_up), 0) AS fallback_up,
                    COALESCE(SUM(fallback_down), 0) AS fallback_down,
                    COALESCE(SUM(core_up), 0) AS core_up,
                    COALESCE(SUM(core_down), 0) AS core_down,
                    MAX(updated_at) AS updated_at
                FROM daily_totals
                WHERE day BETWEEN ? AND ?
                """,
                (start_day, end_day),
            ).fetchone()

            up_bytes = int(tot_row["up_bytes"] or 0)
            down_bytes = int(tot_row["down_bytes"] or 0)
            attributed_total = up_bytes + down_bytes
            direct_up = int(tot_row["direct_up"] or 0)
            direct_down = int(tot_row["direct_down"] or 0)
            proxy_up = int(tot_row["proxy_up"] or 0)
            proxy_down = int(tot_row["proxy_down"] or 0)
            reject_up = int(tot_row["reject_up"] or 0)
            reject_down = int(tot_row["reject_down"] or 0)
            fallback_up = int(tot_row["fallback_up"] or 0)
            fallback_down = int(tot_row["fallback_down"] or 0)
            core_total = int(tot_row["core_up"] or 0) + int(tot_row["core_down"] or 0)
            direct_total = direct_up + direct_down
            proxy_total = proxy_up + proxy_down
            reject_total = reject_up + reject_down
            fallback_total = fallback_up + fallback_down
            unattributed = max(0, core_total - attributed_total)

            denom = attributed_total or 1
            totals = {
                "up_bytes": up_bytes,
                "down_bytes": down_bytes,
                "total_bytes": attributed_total,
                "direct_up": direct_up,
                "direct_down": direct_down,
                "direct_bytes": direct_total,
                "proxy_up": proxy_up,
                "proxy_down": proxy_down,
                "proxy_bytes": proxy_total,
                "reject_up": reject_up,
                "reject_down": reject_down,
                "reject_bytes": reject_total,
                "fallback_up": fallback_up,
                "fallback_down": fallback_down,
                "fallback_bytes": fallback_total,
                "core_total": core_total,
                "unattributed_bytes": unattributed,
                "direct_ratio": round(direct_total / denom * 100, 1) if attributed_total else 0.0,
                "proxy_ratio": round(proxy_total / denom * 100, 1) if attributed_total else 0.0,
                "reject_ratio": round(reject_total / denom * 100, 1) if attributed_total else 0.0,
                "fallback_ratio": round(fallback_total / denom * 100, 1) if attributed_total else 0.0,
                "updated_at": str(tot_row["updated_at"] or ""),
            }

            rule_rows = conn.execute(
                """
                SELECT
                    flow_type,
                    MAX(is_fallback) AS is_fallback,
                    policy_group,
                    rule_label,
                    MAX(raw_rule) AS raw_rule,
                    SUM(up_bytes) AS up_bytes,
                    SUM(down_bytes) AS down_bytes,
                    SUM(conn_count) AS conn_count
                FROM daily_rules
                WHERE day BETWEEN ? AND ?
                GROUP BY flow_type, policy_group, rule_label
                ORDER BY (SUM(up_bytes) + SUM(down_bytes)) DESC
                """,
                (start_day, end_day),
            ).fetchall()

            rules: list[dict[str, Any]] = []
            group_acc: dict[tuple[str, str], dict[str, Any]] = {}
            for r in rule_rows:
                ru = int(r["up_bytes"] or 0)
                rd = int(r["down_bytes"] or 0)
                rt = ru + rd
                ft = str(r["flow_type"])
                pg = str(r["policy_group"])
                fb = int(r["is_fallback"] or 0)
                rules.append(
                    {
                        "flow_type": ft,
                        "is_fallback": fb,
                        "policy_group": pg,
                        "rule_label": str(r["rule_label"]),
                        "raw_rule": str(r["raw_rule"] or ""),
                        "up_bytes": ru,
                        "down_bytes": rd,
                        "total_bytes": rt,
                        "conn_count": int(r["conn_count"] or 0),
                        "share_pct": round(rt / denom * 100, 1) if attributed_total else 0.0,
                    }
                )
                gk = (ft, pg)
                g_entry = group_acc.setdefault(
                    gk,
                    {
                        "flow_type": ft,
                        "policy_group": pg,
                        "is_fallback": 0,
                        "up_bytes": 0,
                        "down_bytes": 0,
                        "total_bytes": 0,
                        "conn_count": 0,
                    },
                )
                g_entry["is_fallback"] = max(g_entry["is_fallback"], fb)
                g_entry["up_bytes"] += ru
                g_entry["down_bytes"] += rd
                g_entry["total_bytes"] += rt
                g_entry["conn_count"] += int(r["conn_count"] or 0)

            policy_groups = sorted(group_acc.values(), key=lambda x: x["total_bytes"], reverse=True)
            for g in policy_groups:
                g["share_pct"] = round(g["total_bytes"] / denom * 100, 1) if attributed_total else 0.0

            node_rows = conn.execute(
                """
                SELECT
                    flow_type,
                    policy_group,
                    outbound_node,
                    SUM(up_bytes) AS up_bytes,
                    SUM(down_bytes) AS down_bytes
                FROM daily_nodes
                WHERE day BETWEEN ? AND ?
                GROUP BY flow_type, policy_group, outbound_node
                ORDER BY (SUM(up_bytes) + SUM(down_bytes)) DESC
                """,
                (start_day, end_day),
            ).fetchall()
            nodes = [
                {
                    "flow_type": str(r["flow_type"]),
                    "policy_group": str(r["policy_group"]),
                    "outbound_node": str(r["outbound_node"]),
                    "up_bytes": int(r["up_bytes"] or 0),
                    "down_bytes": int(r["down_bytes"] or 0),
                    "total_bytes": int(r["up_bytes"] or 0) + int(r["down_bytes"] or 0),
                }
                for r in node_rows
            ]

            hourly: list[dict[str, Any]] = []
            if norm_mode == "day":
                h_rows = conn.execute(
                    """
                    SELECT hour, direct_bytes, proxy_bytes, fallback_bytes, reject_bytes
                    FROM hourly_totals
                    WHERE day = ?
                    ORDER BY hour ASC
                    """,
                    (start_day,),
                ).fetchall()
                by_h = {int(r["hour"]): r for r in h_rows}
                for h in range(24):
                    r = by_h.get(h)
                    hourly.append(
                        {
                            "hour": h,
                            "direct_bytes": int(r["direct_bytes"] or 0) if r else 0,
                            "proxy_bytes": int(r["proxy_bytes"] or 0) if r else 0,
                            "fallback_bytes": int(r["fallback_bytes"] or 0) if r else 0,
                            "reject_bytes": int(r["reject_bytes"] or 0) if r else 0,
                        }
                    )
        finally:
            conn.close()

        if norm_mode == "day":
            trend_start = (_parse_iso_day(end_day) - timedelta(days=13)).isoformat()
            trend = self.get_trend_range(trend_start, end_day)
        else:
            trend = self.get_trend_range(start_day, end_day)

        return {
            "mode": norm_mode,
            "start_day": start_day,
            "end_day": end_day,
            "totals": totals,
            "hourly": hourly,
            "trend": trend,
            "rules": rules,
            "policy_groups": policy_groups,
            "nodes": nodes,
        }

    def get_rule_drilldown(
        self,
        start_day: str,
        end_day: str,
        flow_type: str,
        policy_group: str,
        rule_label: str,
        limit: int = 60,
    ) -> dict[str, Any]:
        conn = self._read_conn()
        try:
            raw_row = conn.execute(
                """
                SELECT MAX(raw_rule) AS raw_rule, MAX(is_fallback) AS is_fallback
                FROM daily_rules
                WHERE day BETWEEN ? AND ? AND flow_type = ? AND policy_group = ? AND rule_label = ?
                """,
                (start_day, end_day, flow_type, policy_group, rule_label),
            ).fetchone()
            rows = conn.execute(
                """
                SELECT
                    host,
                    process_name,
                    SUM(up_bytes) AS up_bytes,
                    SUM(down_bytes) AS down_bytes,
                    SUM(conn_count) AS conn_count
                FROM daily_rule_hosts
                WHERE day BETWEEN ? AND ? AND flow_type = ? AND policy_group = ? AND rule_label = ?
                GROUP BY host, process_name
                ORDER BY (SUM(up_bytes) + SUM(down_bytes)) DESC
                LIMIT ?
                """,
                (start_day, end_day, flow_type, policy_group, rule_label, max(1, min(limit, 500))),
            ).fetchall()
            hosts = [
                {
                    "host": str(r["host"]),
                    "process_name": str(r["process_name"]),
                    "up_bytes": int(r["up_bytes"] or 0),
                    "down_bytes": int(r["down_bytes"] or 0),
                    "total_bytes": int(r["up_bytes"] or 0) + int(r["down_bytes"] or 0),
                    "conn_count": int(r["conn_count"] or 0),
                }
                for r in rows
            ]
            return {
                "start_day": start_day,
                "end_day": end_day,
                "flow_type": flow_type,
                "policy_group": policy_group,
                "rule_label": rule_label,
                "is_fallback": int(raw_row["is_fallback"] or 0) if raw_row else 0,
                "raw_rule": str(raw_row["raw_rule"] or "") if raw_row else "",
                "hosts": hosts,
            }
        finally:
            conn.close()

    def get_top_hosts(
        self,
        start_day: str,
        end_day: str,
        flow_type: str = "",
        policy_group: str = "",
        fallback_only: bool = False,
        search: str = "",
        limit: int = 80,
    ) -> list[dict[str, Any]]:
        conn = self._read_conn()
        try:
            where = ["h.day BETWEEN ? AND ?"]
            params: list[Any] = [start_day, end_day]
            if flow_type in ("direct", "proxy", "reject"):
                where.append("h.flow_type = ?")
                params.append(flow_type)
            if policy_group:
                where.append("h.policy_group = ?")
                params.append(policy_group)
            if fallback_only:
                where.append("COALESCE(r.is_fallback, 0) = 1")
            if search.strip():
                like = f"%{search.strip()}%"
                where.append("(h.host LIKE ? OR h.process_name LIKE ? OR h.rule_label LIKE ? OR h.policy_group LIKE ?)")
                params.extend([like, like, like, like])
            params.append(max(1, min(limit, 1000)))

            sql = f"""
                SELECT
                    h.host,
                    h.process_name,
                    h.flow_type,
                    MAX(COALESCE(r.is_fallback, 0)) AS is_fallback,
                    h.policy_group,
                    h.rule_label,
                    SUM(h.up_bytes) AS up_bytes,
                    SUM(h.down_bytes) AS down_bytes,
                    SUM(h.conn_count) AS conn_count
                FROM daily_rule_hosts h
                LEFT JOIN daily_rules r
                  ON r.day = h.day
                 AND r.flow_type = h.flow_type
                 AND r.policy_group = h.policy_group
                 AND r.rule_label = h.rule_label
                WHERE {' AND '.join(where)}
                GROUP BY h.host, h.process_name, h.flow_type, h.policy_group, h.rule_label
                ORDER BY (SUM(h.up_bytes) + SUM(h.down_bytes)) DESC
                LIMIT ?
            """
            rows = conn.execute(sql, params).fetchall()
            return [
                {
                    "host": str(r["host"]),
                    "process_name": str(r["process_name"]),
                    "flow_type": str(r["flow_type"]),
                    "is_fallback": int(r["is_fallback"] or 0),
                    "policy_group": str(r["policy_group"]),
                    "rule_label": str(r["rule_label"]),
                    "up_bytes": int(r["up_bytes"] or 0),
                    "down_bytes": int(r["down_bytes"] or 0),
                    "total_bytes": int(r["up_bytes"] or 0) + int(r["down_bytes"] or 0),
                    "conn_count": int(r["conn_count"] or 0),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def get_export_rows(
        self,
        scope: str,
        start_day: str,
        end_day: str,
        flow_type: str = "",
        fallback_only: bool = False,
    ) -> list[dict[str, Any]]:
        if scope == "hosts":
            return self.get_top_hosts(
                start_day,
                end_day,
                flow_type=flow_type,
                fallback_only=fallback_only,
                limit=1000,
            )
        summary = self.get_summary("day" if start_day == end_day else "30d", end_day)
        # Re-query directly for exact start_day..end_day
        conn = self._read_conn()
        try:
            where = ["day BETWEEN ? AND ?"]
            params: list[Any] = [start_day, end_day]
            if flow_type in ("direct", "proxy", "reject"):
                where.append("flow_type = ?")
                params.append(flow_type)
            if fallback_only:
                where.append("is_fallback = 1")
            rows = conn.execute(
                f"""
                SELECT
                    flow_type,
                    MAX(is_fallback) AS is_fallback,
                    policy_group,
                    rule_label,
                    SUM(up_bytes) AS up_bytes,
                    SUM(down_bytes) AS down_bytes,
                    SUM(up_bytes) + SUM(down_bytes) AS total_bytes,
                    SUM(conn_count) AS conn_count
                FROM daily_rules
                WHERE {' AND '.join(where)}
                GROUP BY flow_type, policy_group, rule_label
                ORDER BY total_bytes DESC
                """,
                params,
            ).fetchall()
            _ = summary
            return [dict(r) for r in rows]
        finally:
            conn.close()
