from __future__ import annotations

import argparse
import unicodedata
from datetime import date, timedelta
from pathlib import Path

from config import DEFAULT_DB_PATH
from storage import TrafficDB, resolve_range


def fmt_bytes(n: int | float) -> str:
    v = max(0.0, float(n or 0))
    if v < 1024:
        return f"{v:.0f} B"
    if v < 1024 ** 2:
        return f"{v / 1024:.1f} KB"
    if v < 1024 ** 3:
        return f"{v / 1024 ** 2:.2f} MB"
    if v < 1024 ** 4:
        return f"{v / 1024 ** 3:.2f} GB"
    return f"{v / 1024 ** 4:.2f} TB"


def display_width(text: str) -> int:
    w = 0
    for ch in text:
        ea = unicodedata.east_asian_width(ch)
        if ea in ("W", "F"):
            w += 2
        elif unicodedata.combining(ch):
            continue
        else:
            w += 1
    return w


def pad(text: str, width: int, align: str = "left") -> str:
    dw = display_width(text)
    if dw > width:
        out = ""
        cur = 0
        for ch in text:
            cw = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
            if cur + cw > width - 1:
                break
            out += ch
            cur += cw
        text = out + "…"
        dw = display_width(text)
    spaces = max(0, width - dw)
    if align == "right":
        return (" " * spaces) + text
    return text + (" " * spaces)


def flow_label(flow_type: str, is_fallback: int) -> str:
    if is_fallback:
        return "漏网之鱼"
    if flow_type == "direct":
        return "直连"
    if flow_type == "reject":
        return "拦截"
    return "代理"


def main() -> int:
    parser = argparse.ArgumentParser(description="Proxy Traffic Lens CLI report")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database")
    parser.add_argument("--date", default=None, help="Anchor date YYYY-MM-DD (default: today)")
    parser.add_argument("--mode", choices=["day", "7d", "30d", "month"], default="day", help="Summary window")
    parser.add_argument("--days", type=int, default=0, help="Print daily totals for the last N days")
    parser.add_argument("--flow", choices=["direct", "proxy", "reject", "fallback"], default="", help="Filter flow")
    parser.add_argument("--fallback", action="store_true", help="Show top fallback domains and processes")
    parser.add_argument("--rule", default="", help="Drill down into rules matching substring")
    parser.add_argument("--top", type=int, default=20, help="Max rows to show")
    args = parser.parse_args()

    db_path = Path(args.db)
    if not db_path.exists():
        print(f"Database not found: {db_path}")
        print("Start the collector first: scripts\\start-background.ps1")
        return 1

    db = TrafficDB(db_path)
    try:
        if args.days > 0:
            end_d = date.fromisoformat(args.date) if args.date else date.today()
            start_d = end_d - timedelta(days=max(1, args.days) - 1)
            trend = db.get_trend_range(start_d.isoformat(), end_d.isoformat())
            print(f"=== 近 {args.days} 天每日汇总 ({start_d} ~ {end_d}) ===")
            print(
                f"{pad('日期', 12)} {pad('总计', 10, 'right')} {pad('直连', 10, 'right')} "
                f"{pad('直连%', 7, 'right')} {pad('代理', 10, 'right')} {pad('漏网之鱼', 10, 'right')}"
            )
            print("-" * 66)
            for d in reversed(trend):
                tot = d["total_bytes"]
                pct = f"{d['direct_bytes'] / tot * 100:.1f}%" if tot else "0.0%"
                print(
                    f"{pad(d['day'], 12)} {pad(fmt_bytes(tot), 10, 'right')} "
                    f"{pad(fmt_bytes(d['direct_bytes']), 10, 'right')} {pad(pct, 7, 'right')} "
                    f"{pad(fmt_bytes(d['proxy_bytes']), 10, 'right')} {pad(fmt_bytes(d['fallback_bytes']), 10, 'right')}"
                )
            return 0

        start_day, end_day, mode = resolve_range(args.mode, args.date)
        summary = db.get_summary(mode=mode, date_str=args.date)
        tot = summary["totals"]
        title = start_day if start_day == end_day else f"{start_day} ~ {end_day}"
        print(f"=== Proxy Traffic Lens · {title} ===")
        print(
            f"总流量: {fmt_bytes(tot['total_bytes'])} (↓ {fmt_bytes(tot['down_bytes'])} / ↑ {fmt_bytes(tot['up_bytes'])})"
        )
        print(
            f"直连:   {fmt_bytes(tot['direct_bytes'])} ({tot['direct_ratio']}%)  |  "
            f"代理: {fmt_bytes(tot['proxy_bytes'])} ({tot['proxy_ratio']}%)  |  "
            f"漏网之鱼: {fmt_bytes(tot['fallback_bytes'])} ({tot['fallback_ratio']}%)  |  "
            f"拦截: {fmt_bytes(tot['reject_bytes'])}"
        )
        if tot["unattributed_bytes"] > 1024:
            print(f"短连接未归因差额: {fmt_bytes(tot['unattributed_bytes'])}")
        print()

        if args.fallback:
            hosts = db.get_top_hosts(start_day, end_day, fallback_only=True, limit=args.top)
            print(f"--- 漏网之鱼 Top {len(hosts)} 域名 / 进程 ---")
            if not hosts:
                print("(无漏网之鱼流量)")
                return 0
            print(f"{pad('域名 / IP', 34)} {pad('进程', 20)} {pad('合计', 10, 'right')} {pad('连接', 6, 'right')}")
            print("-" * 74)
            for h in hosts:
                print(
                    f"{pad(h['host'], 34)} {pad(h['process_name'], 20)} "
                    f"{pad(fmt_bytes(h['total_bytes']), 10, 'right')} {pad(str(h['conn_count']), 6, 'right')}"
                )
            return 0

        if args.rule:
            needle = args.rule.lower()
            matched = [
                r
                for r in summary["rules"]
                if needle in r["rule_label"].lower() or needle in r["policy_group"].lower()
            ]
            if not matched:
                print(f"未找到匹配 '{args.rule}' 的规则。")
                return 0
            for r in matched[:3]:
                print(f"--- {r['rule_label']} ({r['policy_group']} · {fmt_bytes(r['total_bytes'])}) ---")
                dd = db.get_rule_drilldown(start_day, end_day, r["flow_type"], r["policy_group"], r["rule_label"], limit=args.top)
                print(f"{pad('域名 / IP', 34)} {pad('进程', 20)} {pad('合计', 10, 'right')} {pad('连接', 6, 'right')}")
                print("-" * 74)
                for h in dd["hosts"]:
                    print(
                        f"{pad(h['host'], 34)} {pad(h['process_name'], 20)} "
                        f"{pad(fmt_bytes(h['total_bytes']), 10, 'right')} {pad(str(h['conn_count']), 6, 'right')}"
                    )
                print()
            return 0

        rules = summary["rules"]
        if args.flow == "fallback":
            rules = [r for r in rules if r["is_fallback"]]
        elif args.flow in ("direct", "proxy", "reject"):
            rules = [r for r in rules if r["flow_type"] == args.flow]
        rules = rules[: args.top]

        if not rules:
            print("(当前筛选无记录)")
            return 0

        print(
            f"{pad('规则', 34)} {pad('流向', 8)} {pad('策略组', 16)} "
            f"{pad('合计', 10, 'right')} {pad('占比', 7, 'right')} {pad('连接', 6, 'right')}"
        )
        print("-" * 86)
        for r in rules:
            print(
                f"{pad(r['rule_label'], 34)} {pad(flow_label(r['flow_type'], r['is_fallback']), 8)} "
                f"{pad(r['policy_group'], 16)} {pad(fmt_bytes(r['total_bytes']), 10, 'right')} "
                f"{pad(str(r['share_pct']) + '%', 7, 'right')} {pad(str(r['conn_count']), 6, 'right')}"
            )
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
