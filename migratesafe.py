#!/usr/bin/env python3
"""MigrateSafe CLI — PostgreSQL Migration Risk Analyzer."""
import argparse
import json
import sys
from typing import List
from analyzer import analyze, Finding

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
ICONS = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def fetch_table_stats(dsn: str) -> dict:
    try:
        import psycopg2
        conn = psycopg2.connect(dsn)
        cur = conn.cursor()
        cur.execute("SELECT relname, n_live_tup FROM pg_stat_user_tables")
        stats = {row[0]: {"rows": row[1]} for row in cur.fetchall()}
        conn.close()
        return stats
    except Exception as e:
        print(f"Warning: DB connection failed: {e}", file=sys.stderr)
        return {}


def format_text(findings: List[Finding]) -> str:
    if not findings:
        return "MigrateSafe: No risks detected!"
    lines = [f"\nMigrateSafe found {len(findings)} issue(s):\n"]
    for f in findings:
        icon = ICONS.get(f.risk_level, "?")
        lines.append(f"{icon} [{f.rule_id}] {f.risk_level.upper()}: {f.message}")
        lines.append(f"   SQL: {f.statement}")
        lines.append(f"   Lock: {f.lock_type} (~{f.estimated_lock_ms}ms)")
        if f.data_loss:
            lines.append("   DATA LOSS RISK")
        lines.append(f"   Fix: {f.remediation}\n")
    return "\n".join(lines)


def format_markdown(findings: List[Finding]) -> str:
    if not findings:
        return "## MigrateSafe: No risks detected"
    lines = [f"## MigrateSafe: {len(findings)} risk(s)\n",
             "| Risk | Rule | Lock Type | Est. Time | Issue |",
             "|------|------|-----------|-----------|-------|"]
    for f in findings:
        icon = ICONS.get(f.risk_level, "?")
        loss = " (DATA LOSS)" if f.data_loss else ""
        lines.append(f"| {icon} {f.risk_level} | {f.rule_id} | "
                     f"{f.lock_type} | ~{f.estimated_lock_ms}ms | {f.message}{loss} |")
    lines.append("\n### Remediations\n")
    for f in findings:
        lines.append(f"- **{f.rule_id}**: {f.remediation}")
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(prog="migratesafe",
                                description="PostgreSQL Migration Risk Analyzer")
    p.add_argument("files", nargs="+", help="SQL migration file(s) to analyze")
    p.add_argument("--dsn", help="PostgreSQL DSN for live table stats (Pro)")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   default="high", help="Exit non-zero if any finding >= this level")
    args = p.parse_args()
    stats = fetch_table_stats(args.dsn) if args.dsn else {}
    all_findings: List[Finding] = []
    for path in args.files:
        with open(path) as fh:
            all_findings.extend(analyze(fh.read(), stats))
    if args.format == "json":
        print(json.dumps([f.__dict__ for f in all_findings], indent=2))
    elif args.format == "markdown":
        print(format_markdown(all_findings))
    else:
        print(format_text(all_findings))
    threshold = RISK_ORDER[args.fail_on]
    if any(RISK_ORDER.get(f.risk_level, 3) <= threshold for f in all_findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
