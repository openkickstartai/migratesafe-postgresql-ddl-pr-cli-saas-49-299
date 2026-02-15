"""MigrateSafe core analyzer — PostgreSQL DDL risk rules engine."""
import re
from dataclasses import dataclass
from typing import List, Dict


@dataclass
class Finding:
    rule_id: str
    risk_level: str
    statement: str
    message: str
    lock_type: str = "NONE"
    estimated_lock_ms: int = 0
    data_loss: bool = False
    remediation: str = ""


RULES = [
    {"id": "MS001", "pat": r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY)",
     "risk": "high", "lock": "ACCESS EXCLUSIVE", "ms": 5000,
     "msg": "CREATE INDEX without CONCURRENTLY blocks all writes",
     "fix": "Use CREATE INDEX CONCURRENTLY"},
    {"id": "MS002", "pat": r"ALTER\s+TABLE\s+\S+\s+ALTER\s+COLUMN\s+\S+\s+(?:SET\s+DATA\s+)?TYPE",
     "risk": "critical", "lock": "ACCESS EXCLUSIVE", "ms": 30000,
     "msg": "ALTER COLUMN TYPE rewrites entire table",
     "fix": "Add new column, backfill data, then swap with rename"},
    {"id": "MS003", "pat": r"DROP\s+TABLE", "risk": "critical",
     "lock": "ACCESS EXCLUSIVE", "ms": 100, "loss": True,
     "msg": "DROP TABLE causes irreversible data loss",
     "fix": "Rename table first, drop after verification period"},
    {"id": "MS004", "pat": r"ALTER\s+TABLE\s+\S+\s+DROP\s+COLUMN",
     "risk": "high", "lock": "ACCESS EXCLUSIVE", "ms": 500, "loss": True,
     "msg": "DROP COLUMN causes data loss",
     "fix": "Mark column unused first, drop in later migration"},
    {"id": "MS005", "pat": r"ALTER\s+TABLE\s+\S+\s+ADD\s+CONSTRAINT\s+\S+\s+FOREIGN\s+KEY",
     "risk": "high", "lock": "SHARE ROW EXCLUSIVE", "ms": 10000,
     "msg": "Adding FK validates entire table blocking writes",
     "fix": "ADD CONSTRAINT ... NOT VALID, then VALIDATE CONSTRAINT separately"},
    {"id": "MS006", "pat": r"ALTER\s+TABLE\s+\S+\s+ALTER\s+COLUMN\s+\S+\s+SET\s+NOT\s+NULL",
     "risk": "high", "lock": "ACCESS EXCLUSIVE", "ms": 15000,
     "msg": "SET NOT NULL scans entire table to verify no nulls",
     "fix": "Add CHECK constraint NOT VALID, validate, then SET NOT NULL (PG12+)"},
    {"id": "MS007", "pat": r"ALTER\s+TABLE\s+\S+\s+RENAME",
     "risk": "high", "lock": "ACCESS EXCLUSIVE", "ms": 50,
     "msg": "RENAME breaks application queries",
     "fix": "Create view with old name for backward compatibility"},
    {"id": "MS008", "pat": r"ALTER\s+TABLE\s+\S+\s+ADD\s+COLUMN\s+\S+\s+\S+.*DEFAULT",
     "risk": "medium", "lock": "ACCESS EXCLUSIVE", "ms": 100,
     "msg": "ADD COLUMN with DEFAULT rewrites table in PG < 11",
     "fix": "Verify PG >= 11, or add column then backfill default separately"},
]


def split_sql(sql: str) -> List[str]:
    sql = re.sub(r"--.*$", "", sql, flags=re.MULTILINE)
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    return [s.strip() for s in sql.split(";") if s.strip()]


def extract_table(stmt: str) -> str:
    patterns = [
        r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(\S+)",
        r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(\S+)",
        r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?\S+\s+ON\s+(\S+)",
    ]
    for p in patterns:
        m = re.search(p, stmt, re.IGNORECASE)
        if m:
            return m.group(1).strip('"').split("(")[0].lower()
    return ""


def analyze(sql: str, table_stats: Dict = None) -> List[Finding]:
    stats = table_stats or {}
    findings = []
    for stmt in split_sql(sql):
        upper = stmt.upper()
        table = extract_table(stmt)
        rows = stats.get(table, {}).get("rows", 0)
        for r in RULES:
            if re.search(r["pat"], upper):
                ms = r["ms"]
                if rows > 0:
                    ms = max(50, int(ms * rows / 100000))
                findings.append(Finding(
                    rule_id=r["id"], risk_level=r["risk"], statement=stmt[:120],
                    message=r["msg"], lock_type=r["lock"], estimated_lock_ms=ms,
                    data_loss=r.get("loss", False), remediation=r["fix"]))
    return findings
