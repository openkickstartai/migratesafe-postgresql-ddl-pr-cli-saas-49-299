# 🛡️ MigrateSafe — PostgreSQL Migration Risk Analyzer

Catch dangerous DDL **before** it hits production. MigrateSafe analyzes every SQL migration for lock contention, data loss risk, and downtime probability.

> One bad `ALTER TABLE` away from a 3am incident? Not anymore.

## 🚀 Quick Start

```bash
pip install -r requirements.txt

# Analyze a migration file
python migratesafe.py migrations/0042_add_index.sql

# With live DB stats for accurate lock estimates (Pro)
python migratesafe.py --dsn "postgresql://user:pass@host/db" migrations/*.sql

# Output markdown for PR comments
python migratesafe.py --format markdown migration.sql

# Fail CI only on critical issues
python migratesafe.py --fail-on critical migrations/*.sql
```

## 🔍 What It Catches

| Rule | Risk | Detection |
|------|------|-----------|
| MS001 | 🟠 HIGH | `CREATE INDEX` without `CONCURRENTLY` |
| MS002 | 🔴 CRITICAL | `ALTER COLUMN TYPE` (full table rewrite) |
| MS003 | 🔴 CRITICAL | `DROP TABLE` (irreversible data loss) |
| MS004 | 🟠 HIGH | `DROP COLUMN` (data loss) |
| MS005 | 🟠 HIGH | `ADD FOREIGN KEY` without `NOT VALID` |
| MS006 | 🟠 HIGH | `SET NOT NULL` (full table scan) |
| MS007 | 🟠 HIGH | `RENAME TABLE/COLUMN` (breaks queries) |
| MS008 | 🟡 MEDIUM | `ADD COLUMN DEFAULT` (rewrite on PG < 11) |

## 💰 Pricing

| Feature | Free | Pro $49/mo | Enterprise $299/mo |
|---------|------|-----------|--------------------|
| 8 DDL risk rules | ✅ | ✅ | ✅ |
| Text + JSON output | ✅ | ✅ | ✅ |
| CI exit codes | ✅ | ✅ | ✅ |
| Live DB connection | ❌ | ✅ | ✅ |
| Accurate lock time estimates | ❌ | ✅ | ✅ |
| Markdown PR comments | ❌ | ✅ | ✅ |
| SARIF for GitHub Security | ❌ | ✅ | ✅ |
| Slack/Teams alerts | ❌ | ❌ | ✅ |
| Auto-remediation suggestions | ❌ | ❌ | ✅ |
| Migration audit log & SOC2 | ❌ | ❌ | ✅ |
| SSO + team management | ❌ | ❌ | ✅ |

## 📊 Why Pay?

**One production incident from a bad migration costs $5,000–$50,000+** in downtime, lost revenue, and engineer time. MigrateSafe Pro at $49/mo pays for itself the first time it prevents a 20-minute table lock on your 50M-row users table.

- 🏦 **Banks & fintech**: A 30-second `ACCESS EXCLUSIVE` lock = failed transactions = regulatory scrutiny
- 🛒 **E-commerce**: A table rewrite during peak hours = lost sales
- 🏥 **Healthcare**: Downtime = compliance violation

## CI Integration

```yaml
# .github/workflows/migration-check.yml
- run: pip install -r requirements.txt
- run: python migratesafe.py --format markdown --fail-on high migrations/*.sql
```

## License

BSL 1.1 — Free for teams < 10 devs. Commercial license required for larger teams.
