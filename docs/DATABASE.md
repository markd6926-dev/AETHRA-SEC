# AETHRA-SEC — Database Design

## 1. One schema, two dialects

The schema is declared once, in Python, in `aethra/database/schema.py`, and
rendered to whichever dialect is in use.

```python
Table("alerts", [C("id", "bigpk"), C("severity", "varchar", 16), ...],
      foreign_keys=[ForeignKey(["host_id"], "hosts", on_delete="SET NULL")],
      indexes=[Index(["ts"]), Index(["severity"])])
```

MySQL is the production target. SQLite is the zero-install fallback for labs
without a database server. Generating both from one definition means they cannot
drift — a class of bug otherwise guaranteed the first time somebody adds a
column. A test asserts that every table and column appears in both renderings.

Committed DDL for reference: [`schema_mysql.sql`](schema_mysql.sql),
[`schema_sqlite.sql`](schema_sqlite.sql). Regenerate with:

```bash
python -m aethra.database.schema --dialect mysql --out docs/schema_mysql.sql
```

## 2. Entity overview

27 tables in seven groups.

```
IDENTITY                INVENTORY              ASSESSMENT
 roles                   hosts ◄──────────────  scans
  └ role_permissions       ▲                      └ scan_hosts
 permissions               │                          ├ ports
 users ──► user_sessions   │                          └ vulnerabilities
   │                       │
   │        MONITORING     │              DETECTION
   │         capture_sessions             alerts ──────► threats
   │           ├ packets ──┘                               ├ threat_evidence
   │           ├ flows                                     └ threat_mitigations
   │           └ traffic_stats                                    │
   │                                       KNOWLEDGE              │
   │                                        mitigations ◄─────────┘
   │
   └──► logs · audit_logs · reports · notifications · detection_feedback
        settings · system_status · metrics
```

## 3. Table reference

### Identity and access

| Table | Purpose | Key columns |
|---|---|---|
| `roles` | ADMIN and USER ship built in | `name` UNIQUE |
| `permissions` | 26 fine-grained capability codes | `code` UNIQUE, `category` |
| `role_permissions` | Grant matrix | UNIQUE(`role_id`,`permission_id`) |
| `users` | Operator accounts | `username` UNIQUE, `password_hash`, `failed_attempts`, `locked_until` |
| `user_sessions` | Live sessions with expiry | `token` UNIQUE, `expires_at`, `is_active` |

`users.password_hash` stores a self-describing hash (`$2b$…` bcrypt or
`$scrypt$…`), never a plaintext or bare digest. `failed_attempts` and
`locked_until` live in the database rather than in memory so a lockout survives
an application restart — otherwise restarting the app is a brute-force bypass.

### Inventory

`hosts` is the persistent asset register: one row per address ever observed,
retained when the host goes offline so that *disappearances* are visible.
`first_seen` is never overwritten by a later scan; `upsert()` also refuses to
blank a known OS or MAC with an empty value from a lighter scan profile.

### Assessment

| Table | Grain |
|---|---|
| `scans` | one Nmap execution |
| `scan_hosts` | one host within one scan |
| `ports` | one port on one host in one scan |
| `vulnerabilities` | one finding, linked to the port and host that produced it |

Scan results are kept per-scan rather than only as current state, which is what
makes scan comparison — "which ports opened since Tuesday?" — a query rather than
a re-scan.

### Monitoring

| Table | Grain | Volume |
|---|---|---|
| `capture_sessions` | one capture run | low |
| `packets` | one packet's **metadata** | very high |
| `flows` | one conversation, aggregated | medium |
| `traffic_stats` | one-second rollup | ~86 400/day |

**Payloads are never stored.** `packets` holds addresses, ports, protocol,
length, TTL, flags and a summary line — enough for analysis, without turning the
database into a store of other people's content. This is a deliberate privacy
decision for a platform that runs on shared laboratory networks.

`packets` is by far the largest table and has the shortest default retention
(7 days). `traffic_stats` exists so the dashboard's throughput graph does not
have to aggregate millions of packet rows on every refresh.

### Detection and correlation

`alerts` holds output from both Snort and the built-in heuristics, distinguished
by `source`. `threats` holds correlated findings — the output of the correlation
engine, and the only table that answers "what is actually happening".

The three signal booleans on `threats` are the heart of the model:

```sql
scan_signal     BOOLEAN  -- vulnerability assessment contributed
traffic_signal  BOOLEAN  -- traffic monitoring contributed
ids_signal      BOOLEAN  -- intrusion detection contributed
confidence      INT      -- derived from how many of the above are true
```

`threat_evidence` records each contributing signal individually, with its
source table and row id, so the UI can show its working rather than asking the
operator to trust a score.

### Knowledge base

`mitigations` is keyed by `threat_key` — the same key the correlation engine
emits. That shared vocabulary is what makes a detection become a recommendation
with no glue code between them. `threat_mitigations` links them and tracks
`applied`, `applied_by`, `applied_at`, turning the next report into a record of
work done rather than a list of problems.

### Records and operations

| Table | Notes |
|---|---|
| `logs` | application log; purgeable |
| `audit_logs` | who did what, with before/after JSON; **never purged from inside the app** |
| `reports` | generated files with checksums |
| `settings` | typed key/value with a sensitivity flag |
| `system_status` | health time series behind the dashboard |
| `metrics` | performance metrics over windows |
| `detection_feedback` | analyst verdicts — the only ground truth for accuracy |
| `notifications` | per-user alert queue |

The asymmetry between `logs` and `audit_logs` is intentional. An operator who
can delete the record of their own actions defeats the purpose of having one,
so the log purge deliberately does not touch the audit trail.

## 4. Referential integrity

Foreign keys use a deliberate mix:

| Policy | Where | Reasoning |
|---|---|---|
| `ON DELETE CASCADE` | `ports` → `scan_hosts` → `scans`, `packets` → `capture_sessions` | Children have no meaning without the parent |
| `ON DELETE SET NULL` | anything → `users`, `alerts` → `hosts` | Deleting a user must not erase the security history they generated |
| `ON DELETE RESTRICT` | `users` → `roles` | A role in use cannot be removed |

SQLite enforces these too: `PRAGMA foreign_keys = ON` is set on every connection.

## 5. Indexing

Indexes follow the queries the UI actually issues every few seconds.

```sql
-- dashboard: "alerts today by severity"
KEY ix_alerts_ts (ts), KEY ix_alerts_severity (severity)
-- alert search by attacker
KEY ix_alerts_src_ip (src_ip), KEY ix_alerts_dst_ip (dst_ip)
-- correlation: "recent alerts for this pair"
KEY ix_alerts_status (status), KEY ix_alerts_threat_id (threat_id)
-- packet search and the traffic graph
KEY ix_packets_capture_id_ts (capture_id, ts)
KEY ix_packets_src_ip (src_ip), KEY ix_packets_protocol (protocol)
-- threat queue
KEY ix_threats_status (status), KEY ix_threats_severity (severity)
```

A test asserts these exist, because an index quietly dropped during a refactor
shows up as a dashboard that gets slower every week rather than as a failure.

## 6. Normalisation, and where it is deliberately relaxed

The schema is in third normal form with three considered exceptions:

**Denormalised counters** — `scans.hosts_up`, `scans.ports_open`,
`hosts.open_port_count`, `threats.alert_count`. Recomputing these on every
dashboard refresh would mean aggregating the largest tables in the database five
times a minute. They are maintained transactionally where they are written.

**Duplicated address columns** — `scan_hosts.ip_address` exists even though
`host_id` points at `hosts`. Scan results must remain readable exactly as
observed even if the inventory row is later merged or removed.

**JSON columns** — `evidence_json`, `details_json`, `before_json`/`after_json`,
`summary_json`. These hold genuinely schemaless payloads whose shape varies per
rule and per action. Normalising them would mean a table per rule type.
Everything queried or filtered on is a real column.

## 7. Data lifecycle

| Data | Default retention | Configurable at |
|---|---|---|
| Packet metadata | 7 days | `retention.packets_days` |
| Traffic rollups | 7 days | same |
| Application logs | 90 days | `retention.logs_days` |
| Alerts | 180 days | `retention.alerts_days` |
| Health samples | 30 days | fixed |
| Scans, threats, reports | indefinite | manual |
| **Audit trail** | **indefinite** | not purgeable in-app |

Retention runs hourly from `HealthService`, and on demand from
Settings → Maintenance.

## 8. Setup

```bash
# MySQL
mysql -u root -p
CREATE DATABASE aethra_sec CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'aethra'@'localhost' IDENTIFIED BY 'a-strong-password';
GRANT ALL PRIVILEGES ON aethra_sec.* TO 'aethra'@'localhost';
FLUSH PRIVILEGES;

# then, from the project root
python -m aethra.database.bootstrap --seed
```

`bootstrap` creates the schema, seeds roles, permissions, the two default
accounts and the 28-entry knowledge base. `--seed` additionally generates a
deterministic demo dataset — 8 hosts, 4 scans, 1 500 packets, 220 alerts and 10
correlated threats — every row stamped `SIMULATED`, so the dashboard is
meaningful on first launch without anyone mistaking it for a real network.

`--reset` drops everything first. Backups are taken from
Settings → Maintenance, or `BackupService.backup()`.
