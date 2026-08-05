# AETHRA-SEC — Implementation Plan

The order the platform was built in, why that order, and what remains.

## Build sequence

Each phase produces something runnable and testable. Nothing is built on top of
an untested foundation.

### Phase 1 — Core infrastructure

`aethra/core/`, `aethra/utils/`

Configuration (ini < environment, type-coerced, tolerant of typos), the
thread-safe event bus, logging with a database sink, the `BackgroundService`
lifecycle, and the constant vocabulary — `Severity`, `AttackCategory`,
`Permission`, `Topic` — that every later layer shares.

*Why first:* the event bus and service lifecycle are load-bearing. Building
engines before them means retrofitting threading into working code, which is how
race conditions get shipped.

**Exit criterion:** 84 tests covering severity coercion, config precedence,
bus back-pressure, service state transitions and the password policy.

### Phase 2 — Data layer

`aethra/database/`, `aethra/models/`

Single-source schema generator rendering both MySQL and SQLite, connection
facade with placeholder translation, 20 repositories, domain models, and the
bootstrap/seed tooling.

*Why second:* everything above stores something. Building the schema once from a
Python definition — rather than maintaining two hand-written SQL files — removes
an entire category of drift bug before it can occur.

**Exit criterion:** schema executes on both dialects; a test asserts every table
and column exists in both renderings; 58 repository tests.

### Phase 3 — Security engines

`aethra/engines/`

In dependency order: risk scoring → Nmap adapter → scan engine → packet source →
traffic analyser → capture engine → categoriser → heuristics → Snort client →
IDS engine → correlation rules → correlation engine → knowledge base →
recommender.

*Why this order:* risk scoring has no dependencies and everything scanning-side
needs it. The correlation engine needs all three producers to exist before it
has anything to correlate.

Each integration was built as adapter + simulator together, not real-first. That
ordering matters: writing the simulator second tends to produce something shaped
around the real implementation's quirks rather than around the contract.

**Exit criterion:** end-to-end run in simulation — scan completes, capture feeds
heuristics, heuristics fire, correlation raises threats with narratives and
attached mitigations. 90 tests.

### Phase 4 — Services

`aethra/services/`

Authentication with lockout and audit, permission-checked facades over each
engine, dashboard aggregation, health monitoring and retention, backup/restore,
and the `Platform` composition root.

*Why here:* engines deliberately know nothing about who asked. Adding permission
checks at this layer, rather than inside the engines, is what lets a service be
reused by a future non-GUI front end without re-implementing security.

**Exit criterion:** 76 tests including role-boundary tests for every guarded
operation.

### Phase 5 — Reporting

`aethra/reporting/`, `ReportService`

CSV and Excel exporters, matplotlib chart rendering, the ReportLab PDF builder,
and five report types across three formats.

**Exit criterion:** every type × format combination generates a non-empty file
with a checksum.

### Phase 6 — Interface

`aethra/ui/`

Theme tokens → widget library → charts → data table → login → main window shell
→ 14 views.

*Why last:* the UI is the only layer with no downstream dependants, so building
it last means it is written against interfaces that are already proven rather
than against interfaces that are still moving.

**Exit criterion:** all 14 views build and render under a headless X server
without error.

### Phase 7 — Verification and documentation

Full suite, visual verification of every view, and the six design documents.

---

## What verification actually found

Testing and visual inspection surfaced seven defects that no amount of careful
writing would have caught. They are listed because "the tests pass" is only
meaningful if the tests once failed.

| # | Defect | Impact | Fix |
|---|---|---|---|
| 1 | `assess_host` discarded per-port findings when the caller had pre-scored the ports | 52 vulnerabilities reported as 3 | Collect findings from both port and host assessments, then de-duplicate |
| 2 | `is_private()` treated 203.0.113.0/24 and 198.51.100.0/24 as internal | Every textbook "external attacker" address scored as an internal compromise — inverting the risk calculation on exactly the addresses a student uses | Added `is_internal()` covering only RFC 1918, loopback, link-local and ULA |
| 3 | Malware narrative attributed the destination's hostname to the source | Reports named the wrong machine as infected | Split `host` and `src_host` in the correlation context; added `label_for()`/`os_for()` |
| 4 | Password policy accepted `Password123!` | One of the most-guessed strings in every credential list passed the "common password" check | `_is_common()` strips trailing decorations and leet substitutions and tests the root |
| 5 | "DOS ICMP echo request flood" classified as HTTP_FLOOD | ICMP floods mis-categorised, so the wrong mitigation was recommended | Widened the ICMP pattern to allow words between protocol and "flood"; narrowed HTTP's to require HTTP context |
| 6 | Unauthenticated calls raised `SessionExpired` | Told operators their session expired when they had never signed in; the UI's sign-out response was a no-op loop | `enforce_session()` distinguishes "no session" from "lapsed session" |
| 7 | Chart labels and table columns clipped without ellipsis | "Reconnaissance" rendered as "connaissance"; "CRITICAL" as "CRITICA", indistinguishable from a real value | Measure text with `font.measure()` rather than estimating; adaptive column widths with header-derived minimums |

Defects 2, 4, 5 and 6 are security-relevant. Defect 2 in particular would have
made the platform actively misleading in the exact scenario it is built to
teach.

---

## Test strategy

308 tests, all running against a temporary SQLite database with every
integration forced to simulation. The suite needs no network, no privileges and
no external tool.

| Module | Tests | Focus |
|---|---|---|
| `test_core.py` | 84 | Config precedence, bus back-pressure, service lifecycle, crypto, validators |
| `test_database.py` | 58 | Dialect parity, index coverage, FK policy, repository behaviour |
| `test_engines.py` | 90 | Risk scoring judgement, detector thresholds, categorisation, correlation confidence |
| `test_services.py` | 76 | Auth, role boundaries, reporting, platform lifecycle |

Tests assert *judgement*, not just execution. Examples:

- Twenty benign web ports must not outrank one Telnet.
- A ten-minute brute force must produce one threat row, not hundreds.
- The login form must return identical messages for unknown user and wrong
  password, so it cannot be used to enumerate accounts.
- Removing the last administrator must be refused.
- Detection accuracy must report "not measurable" with no analyst verdicts,
  rather than a fabricated 100%.
- Simulated data must be stamped `SIMULATED` on every row.

```bash
python -m pytest tests/ -q          # full suite, ~2 minutes
python -m pytest tests/ -q -k auth  # one area
python main.py --check              # environment readiness, no GUI
```

---

## Deployment to a laboratory

**Instructor workstation** (full capability):

```powershell
# 1. Tools
choco install nmap wireshark        # or install manually; Npcap for Windows
# 2. Database
mysql -u root -p < docs/schema_mysql.sql
# 3. Platform
pip install -r requirements.txt
copy config\settings.example.ini config\settings.ini
python -m aethra.database.bootstrap --seed
python main.py                      # as Administrator, for capture
```

**Student machines** (no install, teaching mode):

```bash
pip install -r requirements.txt
python -m aethra.database.bootstrap --seed
python main.py
```

Everything runs in simulation with SQLite. The workflow is complete and clearly
badged as generated.

**Shared lab database:** point every student's `[database]` section at one MySQL
server, give each student their own USER account, and the audit trail records
who ran what.

---

## Known limitations

Stated plainly, because a capstone that claims no limitations is not credible.

1. **Single-node.** No distributed sensors. A remote Snort can be consumed over
   TCP, but the platform runs on one machine.
2. **Packet metadata only.** Payloads are never stored — a deliberate privacy
   decision on shared lab networks, but it means deep payload forensics must be
   done in Wireshark.
3. **Correlation is rule-based.** Seven hand-written rules. Novel multi-stage
   attacks that do not match a rule fall through to the generic path.
4. **Detection accuracy depends on analyst verdicts.** With no verdicts recorded
   the metrics are unavailable rather than estimated. This is honest but means
   the figures require deliberate effort to populate.
5. **Version matching is a curated table, not a CVE feed.** No live NVD lookup,
   so a very recent vulnerability will not be recognised.
6. **No automated response.** Mitigations are recommended, never applied.
   Deliberate for a teaching platform, where an automated firewall change is a
   good way to lose access to the lab.
7. **Tk table performance.** `ttk.Treeview` is fine to tens of thousands of rows;
   the live packet table is capped at 2 000 for this reason.
8. **MySQL pooling assumes a local server.** No read replicas or failover.

---

## Planned extensions

Ordered by ratio of value to effort.

| Extension | Approach | Effort |
|---|---|---|
| CVE enrichment | NVD API lookup by CPE, cached in a new table; extend `risk.py` | Medium |
| ML anomaly detection | New `Detector` subclass over `TrafficAnalyzer` features; `HeuristicEngine` picks it up automatically | Medium |
| SIEM forwarding | Subscribe to `ALERT_RAISED`/`THREAT_RAISED`, emit CEF or syslog. No engine changes | Low |
| Scheduled scans | A `BackgroundService` that calls `ScanService` on a cron expression | Low |
| Automated firewall response | Subscribe to `THREAT_RAISED`, gate on `confidence >= 90` and `risk >= 85`. The confidence score exists partly to make this safe | Medium |
| Distributed sensors | Agent publishing to a central bus over TLS; the adapter contract already abstracts the source | High |
| Multi-tenant labs | Add a `tenant_id` scope through the repository layer | High |

Each of these is an addition at an existing extension point rather than a
restructuring — which was the point of the layering.
