# AETHRA-SEC — Architecture

## 1. Design goals

The platform exists to replace a workflow, not a tool. A student using Nmap,
Wireshark and Snort separately ends up with three windows and no synthesis; the
correlation between them lives only in their head. AETHRA-SEC's architecture is
shaped by four commitments that follow from that:

| Commitment | Consequence in the code |
|---|---|
| One picture, not three lists | A correlation engine sits above the three tool adapters and is the only thing that produces `threats` |
| Never lie about provenance | Every record carries `source_mode`; simulated data is badged in the UI and stamped in the database |
| A missing tool degrades, never blocks | Each integration is behind an adapter that reports availability and has a simulator sibling |
| Detection without response is half a product | Every threat gets mitigation guidance attached before it is shown |

## 2. Layers

Strict downward dependency. Nothing ever calls upward.

```
┌───────────────────────────────────────────────────────────────┐
│  aethra/ui/            CustomTkinter views, widgets, dialogs   │
│                        Renders only. Never touches the DB.     │
├───────────────────────────────────────────────────────────────┤
│  aethra/services/      Permission checks, audit writes,        │
│                        orchestration, report assembly          │
├───────────────────────────────────────────────────────────────┤
│  aethra/engines/       scanning · packet · detection ·         │
│                        correlation · mitigation                │
├───────────────────────────────────────────────────────────────┤
│  aethra/database/      Repositories — the only SQL in the app  │
├───────────────────────────────────────────────────────────────┤
│  aethra/core/          Config · EventBus · logging · service   │
│  aethra/models/        lifecycle · constants                   │
│  aethra/utils/                                                 │
└───────────────────────────────────────────────────────────────┘
```

**Why this split.** The rule "only repositories write SQL" is what makes the
data layer auditable — you can review every query in one directory. The rule
"only services check permissions" means a new view cannot accidentally expose an
admin action, because the permission check lives on the far side of the call it
has to make. The rule "views render only" is what allows the whole UI to be
replaced (with a web front end, say) without touching a line of security logic.

## 3. The event bus and the threading model

This is the most important structural decision in the platform.

Every engine that produces data runs on its own daemon thread. Tk is not thread
safe: a widget touched from a capture thread running at 3 000 packets per second
corrupts the widget tree, usually in a way that manifests as an unrelated crash
minutes later.

The rule, enforced in exactly one place:

> Engines publish to the `EventBus`. The main window owns an `EventQueue` and
> drains it from the Tk main loop with `after()`. No engine ever holds a
> reference to a widget.

```
  capture thread ─┐
  IDS thread ─────┼──► EventBus ──► EventQueue(bounded) ──► MainWindow._pump_events
  scan thread ────┤                                          (Tk main loop, 200 ms)
  health thread ──┘                                                │
                                                                   ▼
                                                    view.handle_events(batch)
```

Three details matter:

**The queue is bounded and drops the oldest.** When a consumer falls behind, the
publisher must never block — a slow table redraw cannot be allowed to stall
packet capture. Dropped events are counted so the UI can report honestly rather
than silently losing data.

**Views receive a batch, not a callback per event.** At high packet rates,
one widget update per packet would be thousands of updates per second.
`handle_events(events)` lets a view coalesce.

**Publication is rate-limited at the source.** The capture engine publishes at
most ~60 packets/second to the bus regardless of capture rate; the full stream
goes to a ring buffer the table reads directly. The live view stays responsive
and nothing is lost.

## 4. Integration adapters

Each external tool has the same three-part shape:

```
BaseAdapter (abstract)          ← the contract everything downstream uses
├── RealAdapter                 ← wraps python-nmap / PyShark / Snort socket
└── SimulatedAdapter            ← generates structurally identical output
        build_adapter(cfg)      ← picks one, honouring the configured mode
```

Both siblings return the *same dictionary shape*, so no code below the adapter
branches on which one ran. What did run is recorded as `source_mode` on every
row written and surfaced through `Platform.simulated_subsystems()`.

| Subsystem | Real | Simulated |
|---|---|---|
| Scanning | `NmapAdapter` (python-nmap) | `SimulatedNmapAdapter` — deterministic per target, so scan comparison works |
| Capture | `PySharkSource` (tshark) | `SimulatedSource` — background traffic plus 8 scripted attack windows |
| Detection | `SnortSocketClient` / `SnortLogTailClient` | `SimulatedSnortClient` — replays a realistic rule corpus |
| Database | MySQL (pooled) | SQLite (identical schema, generated from one source) |

Privilege degradation is handled explicitly rather than by failing: an
unprivileged Nmap run drops `-O`/`-sS`, substitutes `-sT`, completes, and
returns a `warning` the UI surfaces.

## 5. Detection: two independent opinions

```
   packets ──┬──► CaptureEngine ──► TrafficAnalyzer (flows, rates, baseline)
             │
             └──► HeuristicEngine ──┐
                                    ├──► IDSEngine.ingest() ──► alerts table
   Snort socket ──► SnortClient ────┘                              │
                                                                   ▼
                                                        CorrelationEngine
```

Snort is signature-based: it catches what somebody has written a rule for. The
twelve built-in detectors are behavioural: they watch rate, ratio and fan-out and
fire on the *shape* of traffic. Running both is what makes the correlation
engine's confidence score meaningful, and it means intrusion detection still
functions in a lab where Snort was never installed.

Both producers emit the same alert dictionary and flow through
`IDSEngine.ingest()`, which enriches (categorise → context-aware severity → host
linkage), persists, and publishes. The `source` column preserves which found it.

## 6. Correlation: the actual product

A rule looks at evidence from more than one subsystem and decides what it means
together.

```
        SCAN                    TRAFFIC                   IDS
   "port 22 is open"    "412 SSH attempts/min"    "brute-force signature"
          │                       │                        │
          └───────────────────────┴────────────────────────┘
                                  ▼
                         CorrelationRule.evaluate()
                                  ▼
                          ThreatCandidate
                    confidence = f(signal_count)
                    risk = f(severity, corroboration, context)
                                  ▼
                    deduplicate by identity key
                                  ▼
                  create OR update existing threat
                                  ▼
                    attach mitigation guidance
```

**Confidence is earned by corroboration**, not asserted:

| Signals | Confidence | Interpretation |
|---|---|---|
| 1 | ~45 % | A lead. Check it. |
| 2 | ~72 % | A finding. |
| 3 | ~92 % | Act on it. |

**Deduplication is as important as detection.** A ten-minute brute force
produces hundreds of alerts. Without deduplication that becomes hundreds of
"threats" and the analyst learns to ignore the threat list — the classic way a
SOC tool becomes useless. Instead the engine recognises the ongoing attack by its
identity key (`threat_key | src | dst | port`) and updates the existing row:
counts rise, severity escalates, `last_seen` extends. One attack, one row, a
rising risk score.

Threats that go quiet for six hours and were never escalated above MEDIUM are
auto-resolved with a note, so the queue reflects current reality.

## 7. Class structure (principal types)

```
core/
  AppConfig            dataclass tree; ini < environment
  EventBus / EventQueue
  BackgroundService    start/pause/resume/stop + state machine
  ServiceRegistry      ordered start-up, reverse shutdown

database/
  schema.TABLES        27 Table definitions → MySQL and SQLite DDL
  Database             pooled MySQL / thread-local SQLite, %s translation
  RepositoryBundle     20 repositories in one injectable object

engines/
  ScanEngine           ScanRequest → Nmap → risk.assess_* → persistence
  risk.Assessment      score, severity, action, vulnerabilities, threat_keys
  CaptureEngine        capture thread + stats thread + batched writes
  TrafficAnalyzer      flows, rates, rolling baseline, top-talkers
  HeuristicEngine      12 Detector subclasses
  IDSEngine            Snort reader thread + heuristic hook → alerts
  CorrelationEngine    7 CorrelationRule subclasses → threats
  MitigationRecommender  scoring + placeholder substitution

services/
  Platform             composition root; owns everything
  AuthService          login, lockout, RBAC, audit
  _GuardedService      permission + session + audit plumbing
  DashboardService     one snapshot per refresh
  ReportService        5 report types × 3 formats

ui/
  Theme                palette, spacing, typography tokens
  MainWindow           shell, nav, event pump, status bar
  BaseView             14 subclasses
  DataTable            themed ttk.Treeview with adaptive columns
  ChartBase            5 canvas chart types
```

## 8. Start-up and shutdown ordering

Order is deliberate and enforced by `Platform`:

```
START                                 SHUTDOWN (reverse)
1. database                           1. cancel running scan
2. repositories + knowledge base      2. registry.stop_all() — producers first
3. correlation engine ◄── must be     3. logout + audit
     subscribed BEFORE alerts flow    4. close orphaned capture sessions
4. health monitor                     5. close database
5. capture + IDS (wired together)
```

Correlation starting first is not cosmetic: subscribe after the IDS and the
first alerts of every session are recorded but never correlated.

## 9. Failure handling philosophy

| Failure | Response |
|---|---|
| Missing external tool | Degrade that subsystem to simulation, badge it, keep running |
| MySQL unreachable | Fall back to SQLite, warn on the dashboard, keep running |
| Subscriber raises | Logged; other subscribers still receive the event |
| Engine cycle raises | Service enters ERROR, backs off, retries, recovers to RUNNING |
| Snort connection drops | Reconnect loop; heuristics keep detecting meanwhile |
| Repository write fails | Counted as dropped, logged, capture continues |
| Chart cannot render | Draws an empty-state message; the view still loads |
| A view fails to build | Toast; the rest of the console stays usable |

The consistent principle: a monitoring platform that stops monitoring because
one component failed is worse than one that keeps going and says so.

## 10. Extension points

The structure anticipates the obvious next steps:

- **ML-based detection** — add a `Detector` subclass; `HeuristicEngine` picks it up.
- **New correlation logic** — add a `CorrelationRule`; register in `DEFAULT_RULES`.
- **CVE enrichment** — extend `risk.VULNERABLE_VERSIONS`, or add a lookup service the
  `ScanEngine` consults before persisting.
- **SIEM forwarding** — subscribe to `Topic.ALERT_RAISED` and `THREAT_RAISED`; no
  engine changes needed.
- **Automated firewall response** — subscribe to `THREAT_RAISED`, act on
  `risk_score` and `confidence`. The confidence score exists partly so that such
  an action can be gated safely.
- **A different front end** — the UI layer is the only thing that would change.
