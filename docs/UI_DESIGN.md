# AETHRA-SEC — Interface Design

## 1. Design brief

The interface has one job: let an operator answer "is anything wrong, and what
do I do about it?" without opening a second window.

Three constraints follow:

**Severity must read at a glance.** The palette is deliberately desaturated
everywhere except severity, so the only saturated colour on screen is a finding
that needs attention. Severity is never carried by colour alone — every badge
also carries the word, and red and orange differ in lightness as well as hue, so
the interface remains usable with the most common forms of colour-vision
deficiency.

**Live must actually be live.** Numbers update from the event stream between
refreshes, not only on a timer. But a capture at 3 000 pps must not make the
window unusable, which shapes the whole event architecture.

**Never present generated data as an observation.** Simulated subsystems are
badged on the dashboard, in the status bar, on the scan detail, and stamped into
every database row.

## 2. Shell layout

```
┌────────────┬──────────────────────────────────────────────────────────┐
│ AETHRA-SEC │  Threat Analysis                     [SEVERE] ⟳ 🔔7  SA  │  62px
│ SOC Console│  Correlated findings with evidence…                      │
├────────────┼──────────────────────────────────────────────────────────┤
│ OPERATIONS │                                                          │
│  Dashboard │                                                          │
│  Vuln Scan │                  active view                             │
│  Traffic   │                                                          │
│  IDS       │                                                          │
│ ANALYSIS   │                                                          │
│  Threats   │                                                          │
│  Mitigation│                                                          │
│  Hosts     │                                                          │
│  Map       │                                                          │
│ RECORDS    │                                                          │
│  Reports   │                                                          │
│  Logs      │                                                          │
│ ADMIN      │                                                          │
│  Users     │                                                          │
│  Settings  │                                                          │
│  Help/About│                                                          │
│            │                                                          │
│ ✕ Sign out │                                                          │
├────────────┴──────────────────────────────────────────────────────────┤
│ ●Database ●Capture ●IDS ●Correlation   ⚠SIMULATED  ◷Session  clock    │  30px
└───────────────────────────────────────────────────────────────────────┘
   232px
```

**Navigation is grouped by workflow stage** — Operations (do things), Analysis
(understand things), Records (prove things), Administration — rather than
alphabetically or by underlying tool. A student learning the SOC workflow reads
the sidebar top to bottom and gets the process in order.

**Items are hidden by permission**, not disabled. An analyst never sees User
Management, so they never have to learn what they cannot do.

**The status bar is always visible** because the single most common failure mode
in a monitoring tool is the operator not noticing that monitoring stopped.

## 3. Design tokens

All in `aethra/ui/theme.py`. Nothing hard-codes a colour.

### Surfaces (dark theme)

| Token | Value | Use |
|---|---|---|
| `bg` | `#0b1120` | window background |
| `surface` | `#111827` | cards, tables |
| `surface_alt` | `#161f31` | table stripes, inputs |
| `surface_hover` | `#1d283c` | hover |
| `elevated` | `#1e293b` | dialogs, menus |
| `border` | `#1f2b3e` | card edges |

### Severity

| Severity | Dark | Light | Also carried by |
|---|---|---|---|
| CRITICAL | `#f43f5e` | `#be123c` | the word, `●` |
| HIGH | `#fb7185` | `#c2410c` | the word, `◆` |
| MEDIUM | `#fbbf24` | `#a16207` | the word, `▲` |
| LOW | `#38bdf8` | `#1d4ed8` | the word, `■` |
| INFO | `#94a3b8` | `#475569` | the word, `○` |

Accent is configurable (cyan, amber, violet, emerald, rose) and deliberately
does not overlap the severity ramp, so a themed button can never be mistaken for
a severity indicator.

### Spacing and type

4/8/12/18/26/36 px scale; radii 4/8/12. Type scale from 9 pt (chart labels) to
30 pt (metrics), with a `font_scale` multiplier for high-DPI displays. Segoe UI
by default, Consolas for commands and packet data.

## 4. Widget library

| Widget | Purpose | Notable behaviour |
|---|---|---|
| `Card` | titled surface | optional header actions |
| `StatusCard` | headline metric | coloured rail rather than a coloured tile, so severity reads without the card shouting |
| `SeverityBadge` | severity pill | always includes the word |
| `StatusDot` | subsystem state | colour + text state |
| `Banner` | inline notice | used for the simulation warning |
| `EmptyState` | instead of a blank table | says what to do next, not just "no data" |
| `SearchBar` | text + dropdown filters | Enter to search |
| `MeterBar` | resource meter | colour shifts at warn/critical thresholds |
| `ActivityFeed` | scrolling events | `prepend()` for live insertion |
| `Toast` | transient notification | auto-dismisses |
| `DataTable` | tabular data | see below |
| Charts | 5 types | see below |

### DataTable

Built on `ttk.Treeview` rather than composed from frames. Tk virtualises
Treeview, so it stays responsive at tens of thousands of rows; a frame-based
table becomes unusable past a few hundred. It is restyled with a custom ttk
theme to match the palette.

Two behaviours worth calling out:

**Adaptive columns.** Columns are declared at a comfortable width. When the pane
is narrower than their sum, they shrink proportionally rather than leaving the
operator to discover a horizontal scrollbar. No column shrinks below its
measured header width — `ttk.Treeview` clips without an ellipsis, so a column
narrower than its header shows "CRITICA" and the reader cannot tell whether
that is truncation or a different value.

**Bounded growth.** `max_rows` caps live tables, so a running capture cannot
grow the packet table without limit.

Also: click-to-sort with numeric-aware keys, severity row tinting, context
menus, `append()` for streams.

### Charts

Drawn directly on `tkinter.Canvas`, not matplotlib. Embedding a matplotlib
figure costs roughly 80–150 ms per redraw, which is fine for a report and far
too slow for a dashboard with six charts refreshing every five seconds. Canvas
drawing takes about a millisecond and inherits the theme exactly.

matplotlib is still used for *report* charts, where the render happens once and
print quality matters.

| Chart | Used for |
|---|---|
| `LineChart` | throughput, alert timeline |
| `BarChart` | severity breakdown (vertical), top talkers (horizontal) |
| `DonutChart` | protocol distribution |
| `GaugeChart` | threat posture, 240° arc with severity bands |
| `TopologyCanvas` | network map |

Text is measured with `tkinter.font.Font.measure()` rather than estimated from
character count — proportional fonts vary by more than 2× between `i` and `W`,
and guessing is what makes labels overflow their gutter.

## 5. The dashboard

```
┌──────────────────────────────────────────────────────────────────────┐
│ ⚠ Simulation mode: … generated by AETHRA-SEC, not a real network     │
├─────────┬─────────┬─────────┬─────────┬─────────┬────────────────────┤
│ THREAT  │ OPEN    │ ALERTS  │ LIVE    │ ACTIVE  │ OPEN               │
│ LEVEL   │ THREATS │ TODAY   │ TRAFFIC │ DEVICES │ FINDINGS           │
│ SEVERE  │   19    │  117    │ 44 pps  │    8    │   52               │
├─────────┴─────────┴─────┬───┴─────────┴──┬──────┴────────────────────┤
│ Network Activity        │ Threat Posture │ Protocol Distribution     │
│ (30 min, pps)           │ (gauge)        │ (donut)                   │
├──────────────┬──────────┴────┬───────────┴───────────────────────────┤
│ Alert        │ Top Attacking │ Alert Timeline                        │
│ Severity     │ Sources       │ (24 h)                                │
├──────────────┴───────────────┴──────────────┬────────────────────────┤
│ Priority Threats                            │ System Health          │
│ (severity, risk, signals, source, target)   │ CPU / Memory / Disk    │
├─────────────────────────────────────────────┤ subsystem states       │
│ Recent Findings                             ├────────────────────────┤
│ (severity, CVSS, host, finding)             │ Recent Activity        │
└─────────────────────────────────────────────┴────────────────────────┘
```

Every number comes from a single `DashboardService.snapshot()` per refresh, so
no two figures on screen ever disagree about which moment they describe. Between
refreshes, packets-per-second and incoming alerts update from the event stream,
which keeps the page feeling immediate without hammering the database.

Status cards are clickable and navigate to the relevant view — the dashboard is
a starting point, not a terminus.

## 6. The threat view

The most important screen, and the one that justifies the platform.

```
┌─────────────────────────┬──────────┬─────────────────────────────────┐
│ Open Threats (severity) │ Category │ Corroboration (1/2/3 signals)   │
├─────────────────────────┴──────────┼─────────────────────────────────┤
│ Threats                            │ Internal reconnaissance from …  │
│ ┌────────────────────────────────┐ │ RISK 100  CONF 95%  SIGNALS 3/3 │
│ │SEV RISK CONF SIG THREAT   SRC  │ ├─────────────────────────────────┤
│ │HIGH 100  95% STI Internal…     │ │ Analysis                        │
│ │CRIT  95  76% -TI Command-and…  │ │ "1 scanning alert was raised …  │
│ │CRIT  92  58% S-- Telnet expo…  │ │  An internal host scanning its  │
│ └────────────────────────────────┘ │  own network is either an       │
│                                    │  authorised assessment or a     │
│                                    │  compromised machine …"         │
│                                    ├─────────────────────────────────┤
│                                    │ Corroborating Evidence          │
│                                    │ ✓Assessment ✓Traffic ✓Detection │
│                                    │ Intrusion detection: Snort …    │
│                                    ├─────────────────────────────────┤
│                                    │ Recommended Response            │
│                                    │ Immediate action / firewall /   │
│                                    │ verification (commands filled   │
│                                    │ with this threat's real IPs)    │
└────────────────────────────────────┴─────────────────────────────────┘
```

The **signals badge** (`STI`) is the central UI invention. Three characters,
each either a letter or a dash:

```
S  vulnerability assessment contributed evidence
T  traffic monitoring contributed evidence
I  intrusion detection contributed evidence
```

`S-I` means the scanner and the IDS agree but traffic monitoring had nothing to
say — which might mean capture was not running, and the operator can see that
immediately.

The detail pane deliberately shows **the reasoning, not just the verdict**:
the narrative explains what each subsystem contributed and what it means
together, and the evidence list cites each signal individually. A student can
disagree with the conclusion and see exactly where it came from.

Mitigation commands have the finding's real addresses substituted into the
placeholders, so they can be read and adapted rather than translated.

## 7. Live traffic view

Packet stream newest-first with a bounded row count; live protocol donut,
throughput line and top-talker bars; interface and BPF filter controls; six
headline counters.

**Pause pauses the display, not the capture.** The analyser keeps counting so
rates stay accurate — a paused screen showing 0 pps would be a lie.

## 8. Accessibility and responsiveness

- Severity is always word + colour, never colour alone.
- Body text meets WCAG AA contrast against its surface in both themes.
- Full keyboard navigation; Enter submits search, Escape closes dialogs.
- `font_scale` in configuration for high-DPI displays.
- Minimum window 1180×720; tables shrink columns, cards reflow, charts redraw on
  resize.
- Light theme is a complete palette, not an inversion.

## 9. Error presentation

Errors are shown where the operator is, at a severity matching the consequence:

| Mechanism | Used for |
|---|---|
| Toast | transient results, non-blocking failures |
| Banner | persistent conditions (simulation mode, degraded subsystem) |
| Inline field error | form validation |
| Empty state | no data, with what to do about it |
| Status dot | subsystem state, always visible |

Every platform exception carries `message`, `detail` and `hint`. The hint is
what distinguishes "Insufficient privileges to capture packets" from
"Insufficient privileges to capture packets — on Windows, run as Administrator
with Npcap installed; on Linux, grant CAP_NET_RAW to dumpcap."
