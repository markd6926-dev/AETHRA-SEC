# AETHRA-SEC

**A Unified System for Automated Penetration Testing with Real-Time Network Traffic
Analysis and Immediate Threat Mitigation Recommendation**

AETHRA-SEC is a desktop Security Operations Center (SOC) platform for educational
cybersecurity laboratories. It replaces the usual juggling act — Nmap in one terminal,
Wireshark in another, Snort logs in a third, a spreadsheet for findings — with a single
application in which all of those tools feed one correlated picture of the network.

```
                      ┌──────────────────────────────┐
                      │        AETHRA-SEC UI         │
                      │  (CustomTkinter SOC console) │
                      └───────────────┬──────────────┘
                                      │ EventBus
        ┌──────────────┬──────────────┼──────────────┬───────────────┐
        │              │              │              │               │
   ┌────▼────┐   ┌─────▼─────┐  ┌─────▼─────┐  ┌─────▼──────┐  ┌─────▼─────┐
   │ Scanning│   │  Packet   │  │ Detection │  │Correlation │  │Mitigation │
   │ Engine  │   │  Engine   │  │  Engine   │  │  Engine    │  │  Engine   │
   │ (Nmap)  │   │ (PyShark) │  │  (Snort)  │  │ (rules)    │  │   (KB)    │
   └────┬────┘   └─────┬─────┘  └─────┬─────┘  └─────┬──────┘  └─────┬─────┘
        └──────────────┴──────────────┼──────────────┴───────────────┘
                                 ┌────▼────┐
                                 │  MySQL  │
                                 └─────────┘
```

## The five pillars

| Pillar | Module | Backing tool |
|---|---|---|
| Vulnerability assessment | `aethra.engines.scanning` | Nmap via `python-nmap` |
| Live network monitoring | `aethra.engines.packet` | Wireshark/tshark via `PyShark` |
| Intrusion detection | `aethra.engines.detection` | Snort via alert-socket IPC |
| Threat analysis | `aethra.engines.correlation` | Rule-based correlation over all three |
| Mitigation recommendation | `aethra.engines.mitigation` | Curated knowledge base |

## Quick start

### Windows

Double-click **`run.bat`**, or from a prompt:

```bat
run.bat
```

On first run it creates a virtual environment, installs dependencies, builds the
database with a demo dataset, and starts the console. Later runs skip straight to
launching. It pauses on failure rather than closing the window, and tells you what to
fix.

```bat
run.bat check      environment diagnostic, no GUI
run.bat seed       regenerate the demo dataset
run.bat reset      drop the database and rebuild with demo data
run.bat install    reinstall dependencies
run.bat test       run the test suite
run.bat admin      restart elevated, for real scanning and capture
```

Scanning and packet capture need Administrator. Without it the platform still runs, but
those subsystems fall back to simulation — `run.bat admin` relaunches elevated.

### Any platform

```bash
python -m venv .venv
.venv\Scripts\activate                        # Windows
source .venv/bin/activate                     # Linux / macOS
pip install -r requirements.txt

copy config\settings.example.ini config\settings.ini   # then edit credentials

python -m aethra.database.bootstrap --seed    # create schema + demo data
python main.py
```

Default credentials created by the seeder: `admin` / `Admin@123` (change on first login).

Tkinter is the one dependency pip cannot supply — it ships with Python. If the interface
will not start, reinstall Python with the *tcl/tk and IDLE* option enabled
(`sudo apt install python3-tk` on Debian/Ubuntu).

### Running without MySQL, Nmap, Snort or root

Every external dependency is behind an adapter that reports its own availability. If a
tool is missing, the platform stays up and the corresponding subsystem runs in
**simulation mode**, clearly badged `SIMULATED` in the UI and stamped on every record it
writes. That means a student can explore the full SOC workflow on a laptop with nothing
installed, and the same build runs against real hardware in the lab.

| Missing | Fallback |
|---|---|
| MySQL | SQLite file at `data/aethra.sqlite3` (identical schema, generated from one source) |
| Nmap | Scripted scan simulator with realistic host/port/service output |
| tshark / root | Synthetic packet generator including attack traffic patterns |
| Snort | Built-in heuristic detectors + replayable alert corpus |

Force a mode explicitly in `config/settings.ini`:

```ini
[database]
driver = auto        ; auto | mysql | sqlite

[integrations]
nmap_mode = auto     ; auto | real | simulated
capture_mode = auto  ; auto | real | simulated
snort_mode = auto    ; auto | real | simulated
```

## Documentation

| Document | Contents |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Layering, event bus, threading model, class structure |
| [`docs/DATABASE.md`](docs/DATABASE.md) | Full normalized schema, keys, indexes, relationship map |
| [`docs/ERD.md`](docs/ERD.md) | Entity relationship diagram, per subject area, generated from `schema.py` |
| [`docs/UI_DESIGN.md`](docs/UI_DESIGN.md) | Screen-by-screen layout, theme tokens, widget catalogue |
| [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) | Nmap / PyShark / Snort integration strategy |
| [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) | Phased build plan, milestones, test strategy |
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | Operator manual and lab exercises |
| [`docs/SERVER_RECOMMENDATION.md`](docs/SERVER_RECOMMENDATION.md) | Server hardware sizing and selection for a lab deployment |

## Repository layout

```
run.bat                    Windows launcher: setup, database, start
main.py                    Application entry point
aethra/
  core/                    Config, event bus, logging, service registry
  models/                  Dataclass domain models
  database/                Schema generator, connection pool, repositories
  engines/
    scanning/              Nmap adapter, scan engine, risk scoring
    packet/                PyShark adapter, capture engine, flow tracking
    detection/             Snort socket client, alert parsing, heuristics
    correlation/           Threat correlation rules and engine
    mitigation/            Knowledge base and recommender
  services/                Application services used by the UI
  controllers/             View-facing controllers
  ui/                      CustomTkinter views and widgets
  reporting/               PDF / CSV / Excel generators
  utils/                   Crypto, formatting, networking helpers
tests/                     Unit and integration tests
docs/                      Design documentation
```

## Legal and ethical use

AETHRA-SEC performs active scanning and packet capture. Run it **only** against
networks and hosts you own or have written authorization to test. The platform records
the operator identity on every scan in the audit log for exactly this reason.

## License

MIT — see [`LICENSE`](LICENSE).
