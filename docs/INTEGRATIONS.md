# AETHRA-SEC — Integration Strategy

How the platform drives Nmap, Wireshark and Snort, what happens when they are
absent, and how to configure each for a laboratory.

## The adapter contract

Every integration follows the same shape:

```python
class BaseNmapAdapter(ABC):
    source_mode: SourceMode          # REAL or SIMULATED
    def scan(target, arguments, progress) -> dict
    @staticmethod
    def availability() -> dict       # library? binary? version? privileged?

def build_adapter(cfg) -> BaseNmapAdapter:
    # mode=simulated  -> simulator
    # mode=real       -> real adapter, or raise
    # mode=auto       -> real adapter, falling back to simulator with a warning
```

The real and simulated implementations return **identical dictionary shapes**,
so nothing downstream branches on which one ran. Which one did run is recorded
as `source_mode` on every database row and surfaced through
`Platform.simulated_subsystems()`, which drives the `SIMULATED` badges in the UI.

This matters pedagogically: a student must never mistake generated data for an
observation about a real network.

---

## 1. Nmap — vulnerability assessment

**Library:** `python-nmap` · **Requires:** the `nmap` binary on PATH

### Discovery

`find_nmap()` checks, in order: the configured `nmap_path`, `PATH`, then
`C:\Program Files (x86)\Nmap\nmap.exe`, `C:\Program Files\Nmap\nmap.exe`,
`/usr/bin/nmap`, `/usr/local/bin/nmap`, `/opt/homebrew/bin/nmap`.

### Scan profiles

| Profile | Arguments | Needs privileges |
|---|---|---|
| Quick | `-T4 -F` | no |
| Standard | `-T4 -sV --top-ports 200` | no |
| Intense | `-T4 -A -v` | yes |
| Full Port | `-T4 -p- -sV` | no |
| Host Discovery | `-sn` | no |
| OS Detection | `-O --osscan-guess` | yes |
| Vulnerability | `-sV --script vuln` | no |
| UDP Top Ports | `-sU --top-ports 50` | yes |

### Privilege degradation

SYN scanning and OS fingerprinting need raw sockets. Rather than fail at the
end of a long scan, the adapter checks up front and adapts:

```
not privileged → strip -O, -sS, -sU, -A, --osscan-guess
               → substitute -sT (TCP connect)
               → complete the scan
               → return a `warning` the UI shows as a banner
```

The operator gets results plus an honest explanation of what was skipped, which
is more useful than an error telling them to restart as Administrator.

### From ports to findings

Nmap reports that a port is open. It does not say whether that matters.
`engines/scanning/risk.py` supplies the judgement:

1. **Base score** from the port's inherent exposure — Telnet, SMB, RDP, VNC and
   exposed databases are CRITICAL by presence alone.
2. **Cleartext surcharge** for protocols carrying credentials unencrypted.
3. **Version matching** against a table of known-vulnerable releases
   (vsftpd 2.3.4's backdoor, OpenSSL Heartbleed-era, EOL PHP, and so on).
4. **Unidentified high-port services** get a surcharge — a possible backdoor.
5. **Host aggregate**: the *worst* port dominates, plus a small breadth
   surcharge. Twenty benign web ports must not outrank one Telnet, and a test
   asserts exactly that.
6. **OS end-of-life** is a finding in its own right.

Every finding carries a recommended action, and every port gets one too.

### Simulation

`SimulatedNmapAdapter` seeds its RNG from the target string, so scanning
`192.168.1.0/24` twice returns the same network. That determinism is what makes
the scan-comparison feature demonstrable without real hardware. It models ten
host profiles (gateway, web server, file server, legacy Windows, workstations,
IoT, printer, NAS, dev box) with realistic service banners, and honours
`-sn`, `-sV` and `-O` so profile selection visibly changes the output.

### Configuration

```ini
[integrations]
nmap_mode = auto          ; auto | real | simulated
nmap_path =               ; blank = search PATH
default_target = 192.168.1.0/24
default_profile = standard
scan_timeout = 900
```

---

## 2. PyShark / Wireshark — live traffic monitoring

**Library:** `pyshark` · **Requires:** `tshark` (Wireshark), plus Npcap on Windows

### Capture privileges

| Platform | Requirement |
|---|---|
| Windows | Npcap installed; run AETHRA-SEC as Administrator |
| Linux | root, or `CAP_NET_RAW` on `dumpcap` (`setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap`) |
| macOS | membership of the `access_bpf` group |

`can_capture()` checks this before opening an interface, so the failure is a
clear message rather than a stack trace from deep inside tshark.

### Normalisation

PyShark raises on any missing layer, so every attribute read is guarded and a
malformed packet is skipped rather than allowed to kill the capture loop. Each
packet becomes:

```python
{ts, frame_number, src_ip, dst_ip, src_port, dst_port, protocol,
 highest_layer, length, ttl, tcp_flags, src_mac, dst_mac, info}
```

`classify()` maps each packet to one of the protocol labels the UI groups by,
using the highest layer first, then the transport, then well-known ports.

### Performance

Three decisions keep a live capture from overwhelming the application:

| Concern | Mechanism |
|---|---|
| Database I/O | Packets are buffered and inserted in batches (default 50) |
| UI flooding | Bus publication is rate-limited to ~60/s; the table reads a ring buffer |
| Unbounded memory | Ring buffer capped (default 5 000); flow table capped and time-expired |

Capture runs on its own thread; a second thread emits one-second rollups.
Pausing pauses the *display* — the analyser keeps counting, so rates stay
accurate.

### Simulation

`SimulatedSource` generates a realistic LAN mix (web, DNS, SMB, SSH, database,
ARP, ICMP, NTP, mail) and, on a 220-second cycle, injects eight scripted attack
windows: port scan, SSH brute force, SYN flood, ICMP flood, ARP spoof, DNS
tunnel, HTTP flood and data exfiltration.

This is what makes the whole detection pipeline demonstrable without anyone
attacking anything: the built-in detectors fire on simulated traffic exactly as
they would on real traffic.

### Configuration

```ini
[integrations]
capture_mode = auto
capture_interface =       ; blank = first usable
tshark_path =
capture_bpf =             ; e.g. "not port 22"
capture_ring_size = 5000
capture_persist_every = 50
```

---

## 3. Snort — intrusion detection

**Transport:** alert-socket IPC, with two fallbacks

Snort's `alert_unixsock` output plugin writes a fixed-size binary record to a
Unix domain socket for every alert. That is the lowest-latency way to consume
alerts — no log parsing, no polling. Windows builds do not offer it, so three
transports are supported and the first available is used:

| Transport | Class | When |
|---|---|---|
| Unix domain socket | `SnortSocketClient` | Snort on Linux with `output alert_unixsock` |
| TCP socket | `SnortSocketClient` | remote sensor or a Windows relay |
| Log tailing | `SnortLogTailClient` | `alert_fast` output; works everywhere |

### Snort configuration

**Linux** — add to `snort.conf`:

```
output alert_unixsock
```

Snort creates `/var/log/snort/snort_alert`. Point AETHRA-SEC at it:

```ini
[integrations]
snort_unix_socket = /var/log/snort/snort_alert
```

**Windows** — the Unix socket does not exist, so use fast alerts:

```
output alert_fast: alerts.txt
```

```ini
[integrations]
snort_alert_file = C:\Snort\log\alerts.txt
```

The tail client detects log rotation by inode/size change and reopens.

**Remote sensor** — relay the socket over TCP and set
`snort_socket = sensor-host:9000`.

### Binary record parsing

Snort's `Alertpkt` layout varies between builds, so parsing is defensive: the
256-byte alert message and the event header are read, everything beyond is
best-effort, and an unreadable record is dropped with a debug log rather than
raising. A malformed packet must never take down the SOC console.

### Categorisation

Snort tells you a rule fired. It does not tell you what kind of attack that is
in terms a dashboard can group by. `categorizer.py` maps signature text,
classification and SID onto the platform's 18-category taxonomy, ordered most
specific first: signature keywords, then Snort's own classification, then SID
ranges.

Severity is then adjusted with context Snort does not have — repeat count,
corroboration by another subsystem, and whether the source is inside the
monitored network. An internal host scanning your network is more alarming than
an external one doing the same thing, because it usually means something inside
is already compromised.

### Simulation

`SimulatedSnortClient` replays an 18-rule corpus drawn from real community and
Emerging Threats signatures, at a configurable rate with realistic jitter and
occasional bursts. Alerts carry `source_mode = SIMULATED`.

---

## 4. Built-in behavioural detection

Not an external integration, but the reason a missing Snort is not fatal.
Twelve detectors watch the live packet stream for attack *shape* rather than
signature:

| Detector | Fires on | Default threshold |
|---|---|---|
| `port_scan` | distinct ports from one source | 15 in 10 s |
| `sweep` | one port across many hosts | 12 hosts in 30 s |
| `brute_force` | repeated attempts to an auth port | 8 in 60 s |
| `syn_flood` | SYN rate with few ACKs | 200 pps |
| `udp_flood` | UDP rate to one destination | 300 pps |
| `icmp_flood` | ICMP rate to one destination | 120 pps |
| `http_flood` | HTTP request rate | 600 rpm |
| `arp_spoof` | one IP claimed by two MACs | any change; flapping escalates |
| `dns_tunnel` | long/high-entropy labels, query rate | 5 long labels |
| `exfiltration` | large outbound to an external host | 50 MB in 60 s |
| `protocol_anomaly` | invalid TCP flag combinations | NULL/FIN/Xmas/SYN-FIN |
| `traffic_spike` | rate above rolling baseline | 4× median |

Each detector is throttled per key, so a ten-minute attack produces one alert
rather than ten thousand. Detections convert to the same alert dictionary Snort
produces and flow through the same pipeline — the `source` column records
`HEURISTIC`.

Running both gives the correlation engine two independent opinions, which is
what makes its confidence score mean something.

---

## 5. MySQL

Pooled through `mysql-connector-python`, with automatic database creation on
first connect and a SQLite fallback if the server is unreachable.

Repositories are written once against `%s` placeholders; `Database.translate()`
rewrites them for SQLite along with a small set of function names. Connections
are thread-local, which both drivers require.

```ini
[database]
driver = auto             ; auto | mysql | sqlite
host = 127.0.0.1
port = 3306
user = aethra
password =                ; prefer AETHRA_DATABASE_PASSWORD in the environment
database = aethra_sec
pool_size = 8
```

---

## 6. Verifying the environment

```bash
python main.py --check
```

Runs every diagnostic without opening the UI and reports which integrations are
live, which are simulated, and exactly what to install to change that.

```
  [ ok ] Database connection              sqlite at data/aethra.sqlite3
  [WARN] Nmap integration                 not found
          -> Install Nmap and add it to PATH for real assessments.
  [WARN] Capture privileges               Not available
          -> Run as Administrator (Windows) or grant CAP_NET_RAW (Linux).
  [ ok ] Heuristic detectors              12 detectors active
```
