# AETHRA-SEC — Server Hardware Recommendation

Sizing and hardware selection for a laboratory deployment of AETHRA-SEC, with the
reasoning behind each choice. Figures are taken from vendor specification sheets;
sources are listed at the end. Date accessed: **September 8, 2026**.

## Recommendation

**Dell PowerEdge T360 Tower Server** — 4.5U, single socket, regulatory model E78S series.

| Specification | Server information |
|---|---|
| Brand and model | Dell PowerEdge T360 Tower Server (16th generation, E78S series). 4.5U tower, single socket — no rack required |
| Processor (CPU) | Intel Xeon E-2436 — 2.90 GHz base, 18 MB cache, 65 W TDP, Raptor Lake, PCIe 5.0. Platform supports Xeon E-2400 / Xeon 6300 series up to 8 cores, or a Pentium G7400/G7400T |
| Cores / threads | 6 cores / 12 threads. Same socket takes up to 8C/16T (e.g. Xeon E-2488) |
| Memory (RAM) | 64 GB DDR5 ECC UDIMM as 2 × 32 GB. 4 slots, max 128 GB, up to 4400 MT/s per Dell's spec sheet (reseller listings quoting 5600 MT/s modules run them at the platform-supported speed) |
| Storage | Boot: BOSS-N1 with 2 × 480 GB M.2 NVMe in hardware RAID 1. Data: 4 × 960 GB SATA SSD (mixed-use), hot-plug, 8 × 2.5" chassis → ~1.92 TB usable RAID 10. 4 bays left free. Chassis options: 4 × 3.5", 8 × 3.5", 8 × 2.5" SAS/SATA |
| RAID / protection | PERC H755 with battery-backed write cache — RAID 0/1/5/6/10/50/60. Data volume RAID 10; OS RAID 1 on BOSS-N1. Also supported: PERC H355, HBA355i, onboard S160 |
| Network interface | Embedded Broadcom 5720 dual-port 1 GbE LOM (client/DB traffic, LACP-bondable). Separate PCIe NIC dedicated to the switch SPAN/mirror port for capture. Dedicated 1 GbE iDRAC9 port. Up to 4 PCIe slots — Slot 1 x8 Gen4, Slot 2 x16 Gen5, Slot 3 x1 Gen4, Slot 4 x8 Gen4 |
| OS support | Windows Server 2019/2022/2025 LTSC; RHEL 8/9/10; SUSE Linux ES 15/16; Ubuntu Server 22.04 LTS; VMware ESXi 8.0/9.0. **Chosen: Ubuntu Server 22.04 LTS** — Snort, tshark, Nmap and MySQL 8 are all first-class packages |
| Power supply | 700 W Titanium (200–240 V AC), hot-plug redundant 1+1. Also offered: 600 W Platinum hot-plug redundant; cabled non-redundant PSU on the 4 × 3.5" chassis |
| Other features | iDRAC9 Enterprise with Lifecycle Controller; TPM 2.0, silicon root of trust, signed firmware, System Lockdown; hot-plug drives and PSUs; optional lockable bezel; supports an NVIDIA A2 GPU |
| Estimated cost | ~US$5,500–6,500 as configured ≈ ₱345,000–408,000 (₱62.70/US$1, rate of September 7, 2026). Dell's published range for the line is US$2,208.64 base to US$8,953.16 top configuration. **Estimate** — a formal reseller quotation is needed for the contract price |

## Why this configuration

### Workload

The operator console runs on student workstations. The server carries the MySQL 8
database (27 tables across seven subject areas), the Snort sensor and rule set, and
the generated report and backup store.

The workload is **write-heavy and continuous**, not request-and-respond. During a
capture the platform streams packet metadata into the database in batches while the
correlation engine reads back over the same rows. On top of that steady stream sit
bursts: every dashboard refreshes on a 5-second timer (`dashboard_refresh_seconds`),
and report generation renders charts and paginates a PDF in one go.

### CPU — clock speed ahead of core count

The critical path is largely serial: Snort evaluates its rule set per packet on a
single thread, and the parse-and-persist path is sequential per capture session. Many
slow cores would not help either. The Xeon E-2400 series (Raptor Lake) carries some of
the highest per-core clocks in the entry-server class.

Twelve threads then keep concurrent work from colliding — MySQL and its background
threads, Snort, the capture/persist thread, correlation, and report rendering. A
student generating a PDF must never starve the capture thread; dropped packets are
lost evidence, not a slow page.

ECC support is why a Xeon and not a desktop part: the audit log records the operator
behind every scan, and that record is only worth keeping if it cannot be silently
corrupted. bcrypt at the configured 12 rounds also runs on every login.

### RAM — 64 GB, allocated deliberately

| Consumer | Budget |
|---|---|
| OS and base services | ~4 GB |
| **MySQL InnoDB buffer pool** | **~32 GB** — sized to hold the working set (7 days of packet metadata plus indexes) in memory |
| Snort + rule set | ~4–6 GB |
| Capture ring buffers + Python engines | ~8 GB (`capture_ring_size = 5000`, `capture_persist_every = 50`) |
| Report rendering + headroom | ~8 GB |

Each client opens a pool of 8 connections (`pool_size`). Forty workstations ≈ 320
connections at ~4–8 MB each ≈ 1.3–2.5 GB — comfortably inside the remaining budget.
Installed as 2 × 32 GB in a 4-slot board, so 128 GB is an addition, not a replacement.

### Storage — throughput, not capacity, is the constraint

The `packets` table dominates: 19 columns of metadata (payloads are never stored) with
five secondary indexes ≈ **400 bytes on disk per row** including index overhead. At the
3,000 pps rate the architecture targets, that is ~1.2 MB/s, or ~4.2 GB per one-hour
capture. With `retention_days_packets = 7`, even ten one-hour captures a day settles at
a few hundred GB worst case. ~1.92 TB usable is several times that, and four free bays
double it.

Two decisions follow:

- **SSD, not HDD.** Every insert updates five secondary indexes, turning a sequential
  stream into small random writes. A 7.2k SAS drive (~150 IOPS) becomes the bottleneck
  and drops packets; SATA SSDs deliver tens of thousands of IOPS.
- **RAID 10, not RAID 5.** RAID 5 pays a read-modify-write penalty of four I/Os per
  small write — exactly wrong for this pattern — and rebuilds slowly. RAID 10 trades
  capacity this workload does not need for write throughput and fast, safe rebuilds.
  Separating the OS onto BOSS-N1 keeps OS I/O off the database volume.

### Network — capture must not share the management wire

- **Client/management traffic** on the dual 1 GbE LOM. Dashboard refreshes and 500-row
  packet views are kilobyte-scale result sets; forty clients generate a few Mbps. The
  two ports bond with LACP for redundancy.
- **Capture traffic** on a separate PCIe NIC connected to the switch SPAN/mirror port,
  promiscuous, no IP. This is functional, not cosmetic: a shared NIC would capture the
  platform's own database traffic, inflating `packets` and feeding noise back into the
  detection heuristics, whose thresholds (e.g. `syn_flood_pps = 200`) are tuned to real
  traffic.
- **iDRAC9** on its own port, so the server stays reachable when the lab network is
  saturated — which, in a lab that generates flood traffic on purpose, is by design.

### Reliability and maintenance

Redundant hot-plug 700 W Titanium PSUs (a supply or a feed can fail mid-capture);
hot-plug drives with battery-backed hardware RAID; ECC memory; iDRAC9 Enterprise for
remote console, power, firmware and alerting; TPM 2.0 with silicon root of trust and
System Lockdown. Sized so normal operation sits well below the platform's own health
thresholds (`cpu_warning_percent` 85, `memory_warning_percent` 85,
`disk_warning_percent` 90), leaving those alerts meaningful. The tower form factor
needs no rack and no data-centre cooling, so it lives in the lab room.

### Cost

What the price buys over a desktop PC: ECC, hardware RAID with protected cache,
redundant hot-plug power, out-of-band management, and on-site support. Where cost was
controlled, each for a stated reason: single socket (workload is clock-bound); 6-core
E-2436 over the 8-core E-2488 (spare cores would idle); 64 GB over 128 GB (buffer-pool
math); 960 GB SSDs over larger drives (capacity is not the constraint); 1 GbE over
10 GbE (measured traffic does not approach a gigabit, and Slot 2 is Gen5 x16 if it ever
does).

**Alternative considered.** The HPE ProLiant ML30 Gen11 is a comparable 4U single-socket
tower (Xeon E / Xeon 6, up to 128 GB DDR5, up to 8 SFF drives, iLO with silicon root of
trust) and would serve adequately. The T360 was chosen for the 8-bay 2.5" chassis, the
PERC H755 with battery-backed cache, the Gen5 x16 slot, and Dell's explicit Ubuntu
Server LTS support — the platform's reference deployment.

### Upgrade path

| Dimension | Headroom |
|---|---|
| CPU | Same socket up to 8C/16T (Xeon E-2488 / Xeon 6300 series) |
| Memory | 2 of 4 UDIMM slots free — 64 GB → 128 GB by addition |
| Storage | 4 of 8 hot-plug bays free — capacity doubles in place, no downtime |
| Network | 4 PCIe slots, one Gen5 x16 — 10 GbE capture NIC or extra monitoring interfaces |
| Acceleration | NVIDIA A2 GPU supported, if correlation is extended with ML anomaly detection |

The software scales with it: AETHRA-SEC already runs from SQLite at the small end and
MySQL with a configurable pool at the large end, and its retention windows are
configuration values. Growth is hardware and settings, not a rewrite.

## Sources

- Dell Technologies, *PowerEdge T360 Tower Server* — <https://www.dell.com/en-us/shop/ipovw/poweredge-t360>
- Dell Technologies, *PowerEdge T360 Specification Sheet* (PDF) — <https://www.delltechnologies.com/asset/en-us/products/servers/technical-support/poweredge-t360-spec-sheet.pdf>
- Dell Technologies, *PowerEdge T360 Technical Guide, Regulatory Model E78S Series* (PDF) — <https://www.delltechnologies.com/asset/en-us/products/servers/technical-support/poweredge-t360-technical-guide.pdf>
- Dell, *Supported Operating Systems for PowerEdge T360* — <https://www.dell.com/support/home/en-us/drivers/supportedos/poweredge-t360>
- Dell, *PowerEdge T360 Installation and Service Manual — BOSS-N1 module kit* — <https://www.dell.com/support/manuals/en-us/poweredge-t360/t360_ism_pub/boss-n1-module-kit>
- StorageReview, *Dell PowerEdge T360 Review* — <https://www.storagereview.com/review/dell-poweredge-t360-review>
- Intel, *Intel Xeon E-2436 Processor (18M Cache, 2.90 GHz) — Product Specifications* — <https://www.intel.com/content/www/us/en/products/sku/236190/intel-xeon-e2436-processor-18m-cache-2-90-ghz/specifications.html>
- HPE, *HPE ProLiant ML30 Gen11 Server — Features and Specifications* — <https://buy.hpe.com/us/en/compute/tower-servers/proliant-ml10-servers/hpe-proliant-ml30-gen11/p/1014788890> (alternative considered)
- Trading Economics, *Philippine Peso — USD/PHP, September 7, 2026* — <https://tradingeconomics.com/philippines/currency> (currency conversion)
