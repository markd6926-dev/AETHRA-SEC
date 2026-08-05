"""The mitigation knowledge base.

Each entry answers the questions an operator actually has when an alert fires:
what is this, why does it matter, what do I do in the next five minutes, what do
I do properly, how do I block it at the firewall, how do I watch for it, and how
do I prove the fix worked.

Entries are keyed by ``threat_key``. The correlation engine emits the same keys,
which is how a detection becomes a recommendation with no glue code in between.
Everything here is seeded into the ``mitigations`` table on first run;
administrators can then edit entries or add their own through the UI.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ...core.constants import AttackCategory, Severity

# Windows-first commands, since AETHRA-SEC targets Windows lab machines --
# with the Linux equivalent alongside, because the hosts being defended are
# usually a mix.
KNOWLEDGE_BASE: List[Dict[str, Any]] = [

    # --------------------------------------------------------- scanning --
    {
        "threat_key": "PORT_SCAN",
        "title": "Port scanning activity detected",
        "category": AttackCategory.PORT_SCAN,
        "severity": Severity.MEDIUM,
        "explanation": (
            "A single source contacted many different ports on one or more hosts in "
            "a short window. This is the reconnaissance phase of almost every "
            "intrusion: the attacker is building a map of which services are "
            "listening before choosing one to attack."
        ),
        "why_dangerous": (
            "A port scan by itself causes no damage, but it is the strongest early "
            "indicator you have. Whatever the scan finds open is what gets attacked "
            "next -- usually within minutes on an internet-facing host. Treating a "
            "scan as harmless is how organisations lose the only warning they get."
        ),
        "immediate_action": (
            "1. Identify the scanning source and confirm whether it is an authorised "
            "assessment (check the AETHRA-SEC scan history first -- it may be your "
            "own scan).\n"
            "2. If unauthorised and internal, locate the machine by MAC address and "
            "isolate it; a scanning internal host is usually a compromised host.\n"
            "3. If external, block the source at the perimeter firewall.\n"
            "4. Review what the scan would have found: run a scan of the same target "
            "from AETHRA-SEC and close anything that should not be open."
        ),
        "long_term_fix": (
            "Reduce the attack surface so scans return nothing interesting. Adopt "
            "default-deny inbound filtering, put management interfaces on a separate "
            "VLAN reachable only from an admin subnet, and require a jump host for "
            "administrative access."
        ),
        "firewall_recommendation": (
            "Windows Defender Firewall:\n"
            "  netsh advfirewall firewall add rule name=\"Block scanner <IP>\" "
            "dir=in action=block remoteip=<IP>\n"
            "Linux (nftables/iptables):\n"
            "  iptables -A INPUT -s <IP> -j DROP\n"
            "Rate-limit new connections to blunt future scans:\n"
            "  iptables -A INPUT -p tcp --syn -m connlimit "
            "--connlimit-above 20 -j REJECT"
        ),
        "monitoring_recommendation": (
            "Keep the AETHRA-SEC port-scan heuristic enabled and set the unique-port "
            "threshold to match your environment (default 15 ports in 10 seconds). "
            "Enable Snort's sfPortscan preprocessor for a second, independent "
            "opinion, and alert when the same source scans twice in an hour."
        ),
        "verification_steps": (
            "1. Re-run the AETHRA-SEC vulnerability scan against the targeted host.\n"
            "2. Confirm the previously probed ports now report filtered or closed.\n"
            "3. Watch the live traffic view for 10 minutes and confirm no further "
            "connection attempts from the source.\n"
            "4. Check the alert timeline shows no new PORT_SCAN entries."
        ),
        "reference_commands": (
            "netstat -ano | findstr LISTENING          :: Windows listening ports\n"
            "Get-NetTCPConnection -State Listen        :: PowerShell equivalent\n"
            "ss -tulpn                                 # Linux listening sockets\n"
            "nmap -sT -p- <target>                     # confirm what is reachable"
        ),
        "reference_links": (
            "MITRE ATT&CK T1046 Network Service Discovery | "
            "NIST SP 800-115 Section 4"
        ),
        "applies_to_ports": "",
    },
    {
        "threat_key": "RECONNAISSANCE",
        "title": "Network reconnaissance in progress",
        "category": AttackCategory.RECONNAISSANCE,
        "severity": Severity.LOW,
        "explanation": (
            "Host discovery activity -- ping sweeps, ARP scans or DNS enumeration -- "
            "indicating somebody is mapping which machines exist on the segment "
            "before probing their services."
        ),
        "why_dangerous": (
            "Reconnaissance precedes targeting. An accurate host inventory lets an "
            "attacker pick the weakest machine rather than the loudest one, and lets "
            "them plan lateral movement before you notice anything is wrong."
        ),
        "immediate_action": (
            "1. Correlate the source with your authorised asset list.\n"
            "2. If the source is not a known management or monitoring system, "
            "quarantine it.\n"
            "3. Capture 5 minutes of its traffic in AETHRA-SEC for evidence before "
            "you disconnect it -- once it is off the wire the evidence is gone."
        ),
        "long_term_fix": (
            "Segment the network so a compromised host can only discover its own "
            "VLAN. Enable port security / 802.1X so unknown devices cannot join. "
            "Configure switches to drop gratuitous ARP from access ports."
        ),
        "firewall_recommendation": (
            "Block inbound ICMP echo from untrusted segments while keeping "
            "fragmentation-needed (type 3 code 4) so Path MTU Discovery still works:\n"
            "  iptables -A INPUT -p icmp --icmp-type echo-request "
            "-s <untrusted-net> -j DROP\n"
            "  iptables -A INPUT -p icmp --icmp-type fragmentation-needed -j ACCEPT"
        ),
        "monitoring_recommendation": (
            "Alert when one source contacts more than 20 distinct destinations in a "
            "minute. Track ARP request volume per host -- an ARP sweep is very "
            "visible and hard to hide."
        ),
        "verification_steps": (
            "1. Confirm the source no longer appears in the live traffic view.\n"
            "2. Run a host discovery scan yourself and compare against the AETHRA-SEC "
            "host inventory to spot any device you cannot account for."
        ),
        "reference_commands": (
            "arp -a                                    :: cached neighbours\n"
            "Get-NetNeighbor                           :: PowerShell ARP table\n"
            "nmap -sn 192.168.1.0/24                   # your own discovery sweep"
        ),
        "reference_links": "MITRE ATT&CK T1018 Remote System Discovery",
        "applies_to_ports": "",
    },

    # ------------------------------------------------------ brute force --
    {
        "threat_key": "BRUTE_FORCE",
        "title": "Credential brute-force attack",
        "category": AttackCategory.BRUTE_FORCE,
        "severity": Severity.HIGH,
        "explanation": (
            "Repeated authentication attempts from one source against a login "
            "service, at a rate no human produces. The attacker is working through a "
            "password list hoping one account was left weak."
        ),
        "why_dangerous": (
            "Brute force is the single most common way accounts are taken over, "
            "because it needs no vulnerability -- only one weak password anywhere on "
            "the system. A successful attempt hands the attacker legitimate "
            "credentials, and from that point their activity looks like normal use."
        ),
        "immediate_action": (
            "1. Block the source IP at the firewall now.\n"
            "2. Identify which accounts were targeted and whether any attempt "
            "SUCCEEDED -- check the service's own auth log, not just the IDS.\n"
            "3. Force a password reset on every targeted account.\n"
            "4. If any login succeeded, treat the account as compromised: reset "
            "credentials, kill active sessions, and review what it accessed."
        ),
        "long_term_fix": (
            "Enable multi-factor authentication on every remotely reachable service. "
            "Replace SSH passwords with key-based authentication and set "
            "PasswordAuthentication no. Deploy account lockout and progressive "
            "delays. Never expose RDP or SSH directly -- put them behind a VPN."
        ),
        "firewall_recommendation": (
            "Rate-limit new connections to the targeted service:\n"
            "  iptables -A INPUT -p tcp --dport 22 -m state --state NEW "
            "-m recent --set\n"
            "  iptables -A INPUT -p tcp --dport 22 -m state --state NEW "
            "-m recent --update --seconds 60 --hitcount 5 -j DROP\n"
            "Windows: restrict the service to an admin subnet --\n"
            "  netsh advfirewall firewall set rule name=\"Remote Desktop\" "
            "new remoteip=10.0.10.0/24\n"
            "Deploy fail2ban (Linux) for automatic, time-limited bans."
        ),
        "monitoring_recommendation": (
            "Alert on more than 5 failed logins per account in 5 minutes, and on ANY "
            "successful login that immediately follows a run of failures -- that "
            "pattern is the one that matters. Ship auth logs to a central store the "
            "attacker cannot edit."
        ),
        "verification_steps": (
            "1. Attempt a login from the blocked source and confirm it is refused.\n"
            "2. Confirm MFA is enforced by logging in yourself.\n"
            "3. Review the auth log for successful logins during the attack window.\n"
            "4. Confirm no new AETHRA-SEC BRUTE_FORCE threats appear for 24 hours."
        ),
        "reference_commands": (
            "Get-EventLog Security -InstanceId 4625 -Newest 50   :: failed logons\n"
            "wevtutil qe Security /q:\"*[System[(EventID=4625)]]\" /c:50 /f:text\n"
            "grep 'Failed password' /var/log/auth.log | tail -50\n"
            "lastb | head -50                                    # bad login attempts"
        ),
        "reference_links": (
            "MITRE ATT&CK T1110 Brute Force | CIS Control 5 Account Management"
        ),
        "applies_to_ports": "21,22,23,25,110,143,445,1433,3306,3389,5432,5900",
    },

    # ---------------------------------------------------------- floods --
    {
        "threat_key": "SYN_FLOOD",
        "title": "TCP SYN flood denial of service",
        "category": AttackCategory.SYN_FLOOD,
        "severity": Severity.HIGH,
        "explanation": (
            "A very high rate of TCP SYN packets with few or no completed handshakes. "
            "Each half-open connection consumes a slot in the target's backlog queue; "
            "fill the queue and legitimate clients are refused."
        ),
        "why_dangerous": (
            "It denies service to real users while costing the attacker almost "
            "nothing, and the source addresses are usually spoofed so blocking by IP "
            "does not work. A flood is also a common smokescreen: while the SOC is "
            "busy with the outage, the real intrusion happens elsewhere."
        ),
        "immediate_action": (
            "1. Enable SYN cookies on the target host immediately.\n"
            "2. Check whether the source addresses are plausible -- if they are "
            "spread across the whole internet they are spoofed, and upstream "
            "filtering is the only fix.\n"
            "3. Contact the upstream provider for rate limiting if the volume "
            "exceeds your link capacity.\n"
            "4. IMPORTANT: review other alerts from the same window. Do not let the "
            "flood consume all your attention."
        ),
        "long_term_fix": (
            "Deploy SYN proxying at the perimeter firewall or load balancer, "
            "increase the backlog queue on exposed services, and enable BCP 38 "
            "anti-spoofing filters on all edge routers so your own network cannot "
            "source spoofed traffic."
        ),
        "firewall_recommendation": (
            "Linux SYN cookies:\n"
            "  sysctl -w net.ipv4.tcp_syncookies=1\n"
            "  sysctl -w net.ipv4.tcp_max_syn_backlog=4096\n"
            "  sysctl -w net.ipv4.tcp_synack_retries=2\n"
            "Rate limit:\n"
            "  iptables -A INPUT -p tcp --syn -m limit --limit 50/s "
            "--limit-burst 100 -j ACCEPT\n"
            "  iptables -A INPUT -p tcp --syn -j DROP\n"
            "Windows: enable SynAttackProtect and reduce TcpMaxHalfOpen via "
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters."
        ),
        "monitoring_recommendation": (
            "Track the ratio of SYN to SYN-ACK to ACK. A healthy network sits near "
            "1:1:1; during a flood the first number runs away. Alert when SYN rate "
            "exceeds 200 pps to a single destination port."
        ),
        "verification_steps": (
            "1. netstat -an | find /c \"SYN_RECEIVED\" -- confirm the count is falling.\n"
            "2. Connect to the service from a clean host and confirm it responds.\n"
            "3. Watch the AETHRA-SEC traffic graph and confirm packets-per-second "
            "returns to baseline."
        ),
        "reference_commands": (
            "netstat -an | findstr SYN_RECEIVED         :: Windows half-open count\n"
            "netstat -ant | grep SYN_RECV | wc -l       # Linux half-open count\n"
            "ss -s                                      # socket summary"
        ),
        "reference_links": (
            "MITRE ATT&CK T1499.001 Endpoint DoS | RFC 4987 TCP SYN Flooding"
        ),
        "applies_to_ports": "",
    },
    {
        "threat_key": "UDP_FLOOD",
        "title": "UDP flood denial of service",
        "category": AttackCategory.UDP_FLOOD,
        "severity": Severity.HIGH,
        "explanation": (
            "A large volume of UDP datagrams aimed at a host, often at ports with no "
            "listener. Each one forces the target to generate an ICMP port-unreachable "
            "reply, consuming CPU and uplink bandwidth."
        ),
        "why_dangerous": (
            "UDP is connectionless, so there is no handshake to rate limit and source "
            "addresses are trivially spoofed. If the traffic targets a service that "
            "amplifies -- DNS, NTP, memcached, SSDP -- your host can be turned into a "
            "weapon against a third party, making you the apparent attacker."
        ),
        "immediate_action": (
            "1. Identify the destination port and whether anything should be "
            "listening on it.\n"
            "2. Drop the traffic at the perimeter, not the host -- by the time it "
            "reaches the host the bandwidth is already spent.\n"
            "3. If an amplification service is exposed (DNS/NTP/SNMP), restrict it to "
            "your own subnets immediately."
        ),
        "long_term_fix": (
            "Close every UDP port with no business need. Configure DNS resolvers to "
            "refuse recursion from outside, disable NTP monlist, and apply response "
            "rate limiting on any UDP service that must remain public."
        ),
        "firewall_recommendation": (
            "  iptables -A INPUT -p udp -m limit --limit 100/s "
            "--limit-burst 200 -j ACCEPT\n"
            "  iptables -A INPUT -p udp -j DROP\n"
            "Rate-limit ICMP port-unreachable so the host is not the bottleneck:\n"
            "  iptables -A OUTPUT -p icmp --icmp-type port-unreachable "
            "-m limit --limit 10/s -j ACCEPT"
        ),
        "monitoring_recommendation": (
            "Baseline normal UDP packets-per-second per service and alert on a 4x "
            "deviation. Watch for a single source port hitting many destination "
            "ports -- that shape is a flood, not a conversation."
        ),
        "verification_steps": (
            "1. Confirm UDP packet rate in the AETHRA-SEC traffic graph is back to "
            "baseline.\n"
            "2. Run a UDP scan and confirm unnecessary ports report closed.\n"
            "3. Test that legitimate UDP services (DNS, DHCP) still work."
        ),
        "reference_commands": (
            "nmap -sU --top-ports 50 <target>          # what UDP is reachable\n"
            "netstat -anu                              # Linux UDP sockets\n"
            "Get-NetUDPEndpoint                        :: PowerShell UDP listeners"
        ),
        "reference_links": "MITRE ATT&CK T1498.001 Direct Network Flood",
        "applies_to_ports": "53,123,161,1900,11211",
    },
    {
        "threat_key": "ICMP_FLOOD",
        "title": "ICMP flood denial of service",
        "category": AttackCategory.ICMP_FLOOD,
        "severity": Severity.MEDIUM,
        "explanation": (
            "Sustained high-rate ICMP echo traffic (ping flood) intended to saturate "
            "the target's bandwidth or exhaust its packet-processing capacity."
        ),
        "why_dangerous": (
            "It consumes uplink capacity that legitimate traffic needs. Smurf-style "
            "variants use a broadcast address so every host on the segment replies to "
            "a spoofed victim, multiplying the attacker's effort."
        ),
        "immediate_action": (
            "1. Rate-limit ICMP at the perimeter.\n"
            "2. Verify directed broadcasts are disabled on all routers.\n"
            "3. Check whether the flood is inbound or outbound -- outbound means one "
            "of your hosts is participating in an attack and must be isolated."
        ),
        "long_term_fix": (
            "Rate-limit ICMP globally rather than blocking it: dropping ICMP entirely "
            "breaks Path MTU Discovery and makes future troubleshooting far harder. "
            "Disable IP directed broadcast on every router interface."
        ),
        "firewall_recommendation": (
            "  iptables -A INPUT -p icmp --icmp-type echo-request "
            "-m limit --limit 5/s -j ACCEPT\n"
            "  iptables -A INPUT -p icmp --icmp-type echo-request -j DROP\n"
            "Cisco: no ip directed-broadcast (on every interface)\n"
            "Windows: netsh advfirewall firewall add rule name=\"Limit ICMP\" "
            "protocol=icmpv4:8,any dir=in action=block remoteip=<attacker>"
        ),
        "monitoring_recommendation": (
            "Alert above 100 ICMP packets/second to any single host. Watch for "
            "oversized echo requests -- normal pings are 64 bytes."
        ),
        "verification_steps": (
            "1. Confirm the ICMP rate in the traffic graph has dropped.\n"
            "2. ping the host from a clean machine and confirm normal latency.\n"
            "3. Verify legitimate ICMP (traceroute, MTU discovery) still functions."
        ),
        "reference_commands": (
            "ping -n 4 <target>                        :: Windows connectivity test\n"
            "ping -c 4 <target>                        # Linux\n"
            "tracert <target>  /  traceroute <target>  # path still working?"
        ),
        "reference_links": "MITRE ATT&CK T1498 Network Denial of Service",
        "applies_to_ports": "",
    },
    {
        "threat_key": "HTTP_FLOOD",
        "title": "HTTP request flood",
        "category": AttackCategory.HTTP_FLOOD,
        "severity": Severity.HIGH,
        "explanation": (
            "A high rate of HTTP requests -- often to an expensive endpoint such as a "
            "search or login page -- designed to exhaust application resources rather "
            "than network bandwidth."
        ),
        "why_dangerous": (
            "Application-layer floods are hard to distinguish from a traffic spike "
            "because each request is individually legitimate. A few thousand requests "
            "per second against a database-backed page will take down a server that "
            "would shrug off far more raw bandwidth."
        ),
        "immediate_action": (
            "1. Enable per-IP request rate limiting at the web server.\n"
            "2. Identify the targeted endpoint and put it behind a cache or a "
            "CAPTCHA.\n"
            "3. Block the worst offenders by IP; check whether they share a "
            "User-Agent or request pattern you can filter on instead."
        ),
        "long_term_fix": (
            "Deploy a reverse proxy or WAF with rate limiting and bot detection. "
            "Cache expensive responses. Ensure the application degrades gracefully "
            "under load rather than exhausting the database connection pool."
        ),
        "firewall_recommendation": (
            "nginx:\n"
            "  limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;\n"
            "  limit_req zone=one burst=20 nodelay;\n"
            "Apache: mod_evasive with DOSPageCount 5, DOSSiteCount 50\n"
            "Connection cap at the firewall:\n"
            "  iptables -A INPUT -p tcp --dport 80 -m connlimit "
            "--connlimit-above 30 -j REJECT"
        ),
        "monitoring_recommendation": (
            "Alert on requests-per-minute per source IP above your 95th percentile. "
            "Watch the ratio of unique sessions to requests -- a flood has very few "
            "sessions and very many requests."
        ),
        "verification_steps": (
            "1. Load the site from a clean network and confirm normal response time.\n"
            "2. Check web server error rate has returned to baseline.\n"
            "3. Confirm the rate limiter is logging rejections."
        ),
        "reference_commands": (
            "curl -o /dev/null -s -w \"%{time_total}\\n\" http://<target>/\n"
            "Get-Content access.log -Tail 100 | Group-Object            :: top talkers"
        ),
        "reference_links": "MITRE ATT&CK T1499.002 Service Exhaustion Flood",
        "applies_to_ports": "80,443,8080,8443",
    },

    # ---------------------------------------------- exposed services --
    {
        "threat_key": "EXPOSED_TELNET",
        "title": "Telnet service exposed (port 23)",
        "category": AttackCategory.POLICY_VIOLATION,
        "severity": Severity.CRITICAL,
        "explanation": (
            "Telnet is listening. The protocol has no encryption whatsoever: "
            "usernames, passwords and every keystroke of the session travel the "
            "network in plain text."
        ),
        "why_dangerous": (
            "Anyone able to see the traffic -- any host on the same segment, any "
            "compromised switch, any machine that can be tricked into an ARP spoof -- "
            "reads the administrator password directly off the wire. There is no "
            "configuration that makes Telnet safe."
        ),
        "immediate_action": (
            "1. Disable the Telnet service now. There is no legitimate reason to run "
            "it on a modern network.\n"
            "2. Assume every credential ever typed into it is compromised and rotate "
            "them.\n"
            "3. If a legacy device genuinely cannot do SSH, put it on an isolated "
            "VLAN reachable only from a single jump host."
        ),
        "long_term_fix": (
            "Replace with SSH everywhere. Add a build check that fails if port 23 "
            "is open on any managed device. For legacy hardware, front it with a "
            "serial console server or a Telnet-to-SSH gateway."
        ),
        "firewall_recommendation": (
            "  netsh advfirewall firewall add rule name=\"Block Telnet\" "
            "dir=in action=block protocol=TCP localport=23\n"
            "  iptables -A INPUT -p tcp --dport 23 -j DROP"
        ),
        "monitoring_recommendation": (
            "Alert on any successful TCP connection to port 23 anywhere in the "
            "environment. Include port 23 in every scheduled AETHRA-SEC scan."
        ),
        "verification_steps": (
            "1. Re-scan the host and confirm port 23 reports closed or filtered.\n"
            "2. telnet <host> 23 -- confirm the connection is refused.\n"
            "3. Confirm the replacement SSH service works before you disconnect."
        ),
        "reference_commands": (
            "dism /online /disable-feature /featurename:TelnetServer  :: Windows\n"
            "sc config tlntsvr start= disabled                        :: disable svc\n"
            "systemctl disable --now telnet.socket                    # Linux"
        ),
        "reference_links": "CWE-319 Cleartext Transmission | CIS Benchmark",
        "applies_to_ports": "23",
    },
    {
        "threat_key": "EXPOSED_FTP",
        "title": "FTP service exposed (port 21)",
        "category": AttackCategory.POLICY_VIOLATION,
        "severity": Severity.HIGH,
        "explanation": (
            "An FTP server is listening. Classic FTP sends credentials and file "
            "contents unencrypted, and many deployments also permit anonymous access "
            "without anyone realising."
        ),
        "why_dangerous": (
            "Credentials are readable on the wire. Anonymous or misconfigured FTP is "
            "a favourite drop point for attackers staging tools, and writable FTP "
            "roots that overlap a web root turn into remote code execution."
        ),
        "immediate_action": (
            "1. Test for anonymous access -- ftp <host>, log in as 'anonymous'. If it "
            "works, disable it immediately.\n"
            "2. Verify the FTP root cannot write into any web-served directory.\n"
            "3. Restrict the service to known client addresses while you plan the "
            "migration."
        ),
        "long_term_fix": (
            "Migrate to SFTP (over SSH) or FTPS. Disable anonymous access "
            "permanently, chroot each user to their own directory, and require "
            "per-user accounts rather than a shared login."
        ),
        "firewall_recommendation": (
            "  iptables -A INPUT -p tcp --dport 21 -s <trusted-net> -j ACCEPT\n"
            "  iptables -A INPUT -p tcp --dport 21 -j DROP\n"
            "Remember FTP's data channel: passive mode needs a defined port range, "
            "so configure it explicitly rather than opening everything."
        ),
        "monitoring_recommendation": (
            "Alert on anonymous logins and on any upload to a writable directory. "
            "Log all FTP commands, not just connections."
        ),
        "verification_steps": (
            "1. Confirm anonymous login is refused.\n"
            "2. Confirm SFTP works for the users who need it.\n"
            "3. Re-scan and confirm port 21 is closed or restricted."
        ),
        "reference_commands": (
            "ftp <host>                                # try anonymous\n"
            "nmap --script ftp-anon -p 21 <host>       # automated check\n"
            "sftp user@<host>                          # verify the replacement"
        ),
        "reference_links": "CWE-319 | MITRE ATT&CK T1071.002",
        "applies_to_ports": "21",
    },
    {
        "threat_key": "EXPOSED_SMB",
        "title": "SMB file sharing exposed (port 445)",
        "category": AttackCategory.EXPLOITATION,
        "severity": Severity.CRITICAL,
        "explanation": (
            "SMB is reachable. This is the protocol behind Windows file and printer "
            "sharing, and the propagation path used by WannaCry, NotPetya and most "
            "modern ransomware."
        ),
        "why_dangerous": (
            "SMB has a long history of critical remote code execution flaws "
            "(MS17-010/EternalBlue, SMBGhost). Even fully patched, exposed SMB leaks "
            "host and user information and enables relay attacks. If SMBv1 is still "
            "enabled, treat the host as already compromised."
        ),
        "immediate_action": (
            "1. Confirm SMBv1 is disabled -- this is the single highest-value "
            "action.\n"
            "2. Verify the host has the MS17-010 patch and every SMB update since.\n"
            "3. Block port 445 at every network boundary; it should never cross a "
            "perimeter.\n"
            "4. Audit which shares exist and who can reach them."
        ),
        "long_term_fix": (
            "Enforce SMBv3 with signing and encryption required. Remove unnecessary "
            "shares. Apply least-privilege share permissions. Segment file servers so "
            "SMB is only reachable from client VLANs that need it."
        ),
        "firewall_recommendation": (
            "  netsh advfirewall firewall add rule name=\"Block SMB inbound\" "
            "dir=in action=block protocol=TCP localport=445\n"
            "  iptables -A INPUT -p tcp --dport 445 ! -s <lan> -j DROP\n"
            "Also block 137-139 (NetBIOS) which leak the same information."
        ),
        "monitoring_recommendation": (
            "Alert on SMB traffic crossing network boundaries and on any SMBv1 "
            "negotiation. Watch for one host connecting to SMB on many hosts in "
            "quick succession -- that is ransomware spreading."
        ),
        "verification_steps": (
            "1. Get-SmbServerConfiguration | Select EnableSMB1Protocol -- must be "
            "False.\n"
            "2. Confirm signing is required: RequireSecuritySignature = True.\n"
            "3. Re-scan from outside the segment and confirm 445 is filtered."
        ),
        "reference_commands": (
            "Get-SmbServerConfiguration | fl EnableSMB1Protocol,RequireSecuritySignature\n"
            "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n"
            "Get-SmbShare                              :: list shares\n"
            "nmap --script smb-vuln-ms17-010 -p 445 <host>"
        ),
        "reference_links": (
            "MS17-010 | MITRE ATT&CK T1021.002 SMB Shares | CVE-2020-0796"
        ),
        "applies_to_ports": "139,445",
    },
    {
        "threat_key": "EXPOSED_RDP",
        "title": "Remote Desktop exposed (port 3389)",
        "category": AttackCategory.EXPLOITATION,
        "severity": Severity.CRITICAL,
        "explanation": (
            "RDP is listening and reachable. Remote Desktop is the most heavily "
            "attacked remote-access service on the internet and the leading initial "
            "access vector for ransomware."
        ),
        "why_dangerous": (
            "Exposed RDP attracts continuous automated brute-forcing within minutes. "
            "Critical pre-authentication vulnerabilities (BlueKeep CVE-2019-0708) "
            "have allowed full compromise with no credentials at all. A single weak "
            "password on any account is enough."
        ),
        "immediate_action": (
            "1. Remove RDP from any internet-facing interface. Put it behind a VPN.\n"
            "2. Enable Network Level Authentication so credentials are required "
            "before a session is established.\n"
            "3. Restrict the firewall rule to a specific admin subnet.\n"
            "4. Check the security log for successful logons you cannot account for."
        ),
        "long_term_fix": (
            "Require MFA for all remote access. Use a Remote Desktop Gateway rather "
            "than direct exposure. Enforce account lockout, disable the local "
            "Administrator account for remote logon, and log every session."
        ),
        "firewall_recommendation": (
            "  netsh advfirewall firewall set rule group=\"remote desktop\" "
            "new enable=Yes remoteip=10.0.10.0/24\n"
            "  iptables -A INPUT -p tcp --dport 3389 -s <admin-net> -j ACCEPT\n"
            "  iptables -A INPUT -p tcp --dport 3389 -j DROP"
        ),
        "monitoring_recommendation": (
            "Alert on failed RDP logons (Event ID 4625, logon type 10) and on any "
            "successful RDP logon outside business hours or from an unfamiliar "
            "source address."
        ),
        "verification_steps": (
            "1. From outside the admin subnet, confirm 3389 is unreachable.\n"
            "2. Confirm NLA: (Get-WmiObject -Class Win32_TSGeneralSetting "
            "-Namespace root\\cimv2\\terminalservices).UserAuthenticationRequired "
            "must be 1.\n"
            "3. Verify the VPN path works before removing direct access."
        ),
        "reference_commands": (
            "Get-NetTCPConnection -LocalPort 3389\n"
            "Get-EventLog Security -InstanceId 4625 -Newest 20\n"
            "qwinsta                                   :: active sessions"
        ),
        "reference_links": (
            "CVE-2019-0708 BlueKeep | MITRE ATT&CK T1021.001 Remote Desktop Protocol"
        ),
        "applies_to_ports": "3389",
    },
    {
        "threat_key": "EXPOSED_DATABASE",
        "title": "Database service exposed to the network",
        "category": AttackCategory.POLICY_VIOLATION,
        "severity": Severity.CRITICAL,
        "explanation": (
            "A database port (MySQL 3306, MSSQL 1433, PostgreSQL 5432, MongoDB 27017, "
            "Redis 6379) is listening on a network-reachable interface rather than "
            "localhost."
        ),
        "why_dangerous": (
            "Databases hold the data everything else exists to protect. Several "
            "ship with no authentication by default (Redis, older MongoDB), and all "
            "of them are continuously scanned for and brute-forced. One exposed "
            "database is frequently the whole breach."
        ),
        "immediate_action": (
            "1. Bind the service to 127.0.0.1 unless remote access is genuinely "
            "required.\n"
            "2. Verify authentication is enabled and that no account has an empty or "
            "default password.\n"
            "3. Block the port at the firewall for everything except the application "
            "servers that need it.\n"
            "4. Check the database's own log for connections from addresses you do "
            "not recognise."
        ),
        "long_term_fix": (
            "Put databases on a dedicated back-end VLAN with no route from user "
            "networks. Require TLS for all connections. Use per-application accounts "
            "with least privilege -- never the root/sa account. Enable audit logging."
        ),
        "firewall_recommendation": (
            "  iptables -A INPUT -p tcp --dport 3306 -s <app-server> -j ACCEPT\n"
            "  iptables -A INPUT -p tcp --dport 3306 -j DROP\n"
            "MySQL: bind-address = 127.0.0.1 in my.cnf\n"
            "PostgreSQL: listen_addresses = 'localhost' and tighten pg_hba.conf\n"
            "Redis: bind 127.0.0.1 plus requirepass, and enable protected-mode"
        ),
        "monitoring_recommendation": (
            "Alert on any connection to a database port from outside the application "
            "tier. Log failed authentications and alert on more than 3 in a minute."
        ),
        "verification_steps": (
            "1. From a workstation, attempt to connect -- it must be refused.\n"
            "2. Confirm the application still works.\n"
            "3. Re-scan and confirm the port is filtered.\n"
            "4. Verify no account has a blank password."
        ),
        "reference_commands": (
            "SELECT user, host FROM mysql.user WHERE authentication_string = '';\n"
            "netstat -ano | findstr \"3306 1433 5432\"   :: what is bound where\n"
            "ss -tlnp | grep -E '3306|5432|27017|6379'"
        ),
        "reference_links": "CWE-306 Missing Authentication | CIS Database Benchmarks",
        "applies_to_ports": "1433,1521,3306,5432,6379,27017,9200",
    },
    {
        "threat_key": "EXPOSED_SSH",
        "title": "SSH service exposed",
        "category": AttackCategory.POLICY_VIOLATION,
        "severity": Severity.MEDIUM,
        "explanation": (
            "SSH is listening and reachable from the monitored network. SSH itself is "
            "sound -- the risk is the credentials in front of it and the exposure of "
            "the service to untrusted networks."
        ),
        "why_dangerous": (
            "SSH grants a shell. Any address that can reach it can attempt to guess "
            "passwords indefinitely, and a successful guess is game over for that "
            "host. Password authentication makes this a matter of time."
        ),
        "immediate_action": (
            "1. Confirm root login is disabled (PermitRootLogin no).\n"
            "2. Restrict the firewall rule to the administrative subnet.\n"
            "3. Review authorized_keys on every account for keys you do not "
            "recognise -- that is a common persistence mechanism."
        ),
        "long_term_fix": (
            "Move to key-based authentication only (PasswordAuthentication no), "
            "require MFA for the jump host, and set AllowUsers/AllowGroups so only "
            "named accounts can log in at all. Consider a non-standard port to cut "
            "log noise -- but treat that as tidiness, not security."
        ),
        "firewall_recommendation": (
            "  iptables -A INPUT -p tcp --dport 22 -s <admin-net> -j ACCEPT\n"
            "  iptables -A INPUT -p tcp --dport 22 -j DROP\n"
            "Add fail2ban with a 1-hour ban after 5 failures."
        ),
        "monitoring_recommendation": (
            "Alert on failed password attempts above 5 per minute and on any "
            "successful login from a new source address. Log key fingerprints used "
            "for each session."
        ),
        "verification_steps": (
            "1. sshd -T | grep -E 'permitrootlogin|passwordauthentication' -- confirm "
            "both are 'no'.\n"
            "2. From an unauthorised subnet, confirm the port is unreachable.\n"
            "3. Confirm your own key-based login still works before you log out."
        ),
        "reference_commands": (
            "sshd -T | grep -i permitrootlogin\n"
            "cat ~/.ssh/authorized_keys\n"
            "grep 'Accepted' /var/log/auth.log | tail -20"
        ),
        "reference_links": "MITRE ATT&CK T1021.004 SSH | CIS SSH Benchmark",
        "applies_to_ports": "22",
    },
    {
        "threat_key": "EXPOSED_VNC",
        "title": "VNC remote desktop exposed (port 5900)",
        "category": AttackCategory.EXPLOITATION,
        "severity": Severity.HIGH,
        "explanation": (
            "A VNC server is listening. VNC frequently runs with no password, a "
            "password limited to 8 characters, and no transport encryption."
        ),
        "why_dangerous": (
            "An unauthenticated VNC server hands full interactive desktop control to "
            "anyone who connects. Even with a password, the 8-character limit and "
            "weak challenge-response make it quick to break, and the session itself "
            "is unencrypted."
        ),
        "immediate_action": (
            "1. Test whether the server accepts a connection with no password. If it "
            "does, stop the service immediately.\n"
            "2. Block port 5900-5910 at the firewall.\n"
            "3. Check the host for signs of unauthorised interactive use."
        ),
        "long_term_fix": (
            "Tunnel VNC over SSH or a VPN and bind it to localhost only. Prefer RDP "
            "with NLA, or a managed remote-support tool with proper authentication."
        ),
        "firewall_recommendation": (
            "  iptables -A INPUT -p tcp --dport 5900:5910 -j DROP\n"
            "Bind to loopback and connect through SSH:\n"
            "  ssh -L 5900:localhost:5900 user@host"
        ),
        "monitoring_recommendation": (
            "Alert on any inbound connection to 5900-5910. These ports should be "
            "silent on a properly configured network."
        ),
        "verification_steps": (
            "1. Attempt a VNC connection from another host -- it must fail.\n"
            "2. Confirm the SSH-tunnelled path works for legitimate support.\n"
            "3. Re-scan and confirm the port is filtered."
        ),
        "reference_commands": (
            "nmap --script vnc-info -p 5900 <host>\n"
            "netstat -ano | findstr 5900"
        ),
        "reference_links": "CWE-521 Weak Password Requirements | MITRE T1021.005",
        "applies_to_ports": "5900,5901,5902",
    },
    {
        "threat_key": "CLEARTEXT_PROTOCOL",
        "title": "Cleartext protocol in use",
        "category": AttackCategory.POLICY_VIOLATION,
        "severity": Severity.MEDIUM,
        "explanation": (
            "Traffic was observed on a protocol that carries credentials or data "
            "without encryption -- HTTP, FTP, Telnet, POP3, IMAP, SNMPv1/v2c or "
            "cleartext LDAP."
        ),
        "why_dangerous": (
            "Anyone positioned on the path -- including any host that can ARP-spoof "
            "the segment -- reads the traffic. Session cookies and credentials "
            "captured this way need no cracking; they work immediately."
        ),
        "immediate_action": (
            "1. Identify which service is involved and who is using it.\n"
            "2. Enable the encrypted variant (HTTPS, FTPS/SFTP, IMAPS, SNMPv3, "
            "LDAPS) and redirect clients to it.\n"
            "3. Rotate any credential that has crossed the network in the clear."
        ),
        "long_term_fix": (
            "Enforce TLS everywhere: HSTS on web services, an internal certificate "
            "authority so internal services can have valid certificates, and a policy "
            "that fails the build if a cleartext protocol is enabled."
        ),
        "firewall_recommendation": (
            "Redirect HTTP to HTTPS at the load balancer, then block port 80 inbound "
            "once clients have migrated:\n"
            "  iptables -t nat -A PREROUTING -p tcp --dport 80 "
            "-j REDIRECT --to-port 443"
        ),
        "monitoring_recommendation": (
            "Use the AETHRA-SEC traffic view filtered to HTTP/FTP/Telnet to find "
            "remaining cleartext users. Alert on any authentication observed over an "
            "unencrypted protocol."
        ),
        "verification_steps": (
            "1. Filter live capture for the protocol and confirm the volume is zero.\n"
            "2. Confirm the encrypted service works for all clients.\n"
            "3. Confirm certificates are valid and not self-signed in production."
        ),
        "reference_commands": (
            "openssl s_client -connect <host>:443      # inspect the certificate\n"
            "curl -I http://<host>                     # check for HSTS + redirect"
        ),
        "reference_links": "CWE-319 Cleartext Transmission of Sensitive Information",
        "applies_to_ports": "21,23,25,80,110,143,161,389,514",
    },

    # ------------------------------------------------------- behaviour --
    {
        "threat_key": "SUSPICIOUS_PAYLOAD",
        "title": "Suspicious payload detected",
        "category": AttackCategory.SUSPICIOUS_PAYLOAD,
        "severity": Severity.HIGH,
        "explanation": (
            "Packet content matched a signature associated with exploitation -- shell "
            "code patterns, SQL injection strings, command injection, directory "
            "traversal or encoded payloads."
        ),
        "why_dangerous": (
            "Unlike scanning or flooding, this is an attempt at code execution or "
            "data theft against a specific service. If the target is vulnerable, the "
            "compromise may already have happened by the time you read the alert."
        ),
        "immediate_action": (
            "1. Determine whether the target service is actually vulnerable to what "
            "was attempted.\n"
            "2. Inspect that service's logs around the alert timestamp for signs of "
            "success -- unexpected errors, new files, new processes.\n"
            "3. Block the source.\n"
            "4. If there is any sign of success, isolate the host and begin incident "
            "response. Do not reboot: you will lose volatile evidence."
        ),
        "long_term_fix": (
            "Patch the targeted software. Deploy a WAF for web-facing services. Fix "
            "the underlying class of bug -- parameterised queries for SQL injection, "
            "allow-lists for command arguments, canonicalisation before path checks."
        ),
        "firewall_recommendation": (
            "Block the source, then add application-layer filtering. A network "
            "firewall alone cannot stop payload attacks -- they arrive over ports you "
            "must keep open. ModSecurity with the OWASP Core Rule Set is the standard "
            "starting point."
        ),
        "monitoring_recommendation": (
            "Keep Snort rules current. Enable full packet capture for the targeted "
            "host so the next attempt can be analysed completely. Alert on any "
            "process spawned by the web server user."
        ),
        "verification_steps": (
            "1. Confirm the service version is patched against the attempted "
            "exploit.\n"
            "2. Run a file-integrity check on the application directory.\n"
            "3. Review running processes and scheduled tasks for anything new.\n"
            "4. Re-test the specific attack safely in a lab and confirm it fails."
        ),
        "reference_commands": (
            "Get-Process | Sort-Object StartTime -Descending | Select -First 20\n"
            "Get-ScheduledTask | Where State -ne Disabled\n"
            "ps -eo pid,lstart,cmd --sort=start_time | tail -20"
        ),
        "reference_links": (
            "OWASP Top 10 | MITRE ATT&CK T1190 Exploit Public-Facing Application"
        ),
        "applies_to_ports": "",
    },
    {
        "threat_key": "MALWARE",
        "title": "Known malware signature matched",
        "category": AttackCategory.MALWARE,
        "severity": Severity.CRITICAL,
        "explanation": (
            "Traffic matched a signature for known malware -- command-and-control "
            "beaconing, a known dropper URL, or a recognised botnet protocol."
        ),
        "why_dangerous": (
            "This is not an attempt; it is evidence of an infection already present. "
            "Malware with C2 connectivity means an external operator has hands on a "
            "machine inside your network and can escalate at will."
        ),
        "immediate_action": (
            "1. Isolate the host from the network immediately -- disable the switch "
            "port, do not just unplug it if you need the memory image.\n"
            "2. Do NOT power it off; capture volatile memory first if you have the "
            "capability.\n"
            "3. Block the C2 destination at the perimeter for all hosts.\n"
            "4. Search for the same destination in traffic from other hosts -- "
            "infections rarely stop at one machine.\n"
            "5. Begin formal incident response and preserve evidence."
        ),
        "long_term_fix": (
            "Rebuild the affected host from known-good media; do not trust a cleaned "
            "system. Establish how it was infected and close that path. Deploy EDR, "
            "application allow-listing, and egress filtering so unknown outbound "
            "destinations are blocked by default."
        ),
        "firewall_recommendation": (
            "Block the C2 address and domain everywhere, then move to default-deny "
            "egress:\n"
            "  iptables -A OUTPUT -d <c2-ip> -j DROP\n"
            "  iptables -A FORWARD -d <c2-ip> -j DROP\n"
            "Force all web traffic through an inspecting proxy."
        ),
        "monitoring_recommendation": (
            "Alert on beaconing patterns -- regular, low-volume connections to the "
            "same destination. Monitor DNS for algorithmically generated domains. "
            "Keep signature feeds updated daily."
        ),
        "verification_steps": (
            "1. Confirm the host is off the network.\n"
            "2. Confirm no other host is contacting the same destination.\n"
            "3. After rebuild, monitor the host for 72 hours before returning it to "
            "the production VLAN.\n"
            "4. Confirm the infection vector is closed."
        ),
        "reference_commands": (
            "Get-NetTCPConnection -State Established | Sort RemoteAddress\n"
            "netstat -anob                             :: connections with process\n"
            "Get-MpThreatDetection                     :: Defender detections"
        ),
        "reference_links": (
            "MITRE ATT&CK TA0011 Command and Control | NIST SP 800-61 IR Guide"
        ),
        "applies_to_ports": "",
    },
    {
        "threat_key": "EXPLOITATION",
        "title": "Exploitation attempt against a service",
        "category": AttackCategory.EXPLOITATION,
        "severity": Severity.CRITICAL,
        "explanation": (
            "An attempt to trigger a specific software vulnerability was observed "
            "against a running service -- a buffer overflow, deserialisation attack, "
            "or a known CVE exploit."
        ),
        "why_dangerous": (
            "Successful exploitation gives code execution in the context of the "
            "service, which is usually a privileged account. This is the step where "
            "an outsider becomes an insider."
        ),
        "immediate_action": (
            "1. Identify the CVE or technique from the alert signature.\n"
            "2. Check the target's software version against the affected range.\n"
            "3. If vulnerable, take the service offline or block the source until it "
            "is patched.\n"
            "4. Inspect the service and system logs for evidence of success."
        ),
        "long_term_fix": (
            "Establish a patch SLA -- critical remote-code-execution fixes within 48 "
            "hours. Subscribe to vendor advisories for everything you run. Run "
            "services under least-privilege accounts so successful exploitation "
            "yields as little as possible."
        ),
        "firewall_recommendation": (
            "Block the source, then restrict the service to the addresses that "
            "legitimately need it. If the service must stay public, put an "
            "application-aware proxy in front of it."
        ),
        "monitoring_recommendation": (
            "Enable verbose logging on the targeted service. Alert on service "
            "crashes and restarts -- a failed exploit usually crashes the process "
            "first. Watch for new outbound connections from the service account."
        ),
        "verification_steps": (
            "1. Confirm the patched version is running.\n"
            "2. Re-run the AETHRA-SEC vulnerability scan and confirm the finding is "
            "gone.\n"
            "3. Review logs for the period before patching for signs of success.\n"
            "4. Verify the service account has no more privilege than it needs."
        ),
        "reference_commands": (
            "Get-HotFix | Sort InstalledOn -Descending | Select -First 10\n"
            "wmic qfe list brief                       :: installed patches\n"
            "nmap -sV --script vuln <host>             # re-check"
        ),
        "reference_links": "MITRE ATT&CK T1203 | CISA Known Exploited Vulnerabilities",
        "applies_to_ports": "",
    },
    {
        "threat_key": "ARP_SPOOFING",
        "title": "ARP spoofing / man-in-the-middle",
        "category": AttackCategory.ARP_SPOOFING,
        "severity": Severity.CRITICAL,
        "explanation": (
            "Conflicting ARP replies were observed -- one IP address claimed by more "
            "than one MAC address, or unsolicited ARP announcements. A host is "
            "attempting to redirect traffic through itself."
        ),
        "why_dangerous": (
            "A successful ARP spoof puts the attacker between two hosts, letting them "
            "read and modify every unencrypted packet. Credentials on cleartext "
            "protocols are captured instantly, and TLS can be stripped from careless "
            "clients."
        ),
        "immediate_action": (
            "1. Identify the offending MAC address and find the switch port it is "
            "on.\n"
            "2. Disable that port.\n"
            "3. Warn users on the segment that any credentials used recently over a "
            "cleartext protocol may be compromised.\n"
            "4. Check the gateway's ARP table for poisoned entries and clear them."
        ),
        "long_term_fix": (
            "Enable Dynamic ARP Inspection with DHCP snooping on all access switches. "
            "Configure static ARP entries for critical infrastructure. Enforce "
            "encryption everywhere so a MITM position yields nothing readable."
        ),
        "firewall_recommendation": (
            "This is a layer-2 attack -- a layer-3 firewall cannot see it. Fix it on "
            "the switch:\n"
            "  ip dhcp snooping\n"
            "  ip arp inspection vlan <id>\n"
            "  ip arp inspection validate src-mac dst-mac ip"
        ),
        "monitoring_recommendation": (
            "Keep the AETHRA-SEC ARP anomaly detector enabled. Alert on any IP-to-MAC "
            "binding change for gateway or server addresses -- those should never "
            "change unexpectedly."
        ),
        "verification_steps": (
            "1. arp -a on several hosts -- confirm the gateway MAC is consistent "
            "everywhere.\n"
            "2. Confirm the offending port is disabled.\n"
            "3. Confirm DAI is active: show ip arp inspection statistics."
        ),
        "reference_commands": (
            "arp -a                                    :: check gateway MAC\n"
            "Get-NetNeighbor -AddressFamily IPv4\n"
            "ip neigh show                             # Linux neighbour table"
        ),
        "reference_links": "MITRE ATT&CK T1557.002 ARP Cache Poisoning",
        "applies_to_ports": "",
    },
    {
        "threat_key": "DNS_TUNNELING",
        "title": "Possible DNS tunneling or exfiltration",
        "category": AttackCategory.DNS_TUNNELING,
        "severity": Severity.HIGH,
        "explanation": (
            "DNS traffic with unusual characteristics -- very long or high-entropy "
            "subdomain labels, an abnormal query rate, or a high proportion of TXT "
            "and NULL record types."
        ),
        "why_dangerous": (
            "DNS is allowed out of nearly every network, which makes it the favourite "
            "covert channel. Tunneling can carry command-and-control traffic or "
            "exfiltrate data steadily while looking like ordinary name resolution."
        ),
        "immediate_action": (
            "1. Identify the internal host generating the queries.\n"
            "2. Identify the parent domain being queried and block it.\n"
            "3. Inspect the host for malware -- legitimate software does not tunnel "
            "over DNS.\n"
            "4. Estimate how much data could have left based on query volume."
        ),
        "long_term_fix": (
            "Force all clients to use internal resolvers and block outbound port 53 "
            "from everything else. Log and inspect all DNS queries. Deploy DNS "
            "filtering with a reputation feed. Alert on newly registered domains."
        ),
        "firewall_recommendation": (
            "  iptables -A OUTPUT -p udp --dport 53 ! -d <internal-resolver> -j DROP\n"
            "  iptables -A OUTPUT -p tcp --dport 53 ! -d <internal-resolver> -j DROP\n"
            "Also block DNS-over-HTTPS endpoints if policy requires DNS visibility."
        ),
        "monitoring_recommendation": (
            "Alert on queries with labels longer than 50 characters, on more than 100 "
            "queries/minute from one host, and on a high ratio of NXDOMAIN responses "
            "(typical of domain-generation algorithms)."
        ),
        "verification_steps": (
            "1. Confirm the host now resolves only through internal DNS.\n"
            "2. Confirm outbound 53 is blocked for non-resolver hosts.\n"
            "3. Review resolver logs for the domain and confirm queries have "
            "stopped."
        ),
        "reference_commands": (
            "Resolve-DnsName <domain> -Type TXT\n"
            "nslookup -type=txt <domain>\n"
            "dig +short TXT <domain>"
        ),
        "reference_links": "MITRE ATT&CK T1071.004 DNS | T1048 Exfiltration",
        "applies_to_ports": "53",
    },
    {
        "threat_key": "DATA_EXFILTRATION",
        "title": "Possible data exfiltration",
        "category": AttackCategory.DATA_EXFILTRATION,
        "severity": Severity.CRITICAL,
        "explanation": (
            "An unusually large volume of outbound data to an external destination, "
            "or a sustained outbound transfer at a time or to a destination that does "
            "not match normal behaviour."
        ),
        "why_dangerous": (
            "This is the stage where a breach becomes a disclosure. Once data has "
            "left, no subsequent action recovers it -- the only useful response is "
            "speed."
        ),
        "immediate_action": (
            "1. Block the destination immediately; every minute is more data.\n"
            "2. Identify the source host and the process responsible.\n"
            "3. Isolate the host, preserving memory if possible.\n"
            "4. Determine what data the host had access to -- this drives the "
            "notification obligation.\n"
            "5. Escalate to management; exfiltration usually triggers legal duties."
        ),
        "long_term_fix": (
            "Default-deny egress filtering. Data loss prevention on endpoints and at "
            "the perimeter. Classify and encrypt sensitive data at rest so stolen "
            "copies are less useful. Restrict which hosts may reach the internet at "
            "all."
        ),
        "firewall_recommendation": (
            "  iptables -A OUTPUT -d <destination> -j DROP\n"
            "Then move to allow-listed egress: permit only the destinations and "
            "protocols the business needs, and log every denial."
        ),
        "monitoring_recommendation": (
            "Baseline normal outbound volume per host and alert on any 4x deviation. "
            "Alert on large uploads to cloud storage and file-sharing services. "
            "Monitor for transfers outside business hours."
        ),
        "verification_steps": (
            "1. Confirm outbound traffic to the destination is zero.\n"
            "2. Quantify what was transferred from the flow records.\n"
            "3. Confirm the source host is isolated.\n"
            "4. Preserve all evidence for the investigation."
        ),
        "reference_commands": (
            "Get-NetTCPConnection -State Established | "
            "Group RemoteAddress | Sort Count -Desc\n"
            "netstat -anob | findstr ESTABLISHED"
        ),
        "reference_links": "MITRE ATT&CK TA0010 Exfiltration | NIST SP 800-61",
        "applies_to_ports": "",
    },
    {
        "threat_key": "PROTOCOL_ANOMALY",
        "title": "Protocol anomaly detected",
        "category": AttackCategory.PROTOCOL_ANOMALY,
        "severity": Severity.MEDIUM,
        "explanation": (
            "Traffic that violates protocol expectations -- invalid TCP flag "
            "combinations (NULL, FIN, Xmas scans), a service running on a "
            "non-standard port, or malformed headers."
        ),
        "why_dangerous": (
            "Anomalies are used to evade simple filters and fingerprint operating "
            "systems. A service on an unexpected port may also be an attacker's "
            "backdoor deliberately placed where nobody looks."
        ),
        "immediate_action": (
            "1. Identify which anomaly fired and whether it maps to a known scan "
            "type.\n"
            "2. If a service is on an unexpected port, confirm it is authorised -- "
            "identify the process that owns it.\n"
            "3. Block the source if the pattern is clearly hostile."
        ),
        "long_term_fix": (
            "Use a stateful firewall that drops packets not belonging to a valid "
            "connection. Standardise services on their documented ports so anomalies "
            "are meaningful. Enable protocol validation on the IDS."
        ),
        "firewall_recommendation": (
            "Drop invalid flag combinations:\n"
            "  iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP\n"
            "  iptables -A INPUT -p tcp --tcp-flags ALL ALL -j DROP\n"
            "  iptables -A INPUT -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP\n"
            "  iptables -A INPUT -m conntrack --ctstate INVALID -j DROP"
        ),
        "monitoring_recommendation": (
            "Enable Snort's stream and frag3 preprocessors. Alert on services "
            "appearing on ports where AETHRA-SEC has not previously recorded them."
        ),
        "verification_steps": (
            "1. Confirm invalid packets are dropped at the firewall.\n"
            "2. Confirm every listening port maps to an authorised process.\n"
            "3. Re-scan and compare against the previous scan for new services."
        ),
        "reference_commands": (
            "Get-NetTCPConnection -State Listen | Select LocalPort,OwningProcess\n"
            "netstat -anob | findstr LISTENING\n"
            "lsof -i -P -n | grep LISTEN"
        ),
        "reference_links": "MITRE ATT&CK T1205 Traffic Signaling | RFC 793",
        "applies_to_ports": "",
    },
    {
        "threat_key": "WEB_ATTACK",
        "title": "Web application attack",
        "category": AttackCategory.WEB_ATTACK,
        "severity": Severity.HIGH,
        "explanation": (
            "Requests matching web attack patterns -- SQL injection, cross-site "
            "scripting, path traversal, local/remote file inclusion or command "
            "injection."
        ),
        "why_dangerous": (
            "Web applications are reachable by design, so the attacker needs no "
            "network foothold. SQL injection can dump an entire database in a single "
            "request; file inclusion often leads directly to code execution."
        ),
        "immediate_action": (
            "1. Check the web and application logs for the request and its response "
            "code -- a 200 where you expected a 403 means it may have worked.\n"
            "2. Block the source IP.\n"
            "3. If injection may have succeeded, review database logs for unusual "
            "queries and check for new administrative accounts.\n"
            "4. Enable WAF blocking mode if it was in detection-only mode."
        ),
        "long_term_fix": (
            "Fix the code: parameterised queries, output encoding, path "
            "canonicalisation, and strict input validation on an allow-list basis. "
            "Add security testing to the build pipeline so regressions are caught "
            "before deployment."
        ),
        "firewall_recommendation": (
            "Deploy ModSecurity with the OWASP Core Rule Set in front of the "
            "application. A network firewall cannot help here -- the traffic arrives "
            "on the port the application needs."
        ),
        "monitoring_recommendation": (
            "Alert on bursts of 4xx responses from one source (probing), and on any "
            "5xx spike (a successful injection often causes database errors first). "
            "Log full request URIs."
        ),
        "verification_steps": (
            "1. Reproduce the attack safely against a test copy and confirm it "
            "fails.\n"
            "2. Review the database for unauthorised changes.\n"
            "3. Confirm the WAF logs the attempt and blocks it.\n"
            "4. Check for web shells: search the web root for recently modified "
            "script files."
        ),
        "reference_commands": (
            "Get-ChildItem C:\\inetpub\\wwwroot -Recurse | "
            "Where LastWriteTime -gt (Get-Date).AddDays(-7)\n"
            "find /var/www -type f -mtime -7 -name '*.php'\n"
            "grep -E \"union.*select|<script\" access.log | tail -50"
        ),
        "reference_links": "OWASP Top 10 A03 Injection | MITRE ATT&CK T1190",
        "applies_to_ports": "80,443,8080,8443",
    },
    {
        "threat_key": "TRAFFIC_SPIKE",
        "title": "Abnormal traffic volume",
        "category": AttackCategory.PROTOCOL_ANOMALY,
        "severity": Severity.LOW,
        "explanation": (
            "Packet or byte rate rose well above the established baseline for this "
            "network without matching a known attack signature."
        ),
        "why_dangerous": (
            "Not every spike is an attack -- backups and updates cause them too. But "
            "an unexplained spike is the first symptom of a flood, a worm spreading, "
            "or bulk data leaving, and it deserves an explanation rather than a "
            "dismissal."
        ),
        "immediate_action": (
            "1. Identify the top talkers in the AETHRA-SEC traffic view.\n"
            "2. Determine whether the volume matches a scheduled activity.\n"
            "3. If the source is unexpected, capture a sample and inspect the "
            "protocol mix."
        ),
        "long_term_fix": (
            "Establish and document a traffic baseline per hour of day. Schedule "
            "bulk operations in defined windows so they are distinguishable from "
            "incidents. Apply QoS so a spike cannot starve critical services."
        ),
        "firewall_recommendation": (
            "Apply per-host bandwidth limits at the switch or firewall so no single "
            "machine can saturate the segment, whatever the cause."
        ),
        "monitoring_recommendation": (
            "Tune the AETHRA-SEC spike multiplier (default 4x baseline) to your "
            "environment. Correlate spikes with the change calendar before "
            "escalating."
        ),
        "verification_steps": (
            "1. Confirm the traffic rate has returned to baseline.\n"
            "2. Confirm the cause was identified and documented.\n"
            "3. If it was legitimate, record it so the same spike is not "
            "re-investigated next week."
        ),
        "reference_commands": (
            "Get-NetAdapterStatistics\n"
            "iftop -i eth0                             # live per-flow bandwidth\n"
            "nload                                     # interface throughput"
        ),
        "reference_links": "NIST SP 800-94 Guide to IDPS",
        "applies_to_ports": "",
    },
    {
        "threat_key": "WEAK_SERVICE_VERSION",
        "title": "Outdated or vulnerable service version",
        "category": AttackCategory.EXPLOITATION,
        "severity": Severity.HIGH,
        "explanation": (
            "Version detection identified software with publicly known "
            "vulnerabilities. The banner alone tells an attacker which exploit to "
            "reach for."
        ),
        "why_dangerous": (
            "Exploits for published vulnerabilities are usually available within days "
            "and are automated within weeks. Running a known-vulnerable version on a "
            "reachable service is the most predictable way to be compromised."
        ),
        "immediate_action": (
            "1. Record the exact product and version.\n"
            "2. Check the vendor advisory and CISA's Known Exploited Vulnerabilities "
            "catalogue for active exploitation.\n"
            "3. If actively exploited, patch or take the service offline today.\n"
            "4. Otherwise restrict access to the service while you schedule the "
            "patch."
        ),
        "long_term_fix": (
            "Automate patching. Maintain a software inventory so you know what you "
            "run. Subscribe to advisories for every product in that inventory. Set a "
            "patch SLA by severity and measure against it."
        ),
        "firewall_recommendation": (
            "Restrict the service to the smallest possible set of source addresses "
            "until it is patched. This buys time; it is not a fix."
        ),
        "monitoring_recommendation": (
            "Schedule a weekly AETHRA-SEC version scan and diff it against the "
            "previous run so new or regressed versions surface automatically. Enable "
            "IDS rules specific to the identified CVEs."
        ),
        "verification_steps": (
            "1. Re-run the scan and confirm the version string has changed.\n"
            "2. Confirm the service restarted after patching -- a patched binary "
            "with an old process still running is still vulnerable.\n"
            "3. Confirm the vulnerability finding is now closed in AETHRA-SEC."
        ),
        "reference_commands": (
            "nmap -sV -p <port> <host>                 # confirm the new version\n"
            "Get-HotFix | Select -First 10\n"
            "apt list --upgradable                     # Linux pending updates"
        ),
        "reference_links": "CISA KEV Catalogue | NVD | MITRE ATT&CK T1190",
        "applies_to_ports": "",
    },
    {
        "threat_key": "DOS",
        "title": "Denial of service condition",
        "category": AttackCategory.DOS,
        "severity": Severity.HIGH,
        "explanation": (
            "A pattern consistent with resource exhaustion was observed against a "
            "host or service, without matching one of the specific flood signatures."
        ),
        "why_dangerous": (
            "Availability is one third of the CIA triad. A service nobody can reach "
            "has failed regardless of how well its data is protected -- and outages "
            "are frequently used as cover for other activity."
        ),
        "immediate_action": (
            "1. Confirm the affected service is genuinely degraded.\n"
            "2. Identify the traffic pattern driving it.\n"
            "3. Apply rate limiting at the nearest upstream point.\n"
            "4. Check for concurrent alerts elsewhere -- do not tunnel-vision on the "
            "outage."
        ),
        "long_term_fix": (
            "Build capacity headroom and set resource limits so one client cannot "
            "consume everything. Deploy load balancing with health checks. Document "
            "and rehearse a DoS response runbook."
        ),
        "firewall_recommendation": (
            "Connection limits per source, SYN proxying, and an upstream scrubbing "
            "arrangement with your provider for volumes above your link capacity."
        ),
        "monitoring_recommendation": (
            "Monitor service response time as well as packet rate -- degradation "
            "usually shows in latency before it shows in throughput."
        ),
        "verification_steps": (
            "1. Confirm response times are back to normal.\n"
            "2. Confirm rate limits are active and logging.\n"
            "3. Document the event and the traffic volume for capacity planning."
        ),
        "reference_commands": (
            "Test-NetConnection <host> -Port <port>\n"
            "Get-Counter '\\Processor(_Total)\\% Processor Time'\n"
            "uptime; vmstat 1 5                        # Linux load"
        ),
        "reference_links": "MITRE ATT&CK T1498 | NIST SP 800-61",
        "applies_to_ports": "",
    },
    {
        "threat_key": "POLICY_VIOLATION",
        "title": "Security policy violation",
        "category": AttackCategory.POLICY_VIOLATION,
        "severity": Severity.LOW,
        "explanation": (
            "Activity that breaches configured policy without being an attack -- an "
            "unauthorised service, a prohibited protocol, or a device that should not "
            "be on this segment."
        ),
        "why_dangerous": (
            "Policy exists because each rule closes a path an attacker would "
            "otherwise use. Violations also indicate a gap between what you think is "
            "running and what actually is, which undermines every other control."
        ),
        "immediate_action": (
            "1. Identify the responsible user or system owner.\n"
            "2. Determine whether it is deliberate, accidental, or an unapproved "
            "change.\n"
            "3. Remediate the specific violation.\n"
            "4. Record it -- repeated violations of the same rule usually mean the "
            "rule is impractical, not that users are careless."
        ),
        "long_term_fix": (
            "Enforce policy technically rather than by documentation: network access "
            "control, configuration management with drift detection, and application "
            "allow-listing. Review policies that are violated often."
        ),
        "firewall_recommendation": (
            "Encode the policy as firewall rules so violations are blocked rather "
            "than merely detected."
        ),
        "monitoring_recommendation": (
            "Track violation counts by rule and by owner. A rising trend on one rule "
            "is a signal about the rule."
        ),
        "verification_steps": (
            "1. Confirm the specific violation is resolved.\n"
            "2. Confirm the technical control now prevents recurrence.\n"
            "3. Re-scan to confirm compliance."
        ),
        "reference_commands": (
            "Get-Service | Where Status -eq Running | Sort Name\n"
            "Get-NetFirewallRule -Enabled True | Select DisplayName,Direction,Action"
        ),
        "reference_links": "CIS Controls | ISO 27001 A.12",
        "applies_to_ports": "",
    },
    {
        "threat_key": "UNKNOWN",
        "title": "Uncategorised suspicious activity",
        "category": AttackCategory.UNKNOWN,
        "severity": Severity.LOW,
        "explanation": (
            "Activity was flagged that does not match any known category. This "
            "usually means a custom rule fired, or behaviour deviated from baseline "
            "in a way the classifier could not name."
        ),
        "why_dangerous": (
            "Novel attacks are unknown by definition. An uncategorised alert is the "
            "one most likely to be dismissed and the one most likely to represent "
            "something genuinely new."
        ),
        "immediate_action": (
            "1. Examine the raw alert and the surrounding packets.\n"
            "2. Establish the source, destination and protocol.\n"
            "3. Compare against normal behaviour for those hosts.\n"
            "4. If it looks hostile, treat it as the closest matching category and "
            "follow that guidance."
        ),
        "long_term_fix": (
            "Once identified, add a specific detection rule and a knowledge-base "
            "entry so the next occurrence is categorised automatically. An "
            "uncategorised alert should be a one-time event, not a recurring one."
        ),
        "firewall_recommendation": (
            "Do not block on an unknown alert alone -- confirm the behaviour first. "
            "Blocking on unverified detections trains the team to distrust the "
            "system."
        ),
        "monitoring_recommendation": (
            "Enable full packet capture for the involved hosts so the next occurrence "
            "can be analysed completely."
        ),
        "verification_steps": (
            "1. Document what the activity turned out to be.\n"
            "2. Add or tune a rule so it is categorised next time.\n"
            "3. Record the verdict in AETHRA-SEC so it feeds the accuracy metrics."
        ),
        "reference_commands": (
            "tshark -r capture.pcap -Y \"ip.addr==<host>\" -c 100\n"
            "Get-NetTCPConnection | Where RemoteAddress -eq '<ip>'"
        ),
        "reference_links": "NIST SP 800-94 | SANS Incident Handler's Handbook",
        "applies_to_ports": "",
    },
]


def entries() -> List[Dict[str, Any]]:
    """Knowledge-base rows normalised for database insertion."""
    out: List[Dict[str, Any]] = []
    for entry in KNOWLEDGE_BASE:
        row = dict(entry)
        row["category"] = str(row["category"])
        row["severity"] = str(row["severity"])
        row["is_builtin"] = True
        row["is_active"] = True
        out.append(row)
    return out


def by_key(threat_key: str) -> Dict[str, Any] | None:
    for entry in entries():
        if entry["threat_key"] == threat_key:
            return entry
    return None


def keys() -> List[str]:
    return [e["threat_key"] for e in KNOWLEDGE_BASE]


#: Ports that map directly to a dedicated knowledge-base entry.
PORT_TO_KEY = {
    21: "EXPOSED_FTP",
    22: "EXPOSED_SSH",
    23: "EXPOSED_TELNET",
    139: "EXPOSED_SMB",
    445: "EXPOSED_SMB",
    1433: "EXPOSED_DATABASE",
    1521: "EXPOSED_DATABASE",
    3306: "EXPOSED_DATABASE",
    3389: "EXPOSED_RDP",
    5432: "EXPOSED_DATABASE",
    5900: "EXPOSED_VNC",
    5901: "EXPOSED_VNC",
    6379: "EXPOSED_DATABASE",
    9200: "EXPOSED_DATABASE",
    27017: "EXPOSED_DATABASE",
    25: "CLEARTEXT_PROTOCOL",
    80: "CLEARTEXT_PROTOCOL",
    110: "CLEARTEXT_PROTOCOL",
    143: "CLEARTEXT_PROTOCOL",
    161: "CLEARTEXT_PROTOCOL",
    389: "CLEARTEXT_PROTOCOL",
    53: "DNS_TUNNELING",
}

#: Attack category -> knowledge-base key, used when no port context exists.
CATEGORY_TO_KEY = {
    AttackCategory.PORT_SCAN: "PORT_SCAN",
    AttackCategory.RECONNAISSANCE: "RECONNAISSANCE",
    AttackCategory.BRUTE_FORCE: "BRUTE_FORCE",
    AttackCategory.SYN_FLOOD: "SYN_FLOOD",
    AttackCategory.UDP_FLOOD: "UDP_FLOOD",
    AttackCategory.ICMP_FLOOD: "ICMP_FLOOD",
    AttackCategory.HTTP_FLOOD: "HTTP_FLOOD",
    AttackCategory.DOS: "DOS",
    AttackCategory.SUSPICIOUS_PAYLOAD: "SUSPICIOUS_PAYLOAD",
    AttackCategory.MALWARE: "MALWARE",
    AttackCategory.EXPLOITATION: "EXPLOITATION",
    AttackCategory.POLICY_VIOLATION: "POLICY_VIOLATION",
    AttackCategory.PROTOCOL_ANOMALY: "PROTOCOL_ANOMALY",
    AttackCategory.DATA_EXFILTRATION: "DATA_EXFILTRATION",
    AttackCategory.ARP_SPOOFING: "ARP_SPOOFING",
    AttackCategory.DNS_TUNNELING: "DNS_TUNNELING",
    AttackCategory.WEB_ATTACK: "WEB_ATTACK",
    AttackCategory.UNKNOWN: "UNKNOWN",
}
