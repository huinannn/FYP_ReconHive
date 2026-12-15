# ============================================================
# mitre_map.py — Map what ReconHive observed to MITRE ATT&CK techniques
# ============================================================
# Two kinds of evidence, both already in the database:
#   1. ML flows    the attack-type model says WHAT the attack is (Brute Force, DoS, Web Attack, …),
#                  which maps directly to one technique (ATTACK_TECHNIQUE below). Only flows the
#                  risk model rated MEDIUM / HIGH are mapped. If the attack-type model has no answer
#                  (older flows, or it says Benign while the risk model says attack), the technique
#                  is estimated from the risk level and port and marked "estimated".
#   2. Honeypot    what the attacker did inside Cowrie:
#                  failed logins → T1110.001, successful login → T1078,
#                  each typed command is checked against COMMAND_RULES below.
# Commands that match no rule are reported as "unmapped", so nothing is hidden.
# Technique IDs and names: https://attack.mitre.org (Enterprise ATT&CK)
# ============================================================
import re, calendar, time, shlex
from database import db

# Tactics in ATT&CK kill-chain order (only the ones ReconHive can observe)
# ATT&CK v20 Enterprise has 15 tactics (Defense Evasion was split into Stealth and Defense
# Impairment). Resource Development is left out: it happens on the attacker's own infrastructure.
TACTICS = ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
           "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
           "Collection", "Command and Control", "Exfiltration", "Impact"]

# Techniques with mapping rules: id → (name, tactic, evidence source).
TECHNIQUES = {
    "T1595":     ("Active Scanning",                          "Reconnaissance",      "ML model"),
    "T1190":     ("Exploit Public-Facing Application",        "Initial Access",      "ML model"),
    "T1078":     ("Valid Accounts",                           "Initial Access",      "Honeypot"),
    "T1059":     ("Command and Scripting Interpreter",        "Execution",           "Honeypot"),
    "T1059.004": ("Unix Shell",                               "Execution",           "Honeypot"),
    "T1059.006": ("Python",                                   "Execution",           "Honeypot"),
    "T1053.003": ("Scheduled Task: Cron",                     "Persistence",         "Honeypot"),
    "T1098":     ("Account Manipulation",                     "Persistence",         "Honeypot"),
    "T1098.004": ("SSH Authorized Keys",                      "Persistence",         "Honeypot"),
    "T1136.001": ("Create Account: Local Account",            "Persistence",         "Honeypot"),
    "T1543.002": ("Systemd Service",                          "Persistence",         "Honeypot"),
    "T1546.004": ("Unix Shell Configuration Modification",    "Persistence",         "Honeypot"),
    "T1548.003": ("Sudo and Sudo Caching",                    "Privilege Escalation","Honeypot"),
    "T1070.003": ("Clear Command History",                    "Stealth",             "Honeypot"),
    "T1070.004": ("File Deletion",                            "Stealth",             "Honeypot"),
    "T1140":     ("Deobfuscate/Decode Files or Information",  "Stealth",             "Honeypot"),
    "T1222.002": ("Linux and Mac Permissions",                "Defense Impairment",  "Honeypot"),
    "T1685":     ("Disable or Modify Tools",                  "Defense Impairment",  "Honeypot"),
    "T1685.004": ("Disable or Modify Linux Audit System Log", "Defense Impairment",  "Honeypot"),
    "T1685.006": ("Clear Linux or Mac System Logs",           "Defense Impairment",  "Honeypot"),
    "T1686":     ("Disable or Modify System Firewall",        "Defense Impairment",  "Honeypot"),
    "T1690":     ("Prevent Command History Logging",          "Defense Impairment",  "Honeypot"),
    "T1110":     ("Brute Force",                              "Credential Access",   "ML model"),
    "T1110.001": ("Password Guessing",                        "Credential Access",   "Honeypot"),
    "T1003.008": ("/etc/passwd and /etc/shadow",              "Credential Access",   "Honeypot"),
    "T1046":     ("Network Service Discovery",                "Discovery",           "ML model"),
    "T1082":     ("System Information Discovery",             "Discovery",           "Honeypot"),
    "T1033":     ("System Owner/User Discovery",              "Discovery",           "Honeypot"),
    "T1087.001": ("Account Discovery: Local Account",         "Discovery",           "Honeypot"),
    "T1083":     ("File and Directory Discovery",             "Discovery",           "Honeypot"),
    "T1057":     ("Process Discovery",                        "Discovery",           "Honeypot"),
    "T1016":     ("System Network Configuration Discovery",   "Discovery",           "Honeypot"),
    "T1049":     ("System Network Connections Discovery",     "Discovery",           "Honeypot"),
    "T1007":     ("System Service Discovery",                 "Discovery",           "Honeypot"),
    "T1018":     ("Remote System Discovery",                  "Discovery",           "Honeypot"),
    "T1021.004": ("Remote Services: SSH",                     "Lateral Movement",    "Honeypot"),
    "T1560.001": ("Archive via Utility",                      "Collection",          "Honeypot"),
    "T1071.001": ("Application Layer Protocol: Web Protocols","Command and Control", "ML model"),
    "T1105":     ("Ingress Tool Transfer",                    "Command and Control", "Honeypot"),
    "T1048":     ("Exfiltration Over Alternative Protocol",   "Exfiltration",        "Honeypot"),
    "T1499":     ("Endpoint Denial of Service",               "Impact",              "ML model"),
    "T1496":     ("Resource Hijacking",                       "Impact",              "Honeypot"),
    "T1485":     ("Data Destruction",                         "Impact",              "Honeypot"),
    "T1489":     ("Service Stop",                             "Impact",              "Honeypot"),
}

# Short explanatory summaries, not claims that an observed attempt succeeded.
DESCRIPTIONS = {
    "T1595": "Probing target infrastructure to identify reachable systems, services or potential weaknesses.",
    "T1190": "Attempting to exploit a weakness in an application exposed to the network.",
    "T1078": "Using existing account credentials to gain access.",
    "T1059": "Using a command or scripting interpreter to run instructions.",
    "T1059.004": "Using a Unix shell to execute commands or scripts.",
    "T1059.006": "Using Python to execute code or scripts.",
    "T1053.003": "Creating or modifying cron jobs to arrange recurring or scheduled execution.",
    "T1098": "Changing account settings or credentials to maintain or extend access.",
    "T1098.004": "Adding or changing SSH authorized keys to enable account access.",
    "T1136.001": "Creating a local account that can provide access to a system.",
    "T1543.002": "Creating or modifying a systemd service to execute code.",
    "T1546.004": "Changing shell startup configuration so instructions run when a shell starts.",
    "T1548.003": "Using sudo privileges or cached authorization to run commands with elevated access.",
    "T1070.003": "Clearing shell command history to reduce traces of activity.",
    "T1070.004": "Deleting files to remove tools, artifacts or other traces of activity.",
    "T1140": "Decoding or unpacking information or files for use on a system.",
    "T1222.002": "Changing file permissions, ownership or attributes on Linux or macOS. A recorded command indicates an attempt, not verified success.",
    "T1685": "Disabling or changing tools that could detect or interfere with attacker activity.",
    "T1685.004": "Disabling or changing Linux audit logging to reduce visibility.",
    "T1685.006": "Clearing system logs on Linux or macOS to remove activity records.",
    "T1686": "Changing or disabling firewall controls to permit otherwise restricted traffic.",
    "T1690": "Preventing shell commands from being saved to command history.",
    "T1110": "Repeatedly attempting authentication to discover usable credentials.",
    "T1110.001": "Trying candidate passwords to gain access to an account.",
    "T1003.008": "Accessing Unix account credential files to obtain authentication information.",
    "T1046": "Discovering network services through port or service enumeration.",
    "T1082": "Collecting information about a system's operating system, hardware or configuration.",
    "T1033": "Identifying the current user or other users interacting with a system.",
    "T1087.001": "Enumerating local user accounts and groups.",
    "T1083": "Listing or searching files and directories to understand their contents and locations.",
    "T1057": "Enumerating running processes to understand activity on a system.",
    "T1016": "Examining network interfaces, routes and related host network settings.",
    "T1049": "Examining active network connections and listening endpoints.",
    "T1007": "Enumerating services installed or running on a system.",
    "T1018": "Identifying other reachable systems or hosts on a network.",
    "T1021.004": "Using SSH to access another system remotely.",
    "T1560.001": "Using an archive utility to package collected data.",
    "T1071.001": "Using web protocols such as HTTP for command-and-control communication.",
    "T1105": "Transferring tools or other files into an environment from an external source.",
    "T1048": "Transferring data out through a protocol separate from the main command-and-control channel.",
    "T1499": "Attempting to exhaust endpoint or application resources to disrupt availability.",
    "T1496": "Using another system's resources for unauthorized work such as cryptocurrency mining.",
    "T1485": "Destroying data to disrupt access to systems or information.",
    "T1489": "Stopping services to interfere with system operations.",
}

# Attack type (from the attack-type model, trained on the CIC-IDS2017 labels) → technique
ATTACK_TECHNIQUE = {
    "PortScan":     "T1595",       # probing the server's ports from outside
    "Infiltration": "T1046",       # an infected inside host scanning the network
    "Brute Force":  "T1110",       # FTP/SSH-Patator, web login brute force
    "DoS":          "T1499",       # Hulk, GoldenEye, slowloris, Slowhttptest
    "DDoS":         "T1499",       # LOIC HTTP flood (application layer)
    "Web Attack":   "T1190",       # XSS, SQL injection
    "Heartbleed":   "T1190",       # OpenSSL exploit against a public service
    "Bot":          "T1071.001",   # Ares botnet talking to its C2 server over HTTP
}

# Ports of login services: used only by the fallback estimate
LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC",
               3306: "MySQL", 1433: "MSSQL", 5432: "PostgreSQL", 110: "POP3", 143: "IMAP", 25: "SMTP"}

# Honeypot commands → technique. CMD = the word is used as a command (start of the line or
# after ; & | ` $( sudo), so "free" in a filename or "id" inside "uid" does not match.
CMD = r"(?:^|[;&|`]\s*|\$\(\s*)(?:sudo\s+)?"
COMMAND_RULES = [
    (CMD + r"(uname|lscpu|hostname|free|df|uptime|nproc|dmidecode|nvidia-smi|lspci|lsblk)\b|/proc/(cpuinfo|meminfo|version|mounts)|/etc/(os-release|issue)\b", "T1082"),
    (CMD + r"(whoami|id|w|who|last|users)\b",                                  "T1033"),
    (r"/etc/shadow\b",                                                          "T1003.008"),
    (r"/etc/(passwd|group)\b|" + CMD + r"getent\s+(passwd|group)",              "T1087.001"),
    (CMD + r"(ls|find|pwd|locate|tree)\b",                                      "T1083"),
    (CMD + r"(ps|top|htop|pgrep)\b",                                            "T1057"),
    (CMD + r"(ifconfig|route|arp)\b|" + CMD + r"ip\s+(a|addr|r|route|link)\b|/etc/resolv\.conf", "T1016"),
    (CMD + r"(netstat|ss|lsof\s+-i)\b",                                         "T1049"),
    (CMD + r"(systemctl\s+(list-units|status)|service\s+--status-all)",         "T1007"),
    (CMD + r"(nmap|masscan|zmap|ping)\b",                                       "T1018"),
    (CMD + r"(wget|curl|tftp|ftpget)\b(?!.*(-T|--upload-file)\b)",              "T1105"),
    (CMD + r"curl\b.*\s(-T|--upload-file)\b|" + CMD + r"(nc|ncat)\b.*<",        "T1048"),
    (CMD + r"chmod\s+(?:-[Rcfv]+\s+)*(?:[0-7]{3,4}|[ugoa]*[+=-][rwxXstugo]+(?:,[ugoa]*[+=-][rwxXstugo]+)*)\s+\S+|" +
     CMD + r"chown\s+(?:-[Rcfv]+\s+)*(?!--)\S+\s+\S+|" +
     CMD + r"chattr\s+(?:-[RVf]+\s+)*[+=-][a-zA-Z]+\s+\S+",                "T1222.002"),
    (CMD + r"\./\S|" + CMD + r"(sh|bash|busybox)\s+(-c\s+)?\S|\|\s*(sh|bash)\b", "T1059.004"),
    (CMD + r"python[23]?(\.\d+)?\s+(-c\b|\S+\.py\b)|\|\s*python[23]?\b",        "T1059.006"),
    (CMD + r"(perl\s+-e|ruby\s+-e|php\s+-r)\b|\|\s*perl\b",                    "T1059"),
    (CMD + r"crontab\b|(?:>>?|tee\s|sed\s+-i).*?(?:/etc/cron|/var/spool/cron)", "T1053.003"),
    (r"authorized_keys",                                                        "T1098.004"),
    (CMD + r"(passwd|chpasswd|usermod)\b",                                      "T1098"),
    (CMD + r"(useradd|adduser)\b",                                              "T1136.001"),
    (CMD + r"systemctl\s+enable\b|/etc/systemd/system/|/lib/systemd/system/",   "T1543.002"),
    (r"(>|>>|tee\s|sed\s+-i).*(\.bashrc|\.bash_profile|\.profile|/etc/profile)\b", "T1546.004"),
    (CMD + r"history\s+-c|\.bash_history",                                      "T1070.003"),
    (r"unset\s+HISTFILE|HISTSIZE=0|HISTFILE=/dev/null|set\s+\+o\s+history",     "T1690"),
    (r"(\b(rm|shred|truncate)\b|>)[^;&|]*/var/log/|" + CMD + r"journalctl\s+--vacuum", "T1685.006"),   # deleting / emptying logs (reading them is not)
    (CMD + r"rm\s+-[a-z]*r[a-z]*f?\s+(/|/\*|/(home|etc|var|usr|bin|boot|root)\b)(\s|$)", "T1485"),
    (CMD + r"rm\b(?!\s+-[a-z]*r[a-z]*f?\s+(/|/\*|/(home|etc|var|usr|bin|boot|root)\b)(\s|$))", "T1070.004"),
    (r"\bbase64\s+(-d|--decode)\b|openssl\s+enc\s+-d|xxd\s+-r",                "T1140"),
    (CMD + r"(iptables\s+(-F|--flush)|ufw\s+disable)|systemctl\s+(stop|disable)\s+(firewalld|ufw|iptables)", "T1686"),
    (CMD + r"setenforce\s+0|systemctl\s+(stop|disable)\s+apparmor|service\s+apparmor\s+stop", "T1685"),
    (r"(systemctl\s+(stop|disable)|service)\s+auditd|auditctl\s+-[De]",          "T1685.004"),
    (r"\b(xmrig|minerd|cpuminer|cryptonight|nicehash)\b|stratum\+tcp://",       "T1496"),
    (CMD + r"(pkill|killall)\s+\S|" + CMD + r"kill\s+-(9|KILL|SIGKILL)\b|" + CMD +
     r"systemctl\s+(stop|disable)\s+(?!(firewalld|ufw|iptables|apparmor|auditd)\b)\S|" + CMD +
     r"service\s+(?!(apparmor|auditd)\b)\S+\s+stop\b",                         "T1489"),   # security tools → T1685/T1686 instead
    (CMD + r"(sudo\s+(-l|-i|-s|su)\b|su(\s+-)?(\s+root)?\s*($|[;&|]))",         "T1548.003"),
    (CMD + r"(ssh|sshpass)\s+\S",                                               "T1021.004"),
    (CMD + r"(tar\s+-?[a-z]*c[a-z]*\b|zip\s|7z\s+a\b|rar\s+a\b)",               "T1560.001"),
]
_RULES = [(re.compile(p, re.I), t) for p, t in COMMAND_RULES]


def info(tid):
    name, tactic, source = TECHNIQUES[tid]
    return {"id": tid, "name": name, "tactic": tactic, "source": source,
            "description": DESCRIPTIONS.get(tid, ""),
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}


def for_flow(risk_level, dst_port, attack_type=None):
    """(technique, evidence, estimated?) for one ML-rated flow, or None for LOW (normal traffic)."""
    if risk_level not in ("medium", "high"):
        return None
    if attack_type in ATTACK_TECHNIQUE:                      # attack-type model: direct mapping
        return ATTACK_TECHNIQUE[attack_type], f"ML attack type: {attack_type}", False
    if risk_level == "medium":                               # fallback: estimate from risk + port
        return "T1595", "MEDIUM risk: reconnaissance traffic (estimated)", True
    if dst_port in LOGIN_PORTS:
        return "T1110", f"HIGH risk flows to {LOGIN_PORTS[dst_port]} ({dst_port}) (estimated)", True
    return "T1499", f"HIGH risk flows to port {dst_port} (estimated)", True


def for_command(cmd):
    """All techniques one honeypot command matches (in COMMAND_RULES order, no duplicates)."""
    hits = list(dict.fromkeys(t for rx, t in _RULES if rx.search(cmd or "")))
    if "T1053.003" in hits and not _cron_change(cmd):
        hits.remove("T1053.003")
    return hits


def _cron_change(cmd):
    """Require an installation/edit attempt; reading or listing cron is not persistence."""
    if re.search(r"(?:>>?|tee\s|sed\s+-i).*?(?:/etc/cron|/var/spool/cron)", cmd):
        return True
    for part in re.split(r"[;&|]", cmd):
        try:
            args = shlex.split(part)
        except ValueError:
            continue
        if args[:1] == ["sudo"]: args = args[1:]
        if args[:1] != ["crontab"]: continue
        args = args[1:]
        if args[:1] == ["-u"]: args = args[2:]
        if not args or any(a in ("-l", "-r", "--help", "--version", "-h", "-V") for a in args): continue
        if "-e" in args or any(a == "-" or not a.startswith("-") for a in args): return True
    return False


def for_ip(ip, risk_level):
    """Technique behind an alert: the IP's most common attack type (and port) at that risk level."""
    row = db.query_one("""SELECT dst_port, attack_type, COUNT(*) AS n FROM flows WHERE src_ip = ? AND risk_level = ?
                          GROUP BY dst_port, attack_type ORDER BY n DESC LIMIT 1""", (ip, risk_level))
    hit = for_flow(risk_level, row["dst_port"] if row else None, row["attack_type"] if row else None)
    return [{**info(hit[0]), "estimated": hit[2]}] if hit else []


def observed():
    """(techniques seen, unmapped honeypot commands, coverage numbers) from the whole database."""
    seen = {}
    def add(tid, ip, ts, evidence, n=1, estimated=False):
        s = seen.setdefault(tid, {**info(tid), "ips": set(), "events": 0, "estimated": 0,
                                  "last_seen": 0, "evidence": set()})
        s["ips"].add(ip); s["events"] += n; s["estimated"] += n if estimated else 0
        s["last_seen"] = max(s["last_seen"], ts or 0); s["evidence"].add(evidence)

    # 1. ML models: MEDIUM / HIGH flows grouped by IP, attack type and port
    flows = {"total": 0, "estimated": 0}
    for r in db.query("""SELECT src_ip, risk_level, dst_port, attack_type, COUNT(*) AS n, MAX(ts) AS last FROM flows
                         WHERE risk_level IN ('medium', 'high') GROUP BY src_ip, risk_level, dst_port, attack_type"""):
        tid, evidence, est = for_flow(r["risk_level"], r["dst_port"], r["attack_type"])
        add(tid, r["src_ip"], r["last"], evidence, r["n"], est)
        flows["total"] += r["n"]; flows["estimated"] += r["n"] if est else 0

    # 2. Honeypot: logins and commands
    unmapped, cmds = {}, {"total": 0, "mapped": 0}
    for e in db.query("""SELECT src_ip, eventid, timestamp, input FROM honeypot_events
                         WHERE eventid IN ('cowrie.login.failed', 'cowrie.login.success', 'cowrie.command.input')"""):
        ts = _iso_to_unix(e["timestamp"])
        if e["eventid"] == "cowrie.login.failed":
            add("T1110.001", e["src_ip"], ts, "Failed logins in the Cowrie honeypot")
        elif e["eventid"] == "cowrie.login.success":
            add("T1078", e["src_ip"], ts, "Cowrie accepted a login in its simulated environment; real account validity is unverified", estimated=True)
        else:
            hits = for_command(e["input"])
            cmds["total"] += 1; cmds["mapped"] += bool(hits)
            for tid in hits:
                add(tid, e["src_ip"], ts, f"$ {e['input']}")
            if not hits:
                u = unmapped.setdefault(e["input"], {"cmd": e["input"], "count": 0, "ips": set(), "last_seen": 0})
                u["count"] += 1; u["ips"].add(e["src_ip"]); u["last_seen"] = max(u["last_seen"], ts)

    out = []
    for s in seen.values():
        ev = sorted(s["evidence"])
        out.append({**s, "ips": sorted(s["ips"]), "ip_count": len(s["ips"]),
                    "evidence": ev})
    order = {t: i for i, t in enumerate(TACTICS)}
    out.sort(key=lambda s: (order[s["tactic"]], -s["events"]))
    un = sorted(({**u, "ips": sorted(u["ips"]), "ip_count": len(u["ips"])} for u in unmapped.values()),
                key=lambda u: -u["count"])
    return out, un, {"flows": flows, "commands": cmds}


def matrix():
    """The ATT&CK matrix ReconHive covers: tactic columns, each technique with what was seen."""
    obs, unmapped, coverage = observed()
    seen = {s["id"]: s for s in obs}
    columns = []
    for tactic in TACTICS:
        cells = []
        for tid in TECHNIQUES:
            if TECHNIQUES[tid][1] != tactic: continue
            s = seen.get(tid)
            cells.append({**info(tid), "events": s["events"] if s else 0, "ip_count": s["ip_count"] if s else 0})
        columns.append({"tactic": tactic, "techniques": cells})
    return {"columns": columns, "observed": obs, "unmapped": unmapped, "coverage": coverage,
            "covered": len(TECHNIQUES), "seen": len(seen),
            "tactics_seen": len({s["tactic"] for s in obs}),
            "ips": len({ip for s in obs for ip in s["ips"]})}


def _iso_to_unix(ts):   # Cowrie: 2026-10-01T10:00:00.123456Z (UTC)
    try:
        return calendar.timegm(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return 0
