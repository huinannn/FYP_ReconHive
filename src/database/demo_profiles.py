# demo_profiles.py — The demo source IPs (used by demo_data.py to create demo rows,
# and by retrain.py to skip them: the model is only retrained with real attackers, e.g. Kali → EC2)

# source IP → (CIC-IDS2017 label, number of flows, destination port)
PROFILES = {
    # brute force / DDoS → expected HIGH
    "218.92.0.112":   ("SSH-Patator", 40, 22),
    "61.177.172.140": ("SSH-Patator", 28, 22),
    "185.220.101.45": ("SSH-Patator", 22, 22),
    "45.148.10.95":   ("FTP-Patator", 18, 21),
    "103.145.13.24":  ("DDoS",        30, 80),
    "91.240.118.172": ("DDoS",        16, 80),
    # port scans → expected MEDIUM
    "167.94.138.35":  ("PortScan",    26, None),
    "71.6.199.23":    ("PortScan",    20, None),
    "198.235.24.130": ("PortScan",    18, None),
    "5.188.206.14":   ("PortScan",    14, None),
    "177.54.144.20":  ("PortScan",    12, None),
    # normal traffic → expected LOW
    "8.8.8.8":        ("BENIGN",      10, 443),
    "1.1.1.1":        ("BENIGN",       8, 443),
    "13.229.188.59":  ("BENIGN",      12, 443),
    "52.77.250.110":  ("BENIGN",       9, 80),
    "49.236.204.12":  ("BENIGN",       6, 443),
    "192.168.1.20":   ("BENIGN",       7, 443),
}
DEMO_IPS = frozenset(PROFILES)
