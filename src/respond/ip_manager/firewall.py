# ============================================================
# firewall.py — iptables DROP rules that enforce the blocklist
# ============================================================
# A blocked IP gets "iptables -I INPUT -s <ip> -j DROP": the server ignores every packet from it
# (SSH, the dashboard, the honeypot, the test web server). Same safety rules as honeypot_redirect.py:
# the IP is validated and passed as its own argument (no shell). Linux + root only; elsewhere
# drop() reports failure so a block is never recorded without a real rule behind it.
# Packet capture (scapy) still sees the packets, so a blocked IP's attempts remain visible as evidence.
# ============================================================
import ipaddress, subprocess, sys


def _cmd(action: str, ip: str) -> list:
    address = ipaddress.ip_address(ip)
    return ["ip6tables" if address.version == 6 else "iptables", action, "INPUT",
            "-s", str(address), "-j", "DROP"]


def _run(cmd):
    """Exit code of one iptables call; None if it could not run at all."""
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode
    except (OSError, subprocess.SubprocessError):
        return None


def present(ip: str):
    """True / False whether the DROP rule exists; None if iptables could not be asked."""
    if not sys.platform.startswith("linux"):
        return False
    rc = _run(_cmd("-C", ip))
    return True if rc == 0 else False if rc == 1 else None   # iptables -C: 0 = exists, 1 = not found


def drop(ip: str) -> bool:
    """Make sure the DROP rule is in place (inserted at the top of INPUT so no ACCEPT rule wins first)."""
    if not sys.platform.startswith("linux"):
        return False
    return present(ip) is True or _run(_cmd("-I", ip)) == 0


def allow(ip: str) -> bool:
    """Remove every copy of the DROP rule. True only when none is left."""
    if not sys.platform.startswith("linux"):
        return True   # no iptables, so no rule to remove
    for _ in range(5):
        if present(ip) is not True: break
        _run(_cmd("-D", ip))
    return present(ip) is False
