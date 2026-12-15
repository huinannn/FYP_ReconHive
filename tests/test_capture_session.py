"""Tests for the isolated-VMware SSH capture helper: session metadata, file handling,
manifest generation (compatible with prepare_dataset), and duplicate prevention."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detect.ml_classifier.offline import capture_session as cs
from detect.ml_classifier.offline import prepare_dataset as pd
from detect.live_monitor import feature_extractor as fx
from scapy.all import Ether, IP, TCP, Raw, wrpcap

KALI, UBU = "192.168.154.128", "192.168.154.129"


def tiny_ssh_pcap(path, sport=37812):
    pkts = []
    for t, src, sp, dst, dp, fl, pl in [
            (0.0, KALI, sport, UBU, 22, "S", b""), (0.1, UBU, 22, KALI, sport, "SA", b""),
            (0.2, KALI, sport, UBU, 22, "PA", b"x" * 20), (0.3, UBU, 22, KALI, sport, "PA", b"x" * 20),
            (1.0, KALI, sport, UBU, 22, "FA", b""), (1.1, UBU, 22, KALI, sport, "A", b""),
            (1.2, UBU, 22, KALI, sport, "FA", b""), (1.3, KALI, sport, UBU, 22, "A", b"")]:
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags=fl) / Raw(pl or b"")
        p.time = t; pkts.append(p)
    wrpcap(str(path), pkts)


class CaptureSessionTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        fx._flows.clear(); self.addCleanup(fx._flows.clear)

    def test_session_id_unique_and_scenario_tagged(self):
        a = cs.make_session_id("password_guessing")
        b = cs.make_session_id("password_guessing")
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith("ssh_password_guessing_"))

    def test_bpf_captures_only_lab_ssh(self):
        cmd = cs.build_tcpdump_cmd("ens33", KALI, UBU, self.dir / "x.pcap")
        self.assertEqual(cmd[:4], ["tcpdump", "-i", "ens33", "-n"])
        self.assertIn(f"tcp port 22 and host {KALI} and host {UBU}", cmd[-1])

    def test_auth_window_filter_keeps_attacker_only(self):
        text = "\n".join([
            f"Nov 12 10:00:01 h sshd[1]: Failed password for invalid user root from {KALI} port 37812 ssh2",
            f"Nov 12 10:00:02 h sshd[1]: Accepted password for alice from 10.9.9.9 port 5000 ssh2",   # other host
            "Nov 12 10:00:03 h CRON[2]: pam_unix session opened",                                      # not sshd pw
            f"Nov 12 10:00:04 h sshd[1]: Failed password for bob from {KALI} port 37812 ssh2"])
        out = cs.filter_auth_window(text, KALI)
        self.assertEqual(out.count("\n"), 2)                 # only the two attacker lines
        self.assertIn("port 37812", out)
        self.assertNotIn("10.9.9.9", out)

    def test_read_auth_slice_offset_and_rotation(self):
        log = self.dir / "auth.log"
        log.write_text("old line 1\nold line 2\n", encoding="utf-8")
        offset = log.stat().st_size
        with log.open("a", encoding="utf-8") as h:
            h.write("new line after offset\n")
        self.assertEqual(cs.read_auth_slice(log, offset).strip(), "new line after offset")
        log.write_text("rotated small\n", encoding="utf-8")   # file shrank → read whole file
        self.assertIn("rotated small", cs.read_auth_slice(log, offset))

    def test_sha256_file(self):
        f = self.dir / "a.bin"; f.write_bytes(b"hello")
        self.assertEqual(cs.sha256_file(f),
                         "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")

    def test_manifest_entry_is_consumable_by_prepare_dataset(self):
        pcap = self.dir / "train" / "s1.pcap"; pcap.parent.mkdir(parents=True)
        tiny_ssh_pcap(pcap, sport=37812)
        authlog = self.dir / "train" / "s1_auth.log"
        authlog.write_text("\n".join(
            f"Nov 12 10:00:0{i} h sshd[1]: Failed password for invalid user root from {KALI} port 37812 ssh2"
            for i in range(4)) + "\n", encoding="utf-8")
        session = {"session_id": "s1", "scenario": "password_guessing", "campaign_label": "attack",
                   "split": "train", "attacker_ip": KALI, "target_ip": UBU,
                   "pcap": "train/s1.pcap", "auth_log": "train/s1_auth.log",
                   "sha256": cs.sha256_file(pcap), "started": "t0", "ended": "t1"}
        manifest = cs.load_manifest(self.dir / "manifest.json")
        added, _ = cs.add_to_manifest(manifest, session)
        self.assertTrue(added)
        rows, stats = pd.build_rows(manifest, self.dir)        # end-to-end with the real pipeline
        self.assertEqual(stats["flows"], 1)
        self.assertEqual(rows[0]["flow_label"], "password_guessing")
        self.assertEqual(rows[0]["campaign_label"], "attack")
        self.assertEqual(rows[0]["split"], "train")

    def test_duplicate_prevention(self):
        pcap = self.dir / "a.pcap"; tiny_ssh_pcap(pcap)
        base = {"session_id": "s1", "scenario": "password_guessing", "campaign_label": "attack",
                "split": "train", "attacker_ip": KALI, "target_ip": UBU,
                "pcap": "a.pcap", "auth_log": "a.log", "sha256": cs.sha256_file(pcap)}
        m = cs.load_manifest(self.dir / "m.json")
        self.assertTrue(cs.add_to_manifest(m, base)[0])
        # same session id → refused
        self.assertFalse(cs.add_to_manifest(m, dict(base))[0])
        # new id but identical capture (same sha256) → refused
        dup_sha = dict(base, session_id="s2", pcap="b.pcap")
        ok, reason = cs.add_to_manifest(m, dup_sha)
        self.assertFalse(ok); self.assertIn("sha256", reason)
        # new id but same pcap path → refused
        dup_path = dict(base, session_id="s3", sha256="zzz")
        self.assertFalse(cs.add_to_manifest(m, dup_path)[0])
        self.assertEqual(len(m["campaigns"]), 1)              # only the first kept

    def test_split_conflict_is_warned(self):
        m = {"guess_threshold": 3, "campaigns": []}
        a = {"session_id": "s1", "scenario": "password_guessing", "campaign_label": "attack",
             "split": "train", "attacker_ip": KALI, "target_ip": UBU, "pcap": "a.pcap",
             "auth_log": "a.log", "sha256": "h1"}
        cs.add_to_manifest(m, a)
        b = dict(a, session_id="s2", split="test", pcap="b.pcap", sha256="h2")
        added, warn = cs.add_to_manifest(m, b)
        self.assertTrue(added)                                 # added, but flagged
        self.assertIsNotNone(warn); self.assertIn("split", warn)

    def test_single_failed_scenario_defaults_benign(self):
        self.assertEqual(cs.SCENARIOS["isolated_failed_auth"], "benign")
        self.assertEqual(cs.SCENARIOS["password_guessing"], "attack")


if __name__ == "__main__":
    unittest.main()
