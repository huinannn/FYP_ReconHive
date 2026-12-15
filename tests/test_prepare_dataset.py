"""Tests for the offline modern-SSH dataset preparation pipeline (read-only)."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detect.ml_classifier.offline import prepare_dataset as pd
from detect.live_monitor import feature_extractor as fx
from scapy.all import Ether, IP, TCP, Raw, wrpcap

C, S = "192.168.154.128", "192.168.154.129"


def write_pcap(path, specs):
    """specs: list of (t, src, sport, dst, dport, flags, payload_bytes)."""
    pkts = []
    for t, src, sport, dst, dport, flags, payload in specs:
        p = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / Raw(payload or b"")
        p.time = t
        pkts.append(p)
    wrpcap(str(path), pkts)


def clean_ssh_connection(sport, t0, payload=b"x" * 20):
    """One TCP connection that opens, exchanges data, and closes cleanly (both FINs + final ACK)."""
    return [
        (t0 + 0.0, C, sport, S, 22, "S", b""),
        (t0 + 0.1, S, 22, C, sport, "SA", b""),
        (t0 + 0.2, C, sport, S, 22, "PA", payload),
        (t0 + 0.3, S, 22, C, sport, "PA", payload),
        (t0 + 1.0, C, sport, S, 22, "FA", b""),
        (t0 + 1.1, S, 22, C, sport, "A", b""),
        (t0 + 1.2, S, 22, C, sport, "FA", b""),
        (t0 + 1.3, C, sport, S, 22, "A", b""),   # final ACK → flow closes here
    ]


# One benign FTP control connection: login burst, a 5.331 s pause, more commands, clean close.
# Whole-connection duration 17.033 s, max in-flow IAT 5.331 s — matches the reported offline replay.
# tuples: (ts, src, sport, dst, dport, proto, payload_len, flags)
FTP_PAUSED = [
    (0.0,    C, 58426, S, 21, 6, 0,  "S"),  (0.1,    S, 21, C, 58426, 6, 10, "SA"),
    (0.2,    C, 58426, S, 21, 6, 0,  "A"),  (0.3,    S, 21, C, 58426, 6, 40, "PA"),
    (0.5,    C, 58426, S, 21, 6, 20, "PA"), (0.6,    S, 21, C, 58426, 6, 30, "PA"),
    (0.8,    C, 58426, S, 21, 6, 20, "PA"), (0.9,    S, 21, C, 58426, 6, 30, "PA"),
    (6.231,  C, 58426, S, 21, 6, 20, "PA"), (6.5,    S, 21, C, 58426, 6, 30, "PA"),   # 5.331 s gap
    (10.0,   C, 58426, S, 21, 6, 20, "PA"), (10.3,   S, 21, C, 58426, 6, 40, "PA"),   # 3.5 s gap (<5)
    (13.5,   C, 58426, S, 21, 6, 20, "PA"), (13.7,   S, 21, C, 58426, 6, 50, "PA"),
    (16.5,   C, 58426, S, 21, 6, 0,  "FA"), (16.7,   S, 21, C, 58426, 6, 0,  "A"),
    (16.9,   S, 21, C, 58426, 6, 0,  "FA"), (17.033, C, 58426, S, 21, 6, 0,  "A"),    # clean close
]


class PrepareDatasetTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        fx._flows.clear(); self.addCleanup(fx._flows.clear)

    # whole-connection replay keeps one flow even though max IAT (5.331 s) exceeds IDLE_TIMEOUT —
    # because add_packet never splits on idle and expire() is only called once at the end.
    def test_legacy_whole_connection_keeps_single_flow_despite_long_iat(self):
        flows = pd.segment_flows(FTP_PAUSED, idle_expiry=False)
        self.assertEqual(len(flows), 1)
        feats = fx.compute_features(flows[0])
        self.assertAlmostEqual(feats["Flow Duration"], 17.033e6, delta=1.0)
        self.assertAlmostEqual(feats["Flow IAT Max"], 5.331e6, delta=1.0)     # the pause stays in-flow

    # LIVE-accurate replay reproduces the monitor's idle sweeper from packet timestamps: the 5.331 s
    # pause splits the connection into subflows, exactly as live Shadow Mode would.
    def test_live_accurate_replay_splits_on_idle_gap(self):
        live = pd.segment_flows(FTP_PAUSED, idle_expiry=True)
        whole = pd.segment_flows(FTP_PAUSED, idle_expiry=False)
        self.assertEqual(len(whole), 1)
        self.assertGreaterEqual(len(live), 2)                                 # split at the >5 s gap(s)
        # the long pause became a flow BOUNDARY, so no live subflow carries the 5.331 s IAT
        self.assertTrue(all(fx.compute_features(f)["Flow IAT Max"] < 5e6 for f in live))
        # the first live subflow is the short login burst, not the whole 17 s connection
        first = fx.compute_features(live[0])
        self.assertLess(first["Flow Duration"], 1.5e6)
        # packet accounting is preserved across the split (no packets lost or duplicated)
        whole_pkts = sum(len(f.fwd_lens) + len(f.bwd_lens) for f in whole)
        live_pkts = sum(len(f.fwd_lens) + len(f.bwd_lens) for f in live)
        self.assertEqual(whole_pkts, live_pkts)

    # the two segmentations produce genuinely different 21-feature vectors → the live-vs-offline
    # disagreement is flow SEGMENTATION, not a model/classification error.
    def test_segmentation_changes_feature_vector(self):
        whole = pd.segment_flows(FTP_PAUSED, idle_expiry=False)
        live = pd.segment_flows(FTP_PAUSED, idle_expiry=True)
        v_whole = fx.get_ml_vector(fx.compute_features(whole[0]))
        v_first = fx.get_ml_vector(fx.compute_features(live[0]))
        self.assertEqual(len(v_whole), 21)
        self.assertNotEqual(v_whole, v_first)                                 # same packets, different cut

    # replay + flow finalisation: a clean-closed flow AND a never-closed flow both come out
    def test_replay_and_flow_finalisation(self):
        specs = clean_ssh_connection(40001, 0.0)
        specs += [(2.0, C, 40002, S, 22, "S", b""), (2.1, S, 22, C, 40002, "SA", b""),
                  (2.2, C, 40002, S, 22, "PA", b"x" * 20)]   # second connection never closes → flushed
        write_pcap(self.dir / "a.pcap", specs)
        flows = pd.extract_flows(self.dir / "a.pcap")
        self.assertEqual(len(flows), 2)
        self.assertEqual(fx._flows, {})                      # extractor state left clean
        ports = sorted(f.sport for f in flows)
        self.assertEqual(ports, [40001, 40002])

    # feature ordering: the first 21 CSV columns are exactly FEATURES, in order
    def test_feature_order_matches_live(self):
        write_pcap(self.dir / "a.pcap", clean_ssh_connection(40001, 0.0))
        manifest = {"campaigns": [{"session_id": "s1", "campaign_label": "benign",
                                   "split": "train", "pcaps": ["a.pcap"]}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        out = self.dir / "out.csv"; cols = pd.write_csv(rows, out)
        self.assertEqual(cols[:21], list(fx.FEATURES))
        header = next(csv.reader(open(out, encoding="utf-8")))
        self.assertEqual(header[:21], list(fx.FEATURES))
        self.assertEqual(len(fx.get_ml_vector({n: 0 for n in fx.FEATURES})), 21)

    # metadata preservation: 5-tuple, session, split, pcap name all carried through
    def test_metadata_preserved(self):
        write_pcap(self.dir / "cap.pcap", clean_ssh_connection(37812, 0.0))
        manifest = {"campaigns": [{"session_id": "ssh_attack_01", "scenario": "password_guessing",
                                   "campaign_label": "attack", "split": "test", "pcaps": ["cap.pcap"]}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(len(rows), 1)
        r = rows[0]
        self.assertEqual((r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"]), (C, 37812, S, 22))
        self.assertEqual((r["session_id"], r["split"], r["campaign_label"]), ("ssh_attack_01", "test", "attack"))
        self.assertEqual(r["pcap_file"], "cap.pcap")
        self.assertTrue(float(r["flow_end"]) > float(r["flow_start"]))

    # duplicate handling: the same capture referenced twice yields the flow once, with a warning
    def test_duplicate_overlapping_captures(self):
        write_pcap(self.dir / "cap.pcap", clean_ssh_connection(40001, 0.0))
        manifest = {"campaigns": [
            {"session_id": "s1", "campaign_label": "benign", "split": "train", "pcaps": ["cap.pcap"]},
            {"session_id": "s2", "campaign_label": "benign", "split": "train", "pcaps": ["cap.pcap"]}]}
        rows, stats = pd.build_rows(manifest, self.dir)
        self.assertEqual(stats["flows"], 1)            # counted once
        self.assertEqual(stats["duplicates"], 1)       # the overlap was detected
        self.assertTrue(any("used by sessions" in w for w in stats["warnings"]))

    # auth-log evidence: repeated failures on one source port → 'password_guessing' (HIGH candidate)
    def test_auth_log_marks_guessing_campaign(self):
        write_pcap(self.dir / "atk.pcap", clean_ssh_connection(37812, 0.0))
        (self.dir / "atk.log").write_text(
            "\n".join(f"Nov 12 10:00:0{i} huinan sshd[1]: Failed password for invalid user root "
                      f"from {C} port 37812 ssh2" for i in range(4)) + "\n", encoding="utf-8")
        manifest = {"guess_threshold": 3, "campaigns": [
            {"session_id": "a1", "scenario": "password_guessing", "campaign_label": "attack",
             "split": "train", "pcaps": ["atk.pcap"], "auth_log": "atk.log"}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(rows[0]["auth_failures"], 4)
        self.assertEqual(rows[0]["flow_label"], "password_guessing")

    # a subflow that starts with a reverse-direction packet after an idle split is flagged, grouped
    # to the same physical connection, and NOT given the connection's auth (so it is not auto-HIGH)
    def test_reverse_direction_subflow_is_flagged_and_unlabelled(self):
        # client C:37812 → server S:22; after a >5 s pause the SERVER speaks first → reversed subflow
        specs = [
            (0.0, C, 37812, S, 22, "S", b""),  (0.1, S, 22, C, 37812, "SA", b""),
            (0.2, C, 37812, S, 22, "A", b""),  (0.3, C, 37812, S, 22, "PA", b"x" * 20),
            (0.4, S, 22, C, 37812, "PA", b"x" * 20),
            (6.0, S, 22, C, 37812, "PA", b"x" * 20),              # reverse-direction restart (gap 5.6 s)
            (6.1, C, 37812, S, 22, "PA", b"x" * 20),
            (6.2, C, 37812, S, 22, "FA", b""), (6.3, S, 22, C, 37812, "A", b""),
            (6.4, S, 22, C, 37812, "FA", b""), (6.5, C, 37812, S, 22, "A", b""),
        ]
        write_pcap(self.dir / "atk.pcap", specs)
        (self.dir / "atk.log").write_text(
            f"Nov 12 10:00:00 h sshd[1]: Accepted password for ssh-lab from {C} port 37812 ssh2\n",
            encoding="utf-8")
        manifest = {"campaigns": [{"session_id": "ssh_attack_01", "scenario": "password_guessing",
                                   "campaign_label": "attack", "split": "train",
                                   "pcaps": ["atk.pcap"], "auth_log": "atk.log"}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(len(rows), 2)                                   # one connection, two subflows
        self.assertEqual(len({r["conn_id"] for r in rows}), 1)           # grouped to ONE physical conn
        reversed_rows = [r for r in rows if r["direction_reversed"] == 1]
        forward_rows = [r for r in rows if r["direction_reversed"] == 0]
        self.assertEqual(len(reversed_rows), 1)
        self.assertEqual((reversed_rows[0]["src_ip"], reversed_rows[0]["src_port"]), (S, 22))  # server-forward
        self.assertEqual(reversed_rows[0]["flow_label"], "unlabelled")   # not auth'd, never auto-HIGH
        self.assertEqual(reversed_rows[0]["auth_success"], "")
        # client stays the ephemeral endpoint for BOTH subflows, regardless of subflow direction
        self.assertTrue(all((r["client_ip"], r["client_port"]) == (C, 37812) for r in rows))
        # the one successful login is attributed exactly once, to the client-forward subflow
        self.assertEqual(sum(r["auth_attributed"] for r in rows), 1)
        self.assertEqual(forward_rows[0]["flow_label"], "benign_login")
        self.assertEqual(forward_rows[0]["auth_success"], 1)

    # one authentication event must not be counted across the subflows of one connection
    def test_repeated_auth_not_double_counted_across_subflows(self):
        # client C:60896 → server S:22; a >5 s pause splits it, client speaks first both times
        specs = [
            (0.0, C, 60896, S, 22, "S", b""),  (0.1, S, 22, C, 60896, "SA", b""),
            (0.2, C, 60896, S, 22, "A", b""),  (0.3, C, 60896, S, 22, "PA", b"x" * 20),
            (0.4, S, 22, C, 60896, "PA", b"x" * 20),
            (6.0, C, 60896, S, 22, "PA", b"x" * 20),             # client-forward restart (gap 5.6 s)
            (6.1, S, 22, C, 60896, "PA", b"x" * 20),
            (6.2, C, 60896, S, 22, "FA", b""), (6.3, S, 22, C, 60896, "A", b""),
            (6.4, S, 22, C, 60896, "FA", b""), (6.5, C, 60896, S, 22, "A", b""),
        ]
        write_pcap(self.dir / "ok.pcap", specs)
        (self.dir / "ok.log").write_text(
            f"Nov 12 10:00:00 h sshd[1]: Accepted password for alice from {C} port 60896 ssh2\n",
            encoding="utf-8")
        manifest = {"campaigns": [{"session_id": "ssh_benign_01", "campaign_label": "benign",
                                   "split": "train", "pcaps": ["ok.pcap"], "auth_log": "ok.log"}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r["conn_id"] for r in rows}), 1)           # same physical connection
        self.assertTrue(all(r["direction_reversed"] == 0 for r in rows))
        self.assertEqual(sum(r["auth_attributed"] for r in rows), 1)     # auth counted ONCE
        self.assertEqual([r["auth_success"] for r in rows].count(1), 1)  # exactly one subflow carries it
        self.assertNotIn("password_guessing", [r["flow_label"] for r in rows])  # never auto-HIGH

    # distinct physical connections get distinct conn_ids; subflows of one share theirs
    def test_connection_grouping_distinct_and_shared_ids(self):
        specs = clean_ssh_connection(40001, 0.0) + clean_ssh_connection(40002, 2.0)
        write_pcap(self.dir / "two.pcap", specs)
        manifest = {"campaigns": [{"session_id": "s", "campaign_label": "benign",
                                   "split": "train", "pcaps": ["two.pcap"]}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(len({r["conn_id"] for r in rows}), 2)           # two independent connections
        self.assertTrue(all(r["subflow_index"] == 0 for r in rows))      # neither was split

    # a single failed login must NOT be labelled HIGH / guessing
    def test_single_failed_login_is_not_high(self):
        write_pcap(self.dir / "one.pcap", clean_ssh_connection(50000, 0.0))
        (self.dir / "one.log").write_text(
            f"Nov 12 10:00:00 huinan sshd[1]: Failed password for bob from {C} port 50000 ssh2\n",
            encoding="utf-8")
        manifest = {"guess_threshold": 3, "campaigns": [
            {"session_id": "f1", "scenario": "isolated_failed_auth", "campaign_label": "benign",
             "split": "val", "pcaps": ["one.pcap"], "auth_log": "one.log"}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(rows[0]["auth_failures"], 1)
        self.assertEqual(rows[0]["flow_label"], "failed_login")   # NOT 'password_guessing'

    # a successful login is marked benign even in an 'attack' campaign (per-flow vs campaign label)
    def test_successful_login_is_benign_per_flow(self):
        write_pcap(self.dir / "ok.pcap", clean_ssh_connection(50001, 0.0))
        (self.dir / "ok.log").write_text(
            f"Nov 12 10:00:00 huinan sshd[1]: Accepted password for alice from {C} port 50001 ssh2\n",
            encoding="utf-8")
        manifest = {"campaigns": [
            {"session_id": "m1", "campaign_label": "attack", "split": "train",
             "pcaps": ["ok.pcap"], "auth_log": "ok.log"}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        self.assertEqual(rows[0]["campaign_label"], "attack")      # campaign stays attack
        self.assertEqual(rows[0]["flow_label"], "benign_login")    # per-flow is benign

    # rsyslog-compressed "message repeated N times" must add N, not count as one
    def test_compressed_repeated_auth_counts(self):
        log = (
            f"2026-11-12T14:51:36.458714+00:00 huinan sshd[58566]: Failed password for ssh-lab from {C} port 56176 ssh2\n"
            f"2026-11-12T14:51:59.412640+00:00 huinan sshd[58566]: message repeated 5 times: [ Failed password for ssh-lab from {C} port 56176 ssh2]\n"
            f"2026-11-12T14:52:10+00:00 huinan sshd[58570]: Failed password for ssh-lab from {C} port 41568 ssh2\n"
            f"2026-11-12T14:52:30+00:00 huinan sshd[58570]: message repeated 4 times: [ Failed password for ssh-lab from {C} port 41568 ssh2]\n"
            f"2026-11-12T14:52:40+00:00 huinan sshd[58571]: pam_unix(sshd:session): session opened for user x\n"   # malformed / unrelated
        )
        (self.dir / "c.log").write_text(log, encoding="utf-8")
        ev = pd.parse_auth_log(self.dir / "c.log")
        self.assertEqual(ev[(C, 56176)]["failures"], 6)      # 1 original + 5 repeated
        self.assertEqual(ev[(C, 41568)]["failures"], 5)      # 1 original + 4 repeated
        self.assertEqual(len(ev), 2)                         # malformed line + unrelated ports add nothing

    # end-to-end expected results from the bug report
    def test_compressed_entries_drive_flow_labels(self):
        specs = clean_ssh_connection(56176, 0.0) + clean_ssh_connection(41568, 3.0) + clean_ssh_connection(56172, 6.0)
        write_pcap(self.dir / "atk.pcap", specs)
        (self.dir / "atk.log").write_text(
            f"2026-11-12T14:51:36+00:00 h sshd[1]: Failed password for ssh-lab from {C} port 56176 ssh2\n"
            f"2026-11-12T14:51:59+00:00 h sshd[1]: message repeated 5 times: [ Failed password for ssh-lab from {C} port 56176 ssh2]\n"
            f"2026-11-12T14:52:10+00:00 h sshd[2]: Failed password for ssh-lab from {C} port 41568 ssh2\n"
            f"2026-11-12T14:52:30+00:00 h sshd[2]: message repeated 4 times: [ Failed password for ssh-lab from {C} port 41568 ssh2]\n",
            encoding="utf-8")
        manifest = {"guess_threshold": 3, "campaigns": [
            {"session_id": "a", "scenario": "password_guessing", "campaign_label": "attack",
             "split": "train", "pcaps": ["atk.pcap"], "auth_log": "atk.log"}]}
        rows, _ = pd.build_rows(manifest, self.dir)
        by_port = {r["src_port"]: r for r in rows}
        self.assertEqual(by_port[56176]["auth_failures"], 6)
        self.assertEqual(by_port[56176]["flow_label"], "password_guessing")
        self.assertEqual(by_port[41568]["auth_failures"], 5)
        self.assertEqual(by_port[41568]["flow_label"], "password_guessing")
        self.assertEqual(by_port[56172]["auth_failures"], "")          # no verified failures
        self.assertEqual(by_port[56172]["flow_label"], "unlabelled")   # remains unlabelled

    # session-level split: a session accidentally placed in two splits is flagged
    def test_session_in_two_splits_warns(self):
        write_pcap(self.dir / "a.pcap", clean_ssh_connection(40001, 0.0))
        write_pcap(self.dir / "b.pcap", clean_ssh_connection(40002, 5.0))
        manifest = {"campaigns": [
            {"session_id": "dup", "campaign_label": "benign", "split": "train", "pcaps": ["a.pcap"]},
            {"session_id": "dup", "campaign_label": "benign", "split": "test", "pcaps": ["b.pcap"]}]}
        _, stats = pd.build_rows(manifest, self.dir)
        self.assertTrue(any("splits" in w for w in stats["warnings"]))


if __name__ == "__main__":
    unittest.main()
