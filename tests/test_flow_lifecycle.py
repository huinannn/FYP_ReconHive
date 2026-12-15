"""TCP flow lifecycle: one SSH connection must become ONE ML flow, not several fragments.
Covers normal FIN close, RST, single-FIN (no premature end), idle/active timeout, connection
reuse, source attribution, and the 27-packet SSH scenario."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from detect.live_monitor import feature_extractor as fx

C, CP = '10.0.0.1', 50000      # client / attacker (flow initiator → "forward")
S, SP = '10.0.0.2', 22         # server


def pkt(ts, src, sport, dst, dport, flags='', plen=0):
    return fx.add_packet(ts, src, sport, dst, dport, 6, plen, flags)


class FlowLifecycleTests(unittest.TestCase):
    def setUp(self):
        fx._flows.clear(); self.addCleanup(fx._flows.clear)

    def test_single_fin_does_not_end_the_flow(self):   # the core bug
        self.assertIsNone(pkt(0.0, C, CP, S, SP, 'S'))
        self.assertIsNone(pkt(0.1, S, SP, C, CP, 'SA', 5))
        self.assertIsNone(pkt(1.0, C, CP, S, SP, 'FA'))      # one FIN → flow stays OPEN
        self.assertEqual(len(fx._flows), 1)
        self.assertIsNone(pkt(1.1, S, SP, C, CP, 'A'))       # trailing ACK joins the SAME flow
        self.assertEqual(len(fx._flows), 1)                  # no fragment created

    def test_clean_fin_fin_ack_close_is_one_flow(self):
        for ts, src, sp, dst, dp, fl, pl in [
                (0.0, C, CP, S, SP, 'S', 0), (0.1, S, SP, C, CP, 'SA', 5),
                (0.2, C, CP, S, SP, 'PA', 20), (0.3, S, SP, C, CP, 'PA', 30),
                (1.0, C, CP, S, SP, 'FA', 0), (1.1, S, SP, C, CP, 'A', 0),
                (1.2, S, SP, C, CP, 'FA', 0)]:
            self.assertIsNone(pkt(ts, src, sp, dst, dp, fl, pl))   # nothing finalises until the last ACK
        flow = pkt(1.3, C, CP, S, SP, 'A')                         # final ACK → close
        self.assertIsNotNone(flow)
        self.assertEqual(fx._flows, {})
        self.assertEqual(flow.src, C)                              # attribution = the initiator
        self.assertEqual(len(flow.fwd_lens), 4)                    # SYN, data, FIN, final-ACK
        self.assertEqual(len(flow.bwd_lens), 4)                    # SYN-ACK, data, ACK, FIN

    def test_rst_ends_immediately(self):
        pkt(0.0, C, CP, S, SP, 'S'); pkt(0.1, S, SP, C, CP, 'SA', 5)
        flow = pkt(0.2, C, CP, S, SP, 'R')
        self.assertIsNotNone(flow)
        self.assertEqual(fx._flows, {})

    def test_idle_timeout_finishes_flow_without_fin(self):
        pkt(0.0, C, CP, S, SP, 'S')                               # no close flags
        self.assertEqual(len(fx._flows), 1)
        done = fx.expire(0.0 + fx.IDLE_TIMEOUT + 1)
        self.assertEqual(len(done), 1)
        self.assertEqual(fx._flows, {})

    def test_active_timeout_ends_long_flow(self):
        pkt(0.0, C, CP, S, SP, 'S')
        flow = pkt(fx.ACTIVE_TIMEOUT + 1, C, CP, S, SP, 'A', 10)  # exceeds the active cap
        self.assertIsNotNone(flow)
        self.assertEqual(fx._flows, {})

    def test_connection_reuse_starts_a_new_flow(self):
        pkt(0.0, C, CP, S, SP, 'S'); pkt(0.1, S, SP, C, CP, 'SA', 5)   # established + replied
        reused = pkt(0.2, C, CP, S, SP, 'S')                           # fresh SYN on replied tuple
        self.assertIsNotNone(reused)                                   # old connection handed back
        self.assertEqual(len(reused.bwd_lens), 1)                      # it had the server's reply
        self.assertEqual(len(fx._flows), 1)                            # a new flow is now open
        self.assertEqual(fx._flows[next(iter(fx._flows))].src, C)

    def test_27_packet_ssh_session_is_one_flow(self):
        # 15 forward / 12 backward, clean close → a single flow (matches the lab-verified result)
        ts = 0.0; step = 0.25
        self.assertIsNone(pkt(ts, C, CP, S, SP, 'S')); ts += step              # fwd 1 (SYN)
        self.assertIsNone(pkt(ts, S, SP, C, CP, 'SA', 40)); ts += step         # bwd 1 (SYN-ACK)
        for _ in range(12):                                                    # fwd data 2..13
            self.assertIsNone(pkt(ts, C, CP, S, SP, 'PA', 100)); ts += step
        for _ in range(10):                                                    # bwd data 2..11
            self.assertIsNone(pkt(ts, S, SP, C, CP, 'PA', 120)); ts += step
        self.assertIsNone(pkt(ts, C, CP, S, SP, 'FA')); ts += step            # fwd 14 (FIN)
        self.assertIsNone(pkt(ts, S, SP, C, CP, 'FA')); ts += step            # bwd 12 (FIN)
        flow = pkt(ts, C, CP, S, SP, 'A')                                     # fwd 15 (final ACK) → close
        self.assertIsNotNone(flow)
        self.assertEqual(fx._flows, {})
        self.assertEqual(len(flow.fwd_lens), 15)
        self.assertEqual(len(flow.bwd_lens), 12)
        self.assertEqual(len(flow.fwd_lens) + len(flow.bwd_lens), 27)
        self.assertEqual(flow.src, C)                                        # correct source attribution

    def test_21_features_still_computable(self):
        pkt(0.0, C, CP, S, SP, 'S'); pkt(0.1, S, SP, C, CP, 'SA', 5)
        flow = pkt(0.2, C, CP, S, SP, 'R')
        feats = fx.compute_features(flow)
        self.assertEqual(list(feats.keys()), fx.FEATURES)                    # same 21 features, same order
        self.assertEqual(len(fx.get_ml_vector(feats)), 21)


if __name__ == '__main__':
    unittest.main()
