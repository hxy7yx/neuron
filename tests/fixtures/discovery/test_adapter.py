"""Run a second protocol and compare live and offline output field by field."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_replay import FIXTURES, QUERY, REPLY, ask, answer, classic_pcap, handshake

RUNNER = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None


class AdapterTest(unittest.TestCase):
    def test_new_kernel_drop_interrupts_the_next_step_once(self):
        frames = [ask(), answer(), ask(seq=22), answer(seq=35), ask(seq=34), answer(seq=50)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture"
            path.write_bytes(classic_pcap(frames))
            subprocess.run([str(RUNNER), "--drop", str(path)], timeout=5, check=True)

    def test_accelerated_eight_hour_and_seven_day_deadlines(self):
        subprocess.run([str(RUNNER), "--deadlines"], timeout=10, check=True)

    def compare(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture"
            path.write_bytes(data)
            result = subprocess.run([str(RUNNER), str(path)], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def test_recorded_and_partial_sources(self):
        for name in ("baseline", "missing-response"):
            doc = self.compare((FIXTURES / (name + ".pcapng")).read_bytes())
            self.assertEqual(len(doc["hosts"]), 1)
        doc = self.compare(classic_pcap([ask(QUERY[:4]), ask(QUERY[4:], 14),
                                        answer(REPLY[:3]), answer(REPLY[3:], 23), b"bad"]))
        self.assertTrue(doc["partial"])
        self.assertEqual(doc["devices"][0]["matched_reads"], 1)

    def test_two_protocols_on_one_service_and_independent_connection_state(self):
        frames = [ask(), ask(b"Q-T", client=40001), ask(b"Q-TEST\x02\x05", client=40002),
                  ask(b"EST\x01\x05", 13, 40001), answer(b"R-TEST\x02\x05", client=40002),
                  answer(), answer(b"R-TEST\x01\x05", client=40001)]
        result = self.compare(classic_pcap(frames))
        service = result["hosts"][0]["services"][0]
        self.assertIsNone(service["protocol"])
        self.assertTrue(service["multiple_protocols"])
        self.assertEqual(service["matched_reads"], 3)
        observed = {(u["unit"], c["port"], c["protocol"], c["blocks"][0]["area"])
                    for u in service["units"] for client in u["clients"]
                    for c in client["connections"]}
        self.assertEqual(observed, {(1, 42424, "modbus-tcp", "holding"),
                                    (1, 40001, "test-only", "sample"),
                                    (2, 40002, "test-only", "sample")})

    def test_failed_pairing_and_finish(self):
        frames = handshake() + [ask(b"Q-TEST\x01\x05"), answer(b"R-TEST\x02\x05")]
        result = self.compare(classic_pcap(frames))
        self.assertIsNone(result["devices"][0]["protocol"])
        self.assertEqual(result["diagnostics"]["invalid_responses"], 1)
        self.assertEqual(result["diagnostics"]["unanswered_reads"], 1)

    def test_previews_leave_pending_transactions_and_split_streams_open(self):
        frames = [ask(QUERY[:3]), ask(QUERY[3:], 13), answer(REPLY[:7]),
                  answer(REPLY[7:], 27), ask(seq=22)]
        result = self.compare(classic_pcap(frames))
        self.assertEqual(result["devices"][0]["matched_reads"], 1)
        self.assertEqual(result["diagnostics"]["unanswered_reads"], 1)
        self.assertEqual(result["diagnostics"]["incomplete_streams"], 0)
        self.assertNotIn("partial", result)


if __name__ == "__main__":
    unittest.main()
