"""Exercise the Neuron file reader with sealed captures and offline stream cases."""

import json
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent
READER = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None
QUERY = bytes.fromhex("000000000006010300640003")
REPLY = bytes.fromhex("000000000009010306027e41bccccd")


def packet(reply, seq, ack, flags, data=b"", client=42424):
    host = socket.inet_aton("127.0.0.1")
    ports = (17502, client) if reply else (client, 17502)
    tcp = struct.pack("!HHIIBBHHH", *ports, seq, ack, 0x50, flags, 8192, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(data), 1, 0,
                     64, 6, 0, host, host)
    return bytes(12) + b"\x08\x00" + ip + tcp + data


def handshake(client=42424):
    return [packet(False, 9, 0, 2, client=client), packet(True, 19, 10, 18, client=client),
            packet(False, 10, 20, 16, client=client)]


def ask(data=QUERY, seq=10, client=42424):
    return packet(False, seq, 20, 24, data, client)


def answer(data=REPLY, seq=20, client=42424):
    return packet(True, seq, 10 + len(QUERY), 24, data, client)


def classic_pcap(frames, linktype=1, times_ms=None):
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for i, frame in enumerate(frames):
        ms = i if times_ms is None else times_ms[i]
        data.extend(struct.pack("<IIII", 1700000000 + ms // 1000, (ms % 1000) * 1000,
                                len(frame), len(frame)))
        data.extend(frame)
    return data


def run_reader(file):
    return subprocess.run([str(READER), str(file)], capture_output=True, text=True, timeout=5)


class ReplayTest(unittest.TestCase):
    def from_frames(self, frames, times_ms=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pcap"
            path.write_bytes(classic_pcap(frames, times_ms=times_ms))
            result = run_reader(path)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def test_recorded_loopback(self):
        for name, expected in json.loads((FIXTURES / "expected.json").read_text()).items():
            with self.subTest(name=name):
                result = run_reader(FIXTURES / (name + ".pcapng"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), expected)

    def test_split_header_split_body_and_tcp_retransmission(self):
        for cut in range(1, len(REPLY)):
            with self.subTest(cut=cut):
                frames = handshake() + [ask(QUERY[:4]), ask(QUERY[4:], 14), ask(),
                                        answer(REPLY[:cut]), answer(REPLY[cut:], 20 + cut), answer()]
                doc = self.from_frames(frames)
                self.assertEqual(len(doc["reads"]), 1)
                self.assertEqual([p["samples"] for p in doc["registers"]], [1, 1, 1])
                self.assertFalse(any(doc["diagnostics"].values()))

    def test_coalesced_pipelined_requests_out_of_order_responses(self):
        query2 = bytes.fromhex("000100000006010300650003")
        reply2 = bytes.fromhex("0001000000090103061234abcd0000")
        doc = self.from_frames(handshake() + [ask(QUERY + query2), answer(reply2 + REPLY)])
        self.assertEqual([r["start"] for r in doc["reads"]], [101, 100])
        points = {p["offset"]: (p["raw"], p["samples"]) for p in doc["registers"]}
        self.assertEqual(points, {100: ("027E", 1), 101: ("41BC", 2),
                                  102: ("CCCD", 2), 103: ("0000", 1)})

    def test_duplicate_transaction_id_while_pending(self):
        query2 = bytes.fromhex("000000000006010301000003")
        doc = self.from_frames(handshake() + [ask(QUERY + query2), answer()])
        self.assertEqual(doc["diagnostics"]["ambiguous_transactions"], 1)
        self.assertEqual(doc["registers"], [])
        self.assertIsNone(doc["devices"][0]["protocol"])

    def test_serial_reuse_and_two_clients(self):
        frames = handshake() + handshake(42425)
        frames += [ask(), ask(client=42425), answer(client=42425), answer(),
                   ask(seq=10+len(QUERY)), answer(seq=20+len(REPLY))]
        doc = self.from_frames(frames)
        self.assertEqual(len(doc["devices"]), 1)
        self.assertEqual([r["client_port"] for r in doc["reads"]], [42425, 42424, 42424])
        self.assertEqual([p["samples"] for p in doc["registers"]], [3, 3, 3])

    def test_expiry_precedes_transaction_reuse(self):
        retry = bytes.fromhex("000000000006010301000003")
        frames = handshake() + [ask(), ask(retry, 22), answer()]
        doc = self.from_frames(frames, [0, 1, 2, 3, 12003, 12004])
        self.assertEqual([r["start"] for r in doc["reads"]], [256])
        self.assertEqual(doc["diagnostics"]["expired_requests"], 1)
        self.assertEqual(doc["diagnostics"]["unanswered_reads"], 1)
        self.assertEqual(doc["diagnostics"]["ambiguous_transactions"], 0)
        # Exactly ten seconds is still inside the window. Two outstanding
        # requests with the same ID cannot safely be assigned an address.
        conflict = self.from_frames(frames, [0, 1, 2, 3, 10003, 10004])
        self.assertEqual(conflict["reads"], [])
        self.assertEqual(conflict["diagnostics"]["ambiguous_transactions"], 1)

    def test_late_response_cannot_create_registers(self):
        frames = handshake() + [ask(), answer()]
        on_time = self.from_frames(frames, [0, 1, 2, 3, 10003])
        self.assertEqual(len(on_time["registers"]), 3)
        late = self.from_frames(frames, [0, 1, 2, 3, 10004])
        self.assertEqual(late["registers"], [])
        self.assertEqual(late["diagnostics"]["unanswered_reads"], 1)
        self.assertEqual(late["diagnostics"]["invalid_responses"], 1)

    def test_short_frame_does_not_discard_valid_reads(self):
        doc = self.from_frames(handshake() + [ask(), answer(), b"short"])
        self.assertTrue(doc["partial"])
        self.assertEqual(doc["diagnostics"]["malformed_frames"], 1)
        self.assertEqual(doc["reads"][0]["raw"], ["027E", "41BC", "CCCD"])

    def test_orphan_does_not_create_samples(self):
        for frames in [handshake() + [answer()], [answer()], [ask()]]:
            doc = self.from_frames(frames)
            self.assertEqual(doc["reads"], [])
            self.assertEqual(doc["registers"], [])

    def test_midstream_split_request(self):
        for cut in range(1, len(QUERY)):
            doc = self.from_frames([ask(QUERY[:cut]), ask(QUERY[cut:], 10 + cut), answer()])
            self.assertEqual(doc["devices"][0]["protocol"], "modbus-tcp")
            self.assertEqual(doc["reads"][0]["raw"], ["027E", "41BC", "CCCD"])

    def test_four_distinct_areas_and_no_bit_padding(self):
        frames = []
        for fc in range(1, 5):
            client = 45000 + fc
            query = QUERY[:7] + bytes([fc]) + QUERY[8:]
            values = b"\xfd" if fc <= 2 else REPLY[9:]
            reply = bytes(5) + bytes([3 + len(values), 1, fc, len(values)]) + values
            frames.extend([ask(query, client=client), answer(reply, client=client)])
        doc = self.from_frames(frames)
        self.assertEqual([r["area"] for r in doc["reads"]], ["coil", "discrete", "holding", "input"])
        self.assertEqual([r["raw"] for r in doc["reads"]],
                         [[1, 0, 1]] * 2 + [["027E", "41BC", "CCCD"]] * 2)
        self.assertEqual([r["offset"] for r in doc["registers"]], [100, 101, 102] * 4)

    def test_raw_log_has_independent_capacity(self):
        frames = []
        for i in range(513):
            query = QUERY[:8] + struct.pack("!H", i) + QUERY[10:]
            frames.extend([ask(query, 10 + i * 12), answer(seq=20 + i * 15)])
        doc = self.from_frames(frames)
        self.assertEqual(len(doc["reads"]), 513)
        self.assertNotIn("partial", doc)

    def test_incomplete_or_unmatched_reply(self):
        for label, reply, diagnostic in [
            ("truncated stream", REPLY[:-1], "incomplete_streams"),
            ("wrong unit", REPLY[:6] + b"\x02" + REPLY[7:], "invalid_responses"),
            ("wrong byte count", REPLY[:8] + b"\x04" + REPLY[9:], "invalid_responses"),
            ("exception", bytes.fromhex("000000000003018302"), "exception_responses")]:
            with self.subTest(case=label):
                doc = self.from_frames(handshake() + [ask(), answer(reply)])
                self.assertEqual(doc["registers"], [])
                self.assertEqual(doc["diagnostics"][diagnostic], 1)
                self.assertEqual(doc["devices"][0]["protocol"],
                                 "modbus-tcp" if label == "exception" else None)

    def test_gap_in_active_stream(self):
        doc = self.from_frames(handshake() + [ask(), answer(seq=21), answer()])
        self.assertEqual(doc["registers"], [])
        self.assertEqual(doc["diagnostics"]["incomplete_streams"], 1)

    def test_tcp_open_does_not_confirm_protocol(self):
        doc = self.from_frames(handshake() + [ask(b"example service data")])
        self.assertIsNone(doc["devices"][0]["protocol"])
        self.assertEqual(doc["registers"], [])

    def test_invalid_capture_fails_without_partial_json(self):
        for data in [b"not a capture", classic_pcap([], 101), classic_pcap([b"short"])]:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "invalid"
                path.write_bytes(data)
                result = run_reader(path)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr)


if __name__ == "__main__":
    unittest.main()
