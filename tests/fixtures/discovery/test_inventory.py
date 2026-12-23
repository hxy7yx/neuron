"""Exercise the isolated worker with synthetic file inputs, without networking."""

import json
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_replay import FIXTURES, QUERY, REPLY, answer, ask, classic_pcap, handshake, packet

WORKER = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None
WORKER_LOSS = 15
EPOCH = 1700000000000


def run_worker(data):
    return subprocess.run([str(WORKER), "0"], input=data, capture_output=True, timeout=8)


def connections(doc):
    return doc["hosts"][0]["services"][0]["units"][0]["clients"][0]["connections"]


def endpoint(frame, reply, client, server, port):
    data = bytearray(frame)
    src, dst = (server, client) if reply else (client, server)
    data[26:34] = socket.inet_aton(src) + socket.inet_aton(dst)
    struct.pack_into("!H", data, 34 if reply else 36, port)
    return data


def saturated_capture():
    frames = []
    for i in range(512):
        q, a = (msg[:6] + bytes([1 + i // 256]) + msg[7:] for msg in (QUERY, REPLY))
        for reply, frame in [(False, ask(q)), (True, answer(a)), (False, packet(False, 22, 35, 4))]:
            frames.append(endpoint(frame, reply, f"127.0.{i // 256}.{i % 256}",
                                   f"127.1.0.{i % 256}", 17502))
    return classic_pcap(frames)


class InventoryTest(unittest.TestCase):
    def partial(self, data):
        result = run_worker(data)
        self.assertEqual(result.returncode, WORKER_LOSS, result.stderr)
        doc = json.loads(result.stdout)
        self.assertTrue(doc["partial"])
        return doc

    def test_reuse_after_timeout_reclaims_all_pending_slots(self):
        queries = b"".join(bytes([0, j]) + QUERY[2:] for j in range(16))
        for tid in (0, 16):
            q, a = (bytes([0, tid]) + data[2:] for data in (QUERY, REPLY))
            frames = [ask(queries), ask(q, 10 + len(queries)), answer(a)]
            res = run_worker(classic_pcap(frames, times_ms=[0, 12000, 12001]))
            self.assertEqual(res.returncode, 0)
            doc = json.loads(res.stdout)
            self.assertEqual(doc["devices"][0]["matched_reads"], 1)
            self.assertEqual(doc["diagnostics"]["expired_requests"], 16)
            self.assertEqual(doc["diagnostics"]["unanswered_reads"], 16)
            self.assertEqual(doc["diagnostics"]["ambiguous_transactions"], 0)

    def test_bad_frames_do_not_stop_later_traffic(self):
        frames = [b"short", ask(), answer(), ask()[:-2], ask(seq=22), answer(seq=35)]
        doc = self.partial(classic_pcap(frames))
        self.assertEqual(doc["diagnostics"]["malformed_frames"], 2)
        self.assertEqual(doc["devices"][0]["matched_reads"], 2)

    def test_invalid_reply_does_not_poison_next_poll(self):
        bad = REPLY[:8] + b"\x04" + REPLY[9:]
        doc = self.discover([ask(), answer(bad), ask(seq=22), answer(seq=35)])
        self.assertEqual(doc["diagnostics"]["invalid_responses"], 1)
        self.assertEqual(doc["diagnostics"]["ambiguous_transactions"], 0)
        self.assertEqual(doc["devices"][0]["matched_reads"], 1)

    def test_gap_or_bad_header_stops_only_damaged_flow(self):
        for bad in [answer(seq=21), answer(b"invalid header")]:
            frames = [ask(), bad, answer(), ask(client=42425), answer(client=42425)]
            doc = self.partial(classic_pcap(frames))
            self.assertEqual(doc["devices"][0]["matched_reads"], 1)
            self.assertEqual(doc["diagnostics"]["incomplete_streams"], 1)
            self.assertEqual(doc["diagnostics"]["unanswered_reads"], 1)

    def test_truncated_file_keeps_prefix(self):
        doc = self.partial(classic_pcap([ask(), answer(), ask(seq=22)])[:-4])
        self.assertEqual(doc["devices"][0]["matched_reads"], 1)
        self.assertEqual(doc["diagnostics"]["source_errors"], 1)
        self.assertFalse(run_worker(classic_pcap([ask()])[:-4]).stdout)

    def test_foreign_vlan_is_counted_and_not_merged(self):
        def tagged(frame):
            return frame[:12] + bytes.fromhex("81000001") + frame[12:]
        frames = [ask(), tagged(ask(client=42425)), tagged(answer(client=42425)), answer()]
        doc = self.partial(classic_pcap(frames))
        self.assertEqual(doc["devices"][0]["matched_reads"], 1)
        self.assertEqual(doc["vlan_ids"], [])
        self.assertEqual(doc["diagnostics"]["skipped_vlan_frames"], 2)
        tagged_result = self.discover([tagged(ask()), tagged(answer())])
        self.assertEqual(tagged_result["vlan_ids"], [1])

    def test_start_during_split_response_does_not_reverse_roles(self):
        for cut in (1, 2, 5):
            prefix = [answer(REPLY[:cut]), answer(REPLY[cut:], 20 + cut)]
            for tail in (prefix, [answer(REPLY[-cut:], 35 - cut)]):
                doc = self.discover(tail + [packet(False, 10, 35, 24, QUERY), answer(seq=35)])
                self.assertEqual(len(doc["devices"]), 1)
                self.assertEqual(doc["devices"][0]["port"], 17502)
                self.assertEqual(doc["devices"][0]["matched_reads"], 1)

    def test_flow_limit_preserves_tracked_devices(self):
        frames = [ask()] + [handshake(41000+i)[0] for i in range(128)] + [answer()]
        doc = self.partial(classic_pcap(frames))
        self.assertEqual(doc["diagnostics"]["limit_drops"], 1)
        self.assertEqual(doc["devices"][0]["matched_reads"], 1)

    def test_stale_flow_reused_only_under_pressure(self):
        # One pending transaction on a recent flow must survive reclamation.
        old = [handshake(41000+i)[0] for i in range(127)]
        frames = old + [ask(), ask(client=42800), answer(client=42800), answer()]
        times = list(range(127)) + [119999, 120000, 120001, 120002]
        doc = self.partial(classic_pcap(frames, times_ms=times))
        self.assertEqual(doc["diagnostics"]["evicted_flows"], 1)
        self.assertNotIn("limit_drops", doc["diagnostics"])
        self.assertEqual(doc["devices"][0]["matched_reads"], 2)
        self.assertEqual(len(connections(doc)), 2)

    def test_reconnects_can_replace_closed_blocks_without_losing_totals(self):
        frames = [ask(), answer()]
        for i in range(520):
            frames.extend([ask(client=42500), answer(client=42500),
                           packet(False, 22, 35, 4, client=42500)])
        frames.extend([ask(seq=22), answer(seq=35)])
        doc = self.partial(classic_pcap(frames))
        self.assertEqual(doc["diagnostics"]["evicted_blocks"], 9)
        self.assertNotIn("limit_drops", doc["diagnostics"])
        self.assertEqual(doc["devices"][0]["matched_reads"], 522)
        self.assertEqual(doc["hosts"][0]["matched_reads"], 522)
        by_id = {c["connection"]: c for c in connections(doc)}
        self.assertNotIn(2, by_id)
        self.assertEqual(by_id[1]["matched_reads"], 2)
        self.assertEqual(by_id[521]["matched_reads"], 1)

    def discover(self, frames, times_ms=None):
        result = run_worker(classic_pcap(frames, times_ms=times_ms))
        self.assertEqual(result.returncode, 0, result.stderr)
        inventory = json.loads(result.stdout)
        self.assertNotIn("registers", inventory)
        self.assertNotIn("reads", inventory)
        return inventory

    def test_late_join_and_retransmission(self):
        frames = [ask(QUERY[:8]), ask(QUERY[8:], 18), answer(REPLY[:3]),
                  answer(REPLY[3:], 23), answer()]
        self.assertEqual(self.discover(frames)["devices"], [{
            "ip": "127.0.0.1", "port": 17502, "port_state": "open",
            "protocol": "modbus-tcp", "units": [1], "matched_reads": 1, "exceptions": 0}])

    def test_no_confirmation_from_one_side_or_wrong_unit(self):
        for frames in ([ask()], [answer()], [ask(), answer(REPLY[:6] + b"\x02" + REPLY[7:])],
                       [ask(), answer(REPLY[:7] + b"\x04" + REPLY[8:])]):
            self.assertEqual(self.discover(frames)["devices"], [])
        device = self.discover(handshake() + [ask()])["devices"][0]
        self.assertIsNone(device["protocol"])
        self.assertFalse(device["units"])

    def test_all_read_functions_and_multiple_units(self):
        frames = []
        for fc in range(1, 5):
            client = 42000 + fc
            q = QUERY[:6] + bytes([fc, fc]) + QUERY[8:]
            values = b"\x05" if fc <= 2 else REPLY[9:]
            reply = bytes(5) + bytes([3 + len(values), fc, fc, len(values)]) + values
            frames.extend([ask(q, client=client), answer(reply, client=client)])
        devices = self.discover(frames)["devices"]
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["units"], [1, 2, 3, 4])
        self.assertEqual(devices[0]["matched_reads"], 4)

    def test_exception_is_not_successful_read(self):
        device = self.discover([ask(), answer(bytes.fromhex("000000000003018302"))])["devices"][0]
        self.assertEqual((device["protocol"], device["matched_reads"], device["exceptions"]),
                         ("modbus-tcp", 0, 1))

    def test_inventory_does_not_accumulate_register_values(self):
        # Coalesce to keep the complete fixture below the REST upload limit.
        frames = []
        for i in range(600):
            qs = [bytes([0, j]) + QUERY[2:] for j in range(15)]
            rs = [bytes([0, j]) + REPLY[2:] for j in range(15)]
            frames.extend([ask(b"".join(qs), 10 + i*15*len(QUERY)),
                           answer(b"".join(rs), 20 + i*15*len(REPLY))])
        doc = self.discover(frames)
        self.assertEqual(doc["devices"][0]["matched_reads"], 9000)
        blocks = connections(doc)[0]["blocks"]
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["matched_reads"], 9000)
        self.assertEqual(blocks[0]["timing_samples"], 128)
        self.assertNotIn('"raw"', json.dumps(doc))
        self.assertLess(len(json.dumps(doc)), 2048)

    def test_inventory_matches_cli_including_partial_input(self):
        for data in [(FIXTURES / "baseline.pcapng").read_bytes(),
                     (FIXTURES / "missing-response.pcapng").read_bytes(),
                     classic_pcap([ask(QUERY[:3]), ask(QUERY[3:], 13), answer()]),
                     classic_pcap([ask(), answer(), b"short"])]:
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "capture"
                src.write_bytes(data)
                file_result = run_worker(data)
                self.assertIn(file_result.returncode, (0, WORKER_LOSS))
                replay = subprocess.run([str(WORKER.with_name("neuron-discovery-replay")),
                                         "--inventory", str(src)], capture_output=True, timeout=8)
                self.assertEqual(replay.returncode, 0, replay.stderr)
                self.assertEqual(json.loads(replay.stdout), json.loads(file_result.stdout))

    def test_multiple_hosts_services_units_clients_and_source_ports(self):
        frames = []
        for i, (host, service, unit, client) in enumerate([
                (1, 17502, 1, 5), (1, 17502, 1, 5), (1, 17502, 1, 6),
                (1, 17502, 2, 5), (1, 27502, 1, 6), (2, 17502, 1, 6)]):
            query, response = (msg[:6] + bytes([unit]) + msg[7:] for msg in (QUERY, REPLY))
            pair = [ask(query, client=42000 + i), answer(response, client=42000 + i)]
            for reply, frame in enumerate(pair):
                frames.append(endpoint(frame, reply, f"127.0.0.{client}", f"127.0.0.{host}", service))
        result = self.discover(frames)
        self.assertEqual(len(result["devices"]), 3)
        hosts = result["hosts"]
        self.assertEqual([(h["ip"], h["matched_reads"]) for h in hosts],
                         [("127.0.0.1", 5), ("127.0.0.2", 1)])
        services = hosts[0]["services"]
        self.assertEqual([(s["transport"], s["port"], s["matched_reads"]) for s in services],
                         [("tcp", 17502, 4), ("tcp", 27502, 1)])
        units = services[0]["units"]
        self.assertEqual([(u["unit"], u["matched_reads"]) for u in units], [(1, 3), (2, 1)])
        clients = units[0]["clients"]
        self.assertEqual([(c["ip"], c["matched_reads"]) for c in clients],
                         [("127.0.0.5", 2), ("127.0.0.6", 1)])
        self.assertEqual([c["port"] for c in clients[0]["connections"]], [42000, 42001])
        self.assertIsNone(connections(result)[0]["blocks"][0]["poll_interval_ms"])

    def test_reconnect_does_not_mix_intervals_even_with_same_source_port(self):
        frames = [ask(), answer(), packet(False, 22, 35, 4)] + handshake() + [ask(), answer()]
        result = self.discover(frames)
        conns = connections(result)
        self.assertEqual([c["connection"] for c in conns], [1, 2])
        for c in conns:
            self.assertEqual(c["port"], 42424)
            self.assertIsNone(c["blocks"][0]["poll_interval_ms"])

    def test_poll_statistics_and_exceptions(self):
        exception = bytes.fromhex("000000000003018302")
        frames = [ask(), answer(), answer(), ask(seq=22), answer(exception, 35),
                  ask(seq=34), answer(seq=44)]
        doc = self.discover(frames, [0, 5, 7, 100, 103, 301, 318])
        host = doc["hosts"][0]
        service = host["services"][0]
        unit = service["units"][0]
        conn = connections(doc)[0]
        block = conn["blocks"][0]
        for row in [host, service, unit, unit["clients"][0], conn, block]:
            self.assertEqual((row["first_seen"], row["last_seen"]), (EPOCH, EPOCH + 318))
            self.assertEqual((row["matched_reads"], row["exceptions"]), (2, 1))
        self.assertEqual(block["exception_codes"], {"2": 1})
        self.assertEqual(block["timing_samples"], 3)
        self.assertEqual(block["poll_interval_ms"], 150.5)
        self.assertEqual(block["response_time_ms"], 5)
        self.assertEqual(doc["diagnostics"]["exception_responses"], 1)

    def test_pipelined_rtt_and_distinct_blocks(self):
        q, a = (bytes([0, 1]) + data[2:] for data in (QUERY, REPLY))
        other = QUERY[:8] + bytes.fromhex("00650003")
        frames = [ask(), ask(q, 22), answer(a), answer(seq=35), ask(other, 34), answer(seq=50)]
        doc = self.discover(frames, [1, 10, 13, 31, 200, 201])
        blocks = connections(doc)[0]["blocks"]
        self.assertEqual([b["start"] for b in blocks], [100, 101])
        self.assertEqual(blocks[0]["poll_interval_ms"], 9)
        self.assertEqual(blocks[0]["response_time_ms"], 16.5)
        self.assertIsNone(blocks[1]["poll_interval_ms"])
        self.assertEqual(blocks[1]["response_time_ms"], 1)

    def test_recent_window_and_lifetime_totals(self):
        frames, times = [], []
        for i in range(300):
            t = i * 100 if i < 170 else 17000 + (i - 170) * 20
            times.extend([t, t + (10 if i < 170 else 3)])
            frames.extend([ask(seq=10 + i * 12), answer(seq=20 + i * 15)])
        block = connections(self.discover(frames, times))[0]["blocks"][0]
        self.assertEqual(block["timing_samples"], 128)
        self.assertEqual(block["matched_reads"], 300)
        self.assertEqual(block["poll_interval_ms"], 20)
        self.assertEqual(block["response_time_ms"], 3)
        self.assertEqual((block["first_seen"], block["last_seen"]), (EPOCH, EPOCH + times[-1]))

    def test_detail_limit_preserves_endpoint_totals(self):
        frames = []
        for i in range(513):
            q = QUERY[:8] + struct.pack("!H", i) + QUERY[10:]
            frames.extend([ask(q, 10 + i * 12), answer(seq=20 + i * 15)])
        doc = self.partial(classic_pcap(frames))
        self.assertEqual(doc["diagnostics"]["limit_drops"], 1)
        self.assertEqual(doc["devices"][0]["matched_reads"], 513)
        self.assertEqual(doc["hosts"][0]["matched_reads"], 513)
        self.assertEqual(len(connections(doc)[0]["blocks"]), 512)

    def test_serialization_budget_only_trims_details(self):
        doc = self.partial(saturated_capture())
        self.assertGreater(doc["diagnostics"]["truncated_blocks"], 0)
        self.assertEqual(len(doc["devices"]), 256)
        self.assertEqual(sum(h["matched_reads"] for h in doc["hosts"]), 512)
        self.assertLess(len(json.dumps(doc, separators=(",", ":"))), 384 * 1024)

    def test_bad_capture_or_over_capacity_returns_no_inventory(self):
        frames = [handshake(41000+i)[0] for i in range(129)]
        for data in (b"", b"garbage", classic_pcap(frames), classic_pcap([b"truncated"])):
            result = run_worker(data)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
