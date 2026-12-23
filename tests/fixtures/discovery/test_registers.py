"""Query the real worker/session cache on synthetic files without networking."""
import errno
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

from test_replay import FIXTURES, QUERY, REPLY, ask, answer, classic_pcap, handshake

RUNNER = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None
BASE = {"session": 1, "device": "127.0.0.1", "port": 17502, "unit": 1, "area": "holding"}
EPOCH = 1700000000000


def pages(data, *queries):
    args = [{**BASE, **q} for q in queries] or [BASE]
    for arg in args:
        if arg.get("area") == "*":
            del arg["area"]
    result = subprocess.run([str(RUNNER), json.dumps(args)], input=data, capture_output=True, timeout=10)
    if result.returncode:
        raise AssertionError((result.returncode, result.stderr.decode()))
    return [json.loads(line) for line in result.stdout.splitlines()]


def reads(events):
    # Each tuple is (time, client port, unit, function, first address, values).
    frames, times, positions = [], [], {}
    for tid, (at, client, unit, fc, start, values) in enumerate(events):
        seq, ack = positions.get(client, (10, 20))
        count = len(values)
        query = struct.pack(">HHHBBHH", tid, 0, 6, unit, fc, start, count)
        if fc <= 2:
            payload = bytearray([255] * ((count + 7) // 8))
            for i, value in enumerate(values):
                if not value:
                    payload[i // 8] &= ~(1 << (i % 8))
        else:
            payload = struct.pack(">" + "H" * count, *values)
        reply = struct.pack(">HHHBBB", tid, 0, 3 + len(payload), unit, fc, len(payload)) + payload
        frames.extend([ask(query, seq, client), answer(reply, ack, client)])
        times.extend([at, at + 1])
        positions[client] = (seq + len(query), ack + len(reply))
    return classic_pcap(frames, times_ms=times)


class RegisterTest(unittest.TestCase):
    def test_baseline_and_pagination(self):
        full, first, second, none = pages((FIXTURES / "baseline.pcapng").read_bytes(),
                                          {}, {"limit": 2}, {"revision": 1, "start": 102},
                                          {"changed_only": True})
        self.assertEqual([r["raw"] for r in full["registers"]], ["027E", "41BC", "CCCD"])
        self.assertEqual(full["registers"], first["registers"] + second["registers"])
        self.assertEqual((first["next"], second["next"], second["total"]), (102, None, 3))
        self.assertEqual(none["registers"], [])
        self.assertTrue(full["final"])
        self.assertFalse(full["partial"])
        self.assertEqual(full["source"], "file")
        for i, row in enumerate(full["registers"]):
            self.assertEqual(row["address"], 100 + i)
            self.assertEqual(row["samples"], 1)
            self.assertEqual(row["raw_at"], 1797213794037)
            self.assertIsNone(row["last_change"])
            self.assertEqual(row["evidence"], dict(response_id=1, connection=1, client="127.0.0.1",
                             client_port=42424, transaction=0, function=3, start=100,
                             count=3, request_at=row["raw_at"]))

    def test_no_unmatched_exception_or_ambiguous_data(self):
        for frames in ([ask()], [answer()], handshake() + [ask(QUERY + QUERY), answer()],
                       [ask(), answer(bytes.fromhex("000000000003018302"))],
                       [ask(), answer(REPLY[:8] + b"\x04" + REPLY[9:])]):
            page, = pages(classic_pcap(frames))
            self.assertEqual(page["registers"], [])
        data = classic_pcap([ask(), ask(seq=22), answer()], times_ms=[0, 12000, 12001])
        page, = pages(data)
        self.assertEqual(page["total"], 3)
        self.assertEqual(page["registers"][0]["evidence"]["request_at"], EPOCH + 12000)

    def test_overlap_clients_late_samples_and_equal_times(self):
        data = reads([
            (100, 41000, 1, 3, 101, [1, 2]),
            (110, 42000, 1, 3, 100, [5, 100]),
            (120, 41000, 1, 3, 101, [1, 3]),
            (120, 41000, 1, 3, 101, [8, 3]),
            (80, 41000, 1, 3, 101, [4, 1]),
        ])
        page, changed = pages(data, {}, {"changed_only": True})
        self.assertEqual([r["address"] for r in page["registers"]], [100, 101, 102])
        self.assertEqual([r["address"] for r in changed["registers"]], [101, 102])
        a, b = changed["registers"]
        self.assertEqual((a["samples"], a["steps"], a["changes"]), (5, 2, 1))
        self.assertEqual((a["min"], a["max"], a["raw"]), (1, 100, "0008"))
        self.assertEqual((a["first_seen"], a["raw_at"], a["last_change"]),
                         (EPOCH + 81, EPOCH + 121, EPOCH + 121))
        self.assertEqual((a["evidence"]["response_id"], a["evidence"]["client_port"]), (4, 41000))
        self.assertEqual(b["evidence"], a["evidence"])
        self.assertEqual((b["changes"], b["raw"]), (1, "0003"))

    def test_area_unit_endpoint_and_padding(self):
        values = [1, 0, 1, 0, 0, 0, 0, 0, 1]
        data = reads([(0, 42000, 1, fc, 65527, values if fc < 3 else [0, 65535])
                      for fc in range(1, 5)] + [(1, 42000, 255, 3, 65535, [26])])
        coil, discrete, holding, inp, other, missing, foreign = pages(
            data, {"area": "coil"}, {"area": "discrete"}, {}, {"area": "input"},
            {"unit": 255, "start": 65535}, {"port": 502}, {"device": "127.0.0.2"})
        for page in (coil, discrete):
            self.assertEqual([r["raw"] for r in page["registers"]], values)
            self.assertEqual(page["registers"][-1]["address"], 65535)
        for page in (holding, inp):
            self.assertEqual([r["raw"] for r in page["registers"]], ["0000", "FFFF"])
        self.assertEqual(other["registers"][0]["raw"], "001A")
        self.assertEqual(missing["total"] + foreign["total"], 0)

    def test_gaps_do_not_count_as_changes(self):
        data = reads([(ms, 42000, 1, 3, 0, [i]) for i, ms in enumerate((0, 100, 401, 501))])
        page, = pages(data)
        r = page["registers"][0]
        self.assertEqual((r["samples"], r["steps"], r["changes"]), (4, 2, 2))
        other = REPLY[:9] + bytes(6)
        data = classic_pcap([ask(), answer(), b"bad", ask(seq=22), answer(other, seq=35)])
        page, = pages(data)
        self.assertTrue(page["partial"])
        self.assertTrue(all(r["samples"] == 2 and not r["steps"] for r in page["registers"]))
        # A bad reply on another connection must not suppress a real change.
        frames = [ask(), answer(), ask(client=42425),
                  answer(REPLY[:8] + b"\x04" + REPLY[9:], client=42425),
                  ask(seq=22), answer(other, seq=35)]
        page, = pages(classic_pcap(frames))
        self.assertTrue(all(r["steps"] == r["changes"] == 1 for r in page["registers"]))

    def test_capacity_keeps_existing_and_reports_dropped_samples(self):
        data = reads([(0, 42000, 1, 1, 0, [0] * 2000),
                      (1, 42000, 1, 3, 0, [1, 2, 3]),
                      (2, 42000, 1, 1, 0, [1] * 2000)])
        queries = [{"area": "coil", "start": i, "limit": 128, "revision": 1} for i in range(0, 2000, 128)]
        empty, *results = pages(data, {}, *queries)
        self.assertEqual(empty["registers"], [])
        self.assertTrue(empty["partial"])
        self.assertEqual(empty["state"], "partial")
        for result in results:
            self.assertTrue(result["partial"])
            self.assertEqual((result["dropped_samples"], result["total"]), (3, 2000))
        rows = [r for page in results for r in page["registers"]]
        self.assertEqual([r["address"] for r in rows], list(range(2000)))
        self.assertTrue(all(r["samples"] == 2 and r["changes"] == 1 and r["raw"] == 1 for r in rows))

    def test_request_validation(self):
        invalid = [{"unit": -1}, {"area": "word"}, {"limit": 129}, {"limit": False}, {"revision": None},
                   {"start": 65536}, {"port": 4294967297}, {"changed_only": 1}, {"extra": True}]
        result = pages(classic_pcap([ask(), answer()]), *invalid, {"revision": 2}, {"session": 2})
        self.assertEqual([r["error"] for r in result], [errno.EINVAL] * len(invalid) + [errno.ERANGE, errno.ENOENT])


class HistoryTest(unittest.TestCase):
    def test_as_of_and_event_pages_preserve_short_pulses(self):
        data = reads([(ms, 41000, 1, 1, 7, vals) for ms, vals in
                      [(0, [0, 1]), (20, [1, 0]), (20, [0, 0]), (80, [1, 1])]])
        snap = dict(op="snapshot", area="coil")
        events = {"op": "changes", "area": "*", "from": EPOCH + 21, "to": EPOCH + 21}
        early, before, exact, stale, page1, page2, all_events, first, last = pages(
            data, dict(snap, at=EPOCH), dict(snap, at=EPOCH + 15), dict(snap, at=EPOCH + 21),
            dict(snap, at=EPOCH + 100), dict(snap, at=EPOCH + 21, limit=1),
            dict(snap, at=EPOCH + 21, start=8, revision=1), events,
            dict(events, limit=2), dict(events, cursor=2, revision=1))
        self.assertFalse(early["values"])
        self.assertEqual([v["raw"] for v in before["values"]], [0, 1])
        self.assertTrue(all(v["observed"] and v["changed_at"] is None for v in before["values"]))
        self.assertEqual([v["raw"] for v in exact["values"]], [0, 0])
        self.assertEqual(exact["values"][0]["changed_at"], EPOCH + 21)
        self.assertEqual(exact["values"][0]["response_id"], 3)
        self.assertFalse(stale["values"][0]["observed"])
        self.assertEqual(stale["values"][0]["observed_at"], EPOCH + 81)
        self.assertEqual((page1["next"], page2["next"]), (8, None))
        self.assertEqual(page1["values"] + page2["values"], exact["values"])
        self.assertEqual([(e["response_id"], e["address"], e["prev"], e["raw"]) for e in all_events["events"]],
                         [(2, 7, 0, 1), (2, 8, 1, 0), (3, 7, 1, 0)])
        self.assertEqual((first["next"], last["next"], last["total"]), (2, None, 3))
        self.assertEqual(first["events"] + last["events"], all_events["events"])

    def test_gap_exception_and_separate_clients(self):
        events = {"op": "changes", "from": EPOCH, "to": EPOCH + 1000}
        data = reads([(ms, 41000, 1, 3, 7, [v]) for ms, v in [(0, 1), (10, 2), (100, 3), (110, 4)]])
        snap, history, inside = pages(data, dict(op="snapshot", at=EPOCH + 50), events,
                                      {**events, "from": EPOCH + 50, "to": EPOCH + 55})
        self.assertTrue(snap["in_gap"] and inside["in_gap"] and not inside["events"])
        self.assertEqual(snap["values"][0]["raw"], "0002")
        self.assertFalse(snap["values"][0]["observed"])
        self.assertEqual([e["kind"] for e in history["events"]], ["value", "gap", "value"])
        self.assertNotIn("prev", history["events"][1])
        exc = bytes.fromhex("000000000003018302")
        frames = [ask(), answer(), ask(seq=22), answer(exc, seq=35),
                  ask(seq=34), answer(REPLY[:9] + bytes(6), seq=44)]
        current, history = pages(classic_pcap(frames), {}, events)
        self.assertTrue(all(r["samples"] == 2 and not r["steps"] for r in current["registers"]))
        self.assertEqual([e["kind"] for e in history["events"]], ["gap"] * 3)
        data = reads([(0, 41000, 1, 3, 101, [10]), (10, 42000, 1, 3, 100, [1, 8]),
                      (20, 41000, 1, 3, 101, [20]), (5, 41000, 1, 3, 101, [5])])
        history, before = pages(data, events, dict(op="snapshot", at=EPOCH + 7))
        self.assertEqual([(v["address"], v["raw"]) for v in before["values"]], [(101, "0005")])
        self.assertEqual([(e["prev"], e["raw"]) for e in history["events"]], [("000A", "0014")])

    def test_history_rollover_and_counters_are_independent(self):
        data = reads([(i * 10, 42000, 1, 3, 0, [i] * 125) for i in range(50)])
        current, old, recent, history, matches = pages(
            data, {}, dict(op="snapshot", at=EPOCH + 11), dict(op="snapshot", at=EPOCH + 21),
            {"op": "changes", "from": EPOCH, "to": EPOCH + 500},
            dict(op="match", window_ms=0, readings=[dict(id="old", value="1", at=EPOCH + 11),
                                                   dict(id="new", value="49", at=EPOCH + 491)]))
        self.assertFalse(current["partial"])
        self.assertEqual(current["registers"][0]["changes"], 49)
        self.assertEqual((old["history_samples"], old["history_evicted"], old["evicted_through"]),
                         (6000, 250, EPOCH + 11))
        self.assertTrue(old["partial"] and old["history_truncated"] and not old["values"])
        self.assertEqual(recent["values"][0]["raw"], "0002")
        self.assertFalse(recent["history_truncated"] or recent["partial"])
        self.assertEqual(history["total"], 6000)
        self.assertTrue(history["in_gap"] and history["partial"])
        a, b = matches["results"]
        self.assertTrue(a["history_truncated"] and not a["candidates"])
        self.assertTrue(not b["history_truncated"] and b["truncated"])
        self.assertEqual(len(b["candidates"]), 50)
        self.assertEqual([c["address"] for c in b["candidates"]], list(range(50)))

    def test_snapshot_between_quiet_reads_after_history_rollover(self):
        # Unit 2 consumes the shared sample budget. At t=75 the old value of
        # address 7 has gone and the next read at t=101 is still in the future.
        events = [(0, 42000, 1, 3, 7, [10, 11])]
        events += [(i, 42000, 2, 3, 0, [i] * 125) for i in range(1, 49)]
        events.append((100, 42000, 1, 3, 7, [20]))
        between, latest = pages(reads(events), dict(op="snapshot", at=EPOCH+75),
                                dict(op="snapshot", at=EPOCH+101))
        self.assertLess(between["evicted_through"], between["at"])
        self.assertEqual([(v["address"], v["raw"]) for v in between["values"]], [(8, "000B")])
        self.assertTrue(between["history_truncated"] and between["partial"] and between["in_gap"])
        self.assertFalse(latest["partial"])
        self.assertEqual([v["raw"] for v in latest["values"]], ["0014", "000B"])

    def test_match_baseline_window_order_and_same_response(self):
        at = EPOCH + 1
        readings = [dict(id="r1", value="6.38", at=at), dict(id="r2", value="23.6", at=at)]
        match = dict(op="match", readings=readings, area="*", window_ms=0)
        data = reads([(0, 42000, 1, 3, 100, [638, 0x41BC, 0xCCCD])])
        result, other, empty = pages(data, match, dict(match, unit=2),
            dict(match, readings=[dict(readings[0], at=at+1)]))
        a, b = result["results"]
        self.assertEqual(a["candidates"], [dict(area="holding", address=100, type="INT16", also=["UINT16"],
                          order="AB", scale=.01, value=6.38, error=0, at=at, response_id=1)])
        self.assertEqual([(c["address"], c["type"], c["order"]) for c in b["candidates"]],
                         [(101, "FLOAT", "ABCD"), (100, "FLOAT", "CDAB")])
        self.assertTrue(b["candidates"][0]["error"] < b["candidates"][1]["error"])
        self.assertFalse(any(r["candidates"] for r in other["results"] + empty["results"]))
        split = reads([(0, 42000, 1, 3, 101, [0x41BC]), (0, 42000, 1, 3, 102, [0xCCCD])])
        result, = pages(split, match)
        self.assertFalse(result["results"][1]["candidates"])

    def test_match_signed_unsigned_custom_scales_and_float_orders(self):
        words = [0xFFFE, 0x6400, 0xFFFF, 0xFFFD, 0x41BC, 0xCCCD, 0xCCCD, 0x41BC,
                 0xBC41, 0xCDCC, 0xCDCC, 0xBC41, 0x7F80, 0]
        data = reads([(ms, 42000, 1, 4, 0, words) for ms in (0, 10, 12)])
        def search(*values, **kwargs):
            return dict(op="match", area="input", readings=[dict(id=v, value=v, at=EPOCH + 10)
                                                             for v in values], **kwargs)
        result, custom = pages(data, search("-2", "65534", "-3", "4294967293", "23.6"),
                               search("25", scales=[.25]))
        a, b, c, d, floats = [r["candidates"] for r in result["results"]]
        for hits, expected, addr in [(a, "INT16", 0), (b, "UINT16", 0), (c, "INT32", 2), (d, "UINT32", 2)]:
            rows = [x for x in hits if x["type"] == expected and x["address"] == addr and x["scale"] == 1]
            self.assertEqual([x["at"] for x in rows], [EPOCH + 11])
        self.assertTrue({(4, "ABCD"), (6, "CDAB"), (8, "BADC"), (10, "DCBA")}.issubset(
                        {(x["address"], x["order"]) for x in floats if x["type"] == "FLOAT"}))
        self.assertTrue(any(c["address"] == 1 and c["order"] == "BA" and c["scale"] == .25
                            for c in custom["results"][0]["candidates"]))

    def test_match_decimal_and_window_defaults_and_bounds(self):
        data = reads([(0, 42000, 1, 3, 7, [639])])
        reading = dict(id="r", at=EPOCH + 5001, value="6.38")
        queries = [dict(op="match", readings=[dict(reading, **kwargs)])
                   for kwargs in ({}, {"at": EPOCH + 5002}, {"tolerance": 0}, {"value": "6.380"},
                                  {"at": 2**63 - 1}, {"at": EPOCH + 60001, "window_ms": 60000})]
        results = pages(data, *queries)
        self.assertEqual([len(r["results"][0]["candidates"]) for r in results], [1, 0, 0, 0, 0, 1])

    def test_prd_overlapping_words_and_display_truncation(self):
        data = reads([(0, 42000, 1, 3, 100, [638, 0xFFF6, 0x41BC, 0xCCCD, 6389])])
        readings = [dict(id=v, value=v, at=EPOCH+1) for v in ("6.38", "23.6")]
        result, = pages(data, dict(op="match", readings=readings))
        a, b = (r["candidates"] for r in result["results"])
        self.assertEqual([(c["address"], c["scale"]) for c in a], [(100, .01), (104, .001)])
        self.assertAlmostEqual(a[1]["value"], 6.389)
        self.assertEqual([(c["address"], c["order"]) for c in b], [(102, "ABCD"), (101, "CDAB")])

    def test_window_inside_gap_has_no_match(self):
        data = reads([(i, 42000, 1, 3, 100, [638]) for i in (0, 10, 100)])
        reading = dict(id="screen", value="6.38", at=EPOCH+50, window_ms=5)
        result, = pages(data, dict(op="match", readings=[reading]))
        self.assertTrue(result["in_gap"] and result["results"][0]["in_gap"])
        self.assertFalse(result["results"][0]["candidates"])

    def test_same_point_ranks_before_per_reading_truncation(self):
        # Two disjoint groups of 60 decoys hide 124 in BOTH single top 50s.
        frames = [(0, 42000, 1, 3, 0, [638]*60+[5]*64+[638]),
                  (10, 42000, 1, 3, 0, [5]*60+[639]*60+[5]*4+[639])]
        q = dict(op="match", same_point=True, window_ms=0, tolerance=0,
                 scales=[.01], readings=[dict(id="a", at=EPOCH+1, value="6.38"),
                                           dict(id="b", at=EPOCH+11, value="6.39")])
        full, plain, missing = pages(reads(frames), q, dict(q, same_point=False),
            dict(q, readings=q["readings"]+[dict(id="c", at=EPOCH+21, value="6.40")]))
        self.assertEqual(plain["results"], full["results"])
        self.assertNotIn("consensus", plain)
        for row in full["results"]:
            self.assertTrue(row["truncated"])
            self.assertNotIn(124, [c["address"] for c in row["candidates"]])
        best = full["consensus"]["candidates"]
        self.assertEqual(best, [dict(address=124, area="holding", type="INT16", also=["UINT16"],
            order="AB", scale=.01, matched=2, distinct_values=2, support_ratio=1,
            mean_error=0, mean_offset_ms=0, response_ids=[1, 2])])
        partial = missing["consensus"]["candidates"][0]
        self.assertAlmostEqual(partial["support_ratio"], 2/3)
        self.assertEqual(partial, dict(best[0], support_ratio=partial["support_ratio"],
                                       response_ids=[1, 2, None]))

    def test_same_point_sign_change_and_distinct_values(self):
        data = reads([(0, 42000, 1, 3, 7, [1]), (10, 42000, 1, 3, 7, [65534])])
        def query(value):
            return dict(op="match", same_point=True, window_ms=0, scales=[1], readings=[
                dict(id="a", value="1", at=EPOCH+1), dict(id="b", value=value, at=EPOCH+11)])
        signed, unsigned, wrong = pages(data, query("-2"), query("65534"), query("254"))
        for doc, fmt in [(signed, "INT16"), (unsigned, "UINT16")]:
            self.assertEqual([(c["type"], c["also"]) for c in doc["consensus"]["candidates"]],
                             [(fmt, [])])
        self.assertFalse(wrong["consensus"]["candidates"])
        fixed = reads([(i, 42000, 1, 3, 0, [1]*125) for i in (0, 10)])
        repeated, = pages(fixed, query("1"))
        support = repeated["consensus"]
        self.assertTrue(support["truncated"])
        self.assertEqual(len(support["candidates"]), 50)
        self.assertEqual(support["candidates"][0]["distinct_values"], 1)

    def test_same_point_requires_independent_rounds(self):
        first = dict(id="a", value="1", at=EPOCH+10)
        second = dict(id="b", value="1", at=EPOCH+20)
        q = dict(op="match", readings=[first, second], same_point=True, window_ms=5)
        invalid = [q, dict(q, same_point=1), dict(q, readings=[first]),
                   dict(q, readings=[second, first]), dict(op="snapshot", at=EPOCH, same_point=True)]
        results = pages(reads([(0, 42000, 1, 3, 0, [1])]), *invalid)
        self.assertTrue(all(row.get("error") == errno.EINVAL for row in results))

    def test_invalid_history_queries(self):
        sample = dict(id="x", value="1", at=EPOCH)
        match = dict(op="match", readings=[sample])
        invalid = [dict(op="snapshot", at=-1), dict(op="snapshot", at=True),
                   dict(op="snapshot", at=0, area="*"), dict(op="snapshot", at=0, changed_only=False),
                   {"op": "changes", "from": 1, "to": 0}, {"op": "changes", "from": 0, "to": 1, "cursor": 1},
                   dict(match, area="coil"), dict(match, readings=[]), dict(match, readings=[sample, sample]),
                   dict(match, readings=[dict(sample, id=str(i)) for i in range(51)]),
                   dict(match, scales=[1, 1]), dict(match, window_ms=None), dict(match, limit=1),
                   dict(match, scales=[1, 2, 3, 4, 5]), dict(match, scales=[True]), dict(match, tolerance=-1)]
        invalid += [dict(match, readings=[dict(sample, **kwargs)]) for kwargs in
                    ({"value": 2}, {"value": "nan"}, {"value": "-.3"}, {"value": "1."}, {"value": "1e2"},
                     {"id": ""}, {"id": "a"*65}, {"at": -1}, {"window_ms": 60001}, {"tolerance": True},
                     {"extra": 1})]
        results = pages(classic_pcap([ask(), answer()]), *invalid, dict(match, revision=2), dict(match, session=2))
        self.assertEqual([r.get("error") for r in results], [errno.EINVAL] * len(invalid) + [errno.ERANGE, errno.ENOENT])


if __name__ == "__main__":
    unittest.main()
