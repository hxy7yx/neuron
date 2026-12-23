"""Start a fresh session manager per call, using only generated captures."""
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from test_registers import BASE, EPOCH, reads
from test_replay import FIXTURES

RUNNER = Path(sys.argv.pop(1)).resolve() if __name__ == "__main__" else None
BASELINE = (FIXTURES / "baseline.pcapng").read_bytes()


class StorageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "persistence" / "discovery"
        self.store.parent.mkdir()

    def call(self, data=b"", *queries, storage=""):
        env = dict(os.environ, NEURON_DISCOVERY_STORAGE=storage)
        args = [{**BASE, **q} for q in queries]
        result = subprocess.run([str(RUNNER), json.dumps(args), "--storage"],
                                input=data, capture_output=True, cwd=self.root, env=env, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        status, *answers = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(answers), len(args))
        return [status["sessions"], *answers]

    @staticmethod
    def mixed():
        # Deliberately discover the higher addresses first. Include a partial
        # archive page and adjacent words across the memory/disk boundary.
        return reads([(0, 42000, 1, 3, 400, [638, 0x41BC, 0xCCCD]),
                      (1, 42000, 1, 3, 10, [99, 100]),
                      (2, 42000, 1, 3, 400, [639, 0x41BC, 0xCCCD])] +
                     [(i+4, 42000, 2, 3, 0, [i]*125) for i in range(48)])

    def test_archive_and_restart(self):
        snap = dict(op="snapshot", at=EPOCH+1, archive=True)
        changes = {"op": "changes", "from": EPOCH, "to": EPOCH+3, "archive": True}
        match = dict(op="match", window_ms=0, archive=True, readings=[
            dict(id="a", at=EPOCH+1, value="6.38"), dict(id="b", at=EPOCH+1, value="23.6")])
        queries = [{}, snap, changes, match, dict(snap, archive=False), dict(snap, archive=1)]
        initial, *before = self.call(self.mixed(), *queries)
        restored, *after = self.call(b"", *queries)
        self.assertEqual(len(restored), 1)
        self.assertEqual(restored[0], dict(initial[0], restored=True))
        row = restored[0]
        self.assertTrue(row["archive_available"] and row["saved_revision"] == 1)
        self.assertEqual((row["archive_samples"], row["history_samples"]), (8, 6000))
        for a, b in zip(before, after):
            for response in (a, b):
                response.pop("now", None)
            self.assertEqual(a, b)
        regs, early, delta, matches, ram, invalid = after
        self.assertEqual([v["address"] for v in regs["registers"]], [10, 11, 400, 401, 402])
        self.assertEqual([v["raw"] for v in early["values"]], ["027E", "41BC", "CCCD"])
        self.assertEqual((early["history_samples"], early["history_evicted"]), (6008, 0))
        self.assertFalse(early["partial"] or early["history_truncated"])
        self.assertEqual([(e["address"], e["prev"], e["raw"]) for e in delta["events"]],
                         [(400, "027E", "027F")])
        self.assertEqual([r["candidates"][0]["address"] for r in matches["results"]], [400, 401])
        self.assertTrue(ram["history_truncated"])
        self.assertEqual(invalid["error"], errno.EINVAL)
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o700)
        for path in self.store.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(BASELINE, path.read_bytes())

    def test_disk_ram_merge_and_query_budget(self):
        data = reads([(i, 42000, 1, 3, 0, [i]*125) for i in range(64)])
        delta = {"op": "changes", "from": EPOCH+16, "to": EPOCH+17,
                 "archive": True, "limit": 128}
        rows, a, b, full, wide = self.call(data, delta, dict(delta, cursor=128, revision=1),
            {**delta, "from": EPOCH, "to": EPOCH+100},
            dict(op="match", archive=True, readings=[dict(id="mass", at=EPOCH, value="0")]))
        self.assertEqual(rows[0]["archive_samples"], 2000)
        self.assertEqual((a["total"], a["next"], b["next"]), (250, 128, None))
        self.assertEqual([(e["response_id"], e["address"]) for e in a["events"]+b["events"]],
                         [(tid, i) for tid in (16, 17) for i in range(125)])
        self.assertEqual([full["error"], wide["error"]], [errno.E2BIG]*2)

    def test_corruption_is_scoped_and_slot_ids_do_not_repeat(self):
        self.call(self.mixed())
        self.call(BASELINE)
        samples = self.store / "samples-1"
        raw = bytearray(samples.read_bytes())
        raw[100] ^= 1
        samples.write_bytes(raw)
        cp = self.store / "checkpoint-2"
        cp.write_bytes(cp.read_bytes()[:-1])
        rows, bad, good, absent = self.call(b"", dict(op="snapshot", at=EPOCH+1, archive=True),
                                            {}, dict(session=2))
        self.assertEqual([r["session"] for r in rows], [1])
        self.assertEqual(bad["error"], errno.EIO)
        self.assertEqual(good["total"], 5)
        self.assertEqual(absent["error"], errno.ENOENT)
        self.assertEqual(self.call(BASELINE)[0][0]["session"], 3)

    def test_eviction_and_expiry(self):
        for i in range(5):
            self.assertEqual(self.call(BASELINE)[0][0]["session"], i+1)
        rows, old = self.call(b"", {})
        self.assertEqual([r["session"] for r in rows], [5, 4, 3, 2])
        self.assertEqual(old["error"], errno.ENOENT)
        path = self.store / "checkpoint-1"
        raw = bytearray(path.read_bytes())
        struct.pack_into("=q", raw, 40, 1)  # saved_at, with a valid integrity digest
        path.write_bytes(raw[:-32]+hashlib.sha256(raw[:-32]).digest())
        self.assertEqual([r["session"] for r in self.call()[0]], [4, 3, 2])
        self.assertFalse(path.exists())
        self.assertEqual(self.call(BASELINE)[0][0]["session"], 6)

    def test_policy_lock_and_unsafe_paths_fall_back_to_ram(self):
        self.store.mkdir(mode=0o700)
        link = self.root / "alias"
        link.symlink_to(self.store, target_is_directory=True)
        for option in ("off", str(link)):
            rows, regs = self.call(BASELINE, {}, storage=option)
            self.assertIsNone(rows[0]["saved_revision"])
            self.assertEqual(regs["total"], 3)
        fd = os.open(self.store, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self.assertIsNone(self.call(BASELINE)[0][0]["saved_revision"])
        finally:
            os.close(fd)
        self.assertEqual(list(self.store.iterdir()), [])
        (self.store / ".saving").mkdir()
        rows, regs = self.call(BASELINE, {})
        self.assertTrue(rows[0]["storage_error"])
        self.assertEqual((rows[0]["state"], regs["total"]), ("completed", 3))
        self.assertEqual(self.call()[0], [])

    def test_large_ring_rolls_without_overwriting_latest_values(self):
        # 2,060,000 address samples fit in a sub-MiB synthetic bit capture.
        data = reads([(i, 42000, 1, 1, 0, [i % 2]*2000) for i in range(1030)])
        snap = dict(op="snapshot", area="coil", archive=True, at=EPOCH+1)
        rows, old, newer = self.call(data, snap, dict(snap, at=EPOCH+6))
        self.assertEqual(rows[0]["archive_samples"], 2048000)
        self.assertTrue(old["partial"] and not old["values"])
        self.assertEqual(newer["history_evicted"], 6000)
        self.assertFalse(newer["partial"])
        self.assertEqual(newer["evicted_through"], EPOCH+3)
        self.assertEqual(newer["values"][0]["raw"], 1)
        self.assertLess(sum(p.stat().st_size for p in self.store.iterdir()), 64 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
