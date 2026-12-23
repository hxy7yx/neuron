"""Restore a disposable gateway after process loss and a clean shutdown."""
import base64
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

import requests

from test_isolation import BASE, D, GROUP, REGISTERS, setup
from test_registers import EPOCH
from test_storage import StorageTest


@contextmanager
def gateway(root):
    with (root / "test.log").open("ab") as log, requests.Session() as reader:
        reader.trust_env = False
        env = dict(os.environ, LD_LIBRARY_PATH=str(root), NEURON_DISCOVERY_INTERFACE="lo",
                   NEURON_DISCOVERY_STORAGE="", NEURON_DISCOVERY_TMPDIR=str(root/"persistence"))
        proc = subprocess.Popen(["./neuron", "--log", "--disable_auth"], cwd=root, env=env,
                                stdout=log, stderr=subprocess.STDOUT)

        def post(route, payload=None, raw=None, status=200):
            response = reader.post(BASE+route, json=payload, data=raw, timeout=4)
            assert response.status_code == status, (route, response.status_code, response.text[:200])
            return response.json()
        try:
            for _ in range(140):
                assert proc.poll() is None
                try:
                    if reader.post(BASE+D+"sessions", timeout=1).status_code == 200:
                        break
                except requests.ConnectionError:
                    pass
                time.sleep(.05)
            else:
                raise TimeoutError("gateway not ready")
            yield proc, post
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


def wait(post, predicate):
    for _ in range(120):
        row = post(D+"sessions")["sessions"][0]
        if predicate(row):
            return row
        time.sleep(.05)
    raise AssertionError(row)


def check(root):
    capture = StorageTest.mixed()
    with gateway(root) as (proc, post):
        job = post(D+"import", raw=capture)
        row = wait(post, lambda r: r["state"] == "completed")
        assert row["archive_samples"] == 8 and row["saved_revision"] == 1
        locator = {**job, **REGISTERS, "archive": True, "revision": 1}
        early = dict(locator, at=EPOCH+1)
        inventory = post(D+"devices", job)
        snap = post(D+"snapshot", early)
        assert snap["values"][0]["raw"] == "027E"
        post("simulator/start")
        post("simulator/config", {"tags": [{"name": "s", "type": "saw", "address": "1!400101"}]})
        post("node", {"name": GROUP["node"], "plugin": "Modbus TCP", "params": {
            "connection_mode": 0, "transport_mode": 0, "interval": 0, "host": "127.0.0.1",
            "port": 17502, "timeout": 1000, "address_base": 1}})
        post("group", dict(GROUP, interval=100))
        post("tags", dict(GROUP, tags=[{"name": "word0", "address": "1!400101",
                                        "type": 4, "attribute": 1, "precision": 0}]))
        time.sleep(1.2)
        live = post(D+"capture/start", {"duration": 60})
        active = wait(post, lambda r: r.get("saved_revision") and r.get("register_count"))
        assert active["state"] == "running"
        proc.kill()
        proc.wait(timeout=5)
    with gateway(root) as (_, post):
        rows = post(D+"sessions")["sessions"]
        assert [r["session"] for r in rows] == [live["session"], job["session"]]
        assert all(r["restored"] for r in rows)
        assert rows[0]["state"] == "interrupted" and not rows[0]["final"]
        assert rows[0]["reason"] == "gateway_restart" and rows[0]["revision"] == active["saved_revision"]
        assert post(D+"devices", live)["state"] == "interrupted"
        assert post(D+"registers", {**live, **REGISTERS})["total"] == 1
        assert post(D+"devices", job) == inventory
        after = post(D+"snapshot", early)
        assert dict(after, now=snap["now"]) == snap
        assert post(D+"changes", {**locator, "from": EPOCH, "to": EPOCH+5})["total"] == 1
        caps = post(D+"capabilities")
        assert caps["match_same_point"]
        query = dict(locator, window_ms=0, tolerance=0, same_point=True, readings=[
            dict(id="value", value="6.38", at=EPOCH+1), dict(id="next", value="6.39", at=EPOCH+3)])
        match = post(D+"match", query)
        assert match["results"][0]["candidates"][0]["address"] == 400
        best = match["consensus"]["candidates"][0]
        assert best["address"] == 400 and best["response_ids"] == [1, 3] and best["matched"] == 2
        assert post(D+"match", dict(query, window_ms=1), status=400)["error"] == "invalid_history_query"
        if len(sys.argv) == 3:
            example = dict(capabilities=caps, sessions=rows, snapshot_request=early,
                           snapshot=after, match_request=query, match=match)
            with Path(sys.argv[2]).open("x") as output:
                json.dump(example, output, ensure_ascii=False, indent=2)
                output.write("\n")
        print("PASS multi-reading confirmation on restored archive and overlapping-window rejection")
        print("PASS restart after process loss, live interruption, same file and archived queries")
        start = dict(filename="restored.pcap", total_bytes=len(capture), request_id="repeat")
        upload = {"session": post(D+"import/start", start)["session"]}
        assert upload["session"] > live["session"]
        post(D+"import/chunk", dict(upload, seq=0, data=base64.b64encode(capture).decode()))
        assert post(D+"import/finish", upload) == dict(job, reused=True)
        pending = post(D+"import/start", dict(start, request_id="incomplete"))
        assert pending["session"] > upload["session"]
    with gateway(root) as (_, post):
        rows = post(D+"sessions")["sessions"]
        assert len(rows) == 4 and rows[0]["state"] == "interrupted" and not rows[0]["has_result"]
        assert rows[1]["state"] == "reused" and rows[1]["result_session"] == job["session"]
        assert post(D+"import/finish", upload) == dict(job, reused=True)
        assert post(D+"import/start", start)["session"] == upload["session"]
        archive = root / "persistence" / "discovery" / f"samples-{job['session'] % 4}"
        archive.write_bytes(b"broken")
        assert post(D+"snapshot", early, status=409)["error"] == "archive_unavailable"
        damaged = post(D+"sessions")["sessions"][-1]
        assert damaged["storage_error"] and not damaged["archive_available"]
        assert post(D+"registers", {**job, **REGISTERS})["total"] == 5
        assert post(D+"snapshot", dict(early, archive=False))["history_truncated"]
        print("PASS damaged archive isolated, session warning and hot data still readable")
        assert post(D+"import", raw=capture)["session"] > pending["session"]
        wait(post, lambda r: r["state"] == "completed")
        assert post(D+"devices", job, status=404)["error"] == "unknown_session"
        print("PASS restored deduplication, interrupted upload, ID continuity and four-slot eviction")


if __name__ == "__main__":
    if [name for _, name in socket.if_nameindex()] != ["lo"] or not __debug__:
        raise SystemExit("requires an isolated network namespace and assertions")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory(prefix="discovery-restart-") as tmp:
        root = Path(tmp)
        setup(Path(sys.argv[1]).resolve(), root)
        try:
            check(root)
        except Exception:
            print((root/"test.log").read_text(errors="replace")[-1400:])
            raise
