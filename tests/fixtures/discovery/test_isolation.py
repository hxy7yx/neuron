"""Run only via unshare --user --map-root-user --net in a fresh lab namespace."""
import base64
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

from test_inventory import saturated_capture
from test_replay import QUERY, REPLY, answer, ask, classic_pcap, handshake
from test_registers import reads, EPOCH

BASE = "http://127.0.0.1:17680/api/v2/"
FIXTURES = Path(__file__).resolve().parent
WORKER = "neuron-discovery-worker"
D = "discovery/"
GROUP = {"node": "fixture-reader", "group": "sample"}
REGISTERS = {"device": "127.0.0.1", "port": 17502, "unit": 1, "area": "holding"}


def setup(build, root):
    for name in ("neuron", WORKER, "libneuron-base.so", "plugins/libplugin-modbus-tcp.so",
                 "plugins/schema/modbus-tcp.json"):
        (root / name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copy2(build / name, root / name)
    for name in ("logs", "persistence"):
        (root / name).mkdir()
    config = root / "config"
    shutil.copytree(build / "config", config, ignore=shutil.ignore_patterns("*.key*", "*.pem"))
    (config / "neuron.json").write_text(json.dumps({
        "ip": "127.0.0.1", "port": 17680, "disable_auth": 0, "sub_filter_error": 0,
        "modbus_simulator": {"port": 17502}
    }))
    (config / "default_plugins.json").write_text(json.dumps({"plugins": ["libplugin-modbus-tcp.so"]}))


def child(proc):
    for _ in range(80):
        for task in Path(f"/proc/{proc.pid}/task").glob("*/children"):
            try:
                for pid in task.read_text().split():
                    if os.readlink(f"/proc/{pid}/exe").endswith("/" + WORKER):
                        return int(pid)
            except FileNotFoundError:
                pass
        time.sleep(.02)
    raise AssertionError("no running discovery worker")


def exercise(proc, root, disable_auth):
    client = requests.Session()
    client.trust_env = False

    def post(path, payload=None, status=200, raw=None):
        response = client.post(BASE + path, json=payload, data=raw, timeout=2)
        assert response.status_code == status, (path, response.status_code, response.text[:250])
        if status == 200:
            body = response.json()
            assert not body.get("error"), (path, body)
            return body
        if response.headers.get("Content-Type") == "application/json":
            return response.json()

    # The listener binds before management initialization completes.
    for _ in range(100):
        assert proc.poll() is None
        try:
            response = client.post(BASE + D + "sessions", timeout=2)
            if response.status_code == (200 if disable_auth else 401):
                break
            assert disable_auth and response.status_code == 401
        except requests.ConnectionError:
            pass
        time.sleep(.05)
    else:
        raise AssertionError("gateway not ready")
    if not disable_auth:
        # Local JWT verification still applies to every discovery route.
        for _ in range(100):
            response = client.post(BASE + "login", json={"name": "admin", "pass": "0000"}, timeout=2)
            if response.status_code == 200:
                token = response.json()["token"]
                break
            assert response.status_code == 401
            time.sleep(.05)
        else:
            raise AssertionError("signing key unavailable")
        client.headers["Authorization"] = "Bearer " + token
        user = {"name": "observer", "pass": "observerlab"}
        post("users", {"name": user["name"], "password": user["pass"]})
        observer = post("login", user)["token"]
        for auth in (None, "Bearer " + observer):
            client.headers.pop("Authorization", None)
            if auth:
                client.headers["Authorization"] = auth
            for path in ("sessions", "devices", "registers", "capabilities", "import",
                         "snapshot", "changes", "match",
                         "capture/start", "capture/stop", "import/cancel",
                         "import/start", "import/chunk", "import/finish"):
                post(D + path, status=401)
        client.headers["Authorization"] = "Bearer " + token
    capabilities = post(D + "capabilities")
    assert capabilities["interface"] == "lo"
    assert capabilities["snapshot_interval_ms"] == 500
    assert capabilities["snapshot_max_interval_ms"] == 2000
    assert capabilities["protocol"] == "modbus-tcp" and capabilities["protocol"] in capabilities["protocols"]
    assert capabilities["max_seconds"] == 604800
    assert capabilities["default_seconds"] == 28800
    assert capabilities["delta_history"] == 8 and capabilities["max_delta_bytes"] == 65536
    assert capabilities["long_job_stall_ms"] == 5000 and capabilities["long_job_cpu_percent"] == 5
    assert capabilities["max_registers"] == 2000 and capabilities["max_register_page"] == 128
    assert capabilities["max_history_samples"] == 6000
    assert capabilities["history_persistence"] and capabilities["max_archive_samples"] == 2048000
    assert capabilities["checkpoint_interval_ms"] == 30000 and capabilities["retention_seconds"] == 604800
    assert capabilities["max_match_readings"] == capabilities["max_match_candidates"] == 50
    assert capabilities["max_match_window_ms"] == 60000 and capabilities["max_match_scales"] == 4
    for path in ("snapshot", "changes", "match"):
        assert post(D + path, dict(REGISTERS, session=1), 400)["error"] == "invalid_history_query"
    for extra in ({"limit": 0}, {"limit": 129}, {"limit": True}, {"unit": 256},
                  {"port": -1}, {"port": 0}, {"port": 65536}, {"revision": 0},
                  {"area": "other"}, {"start": 65536}, {"start": -1}, {"device": "bad"},
                  {"changed_only": 1}, {"changed_only": None}, {"bad": 1}):
        assert post(D + "registers", {**REGISTERS, "session": 1, **extra}, 400)["error"] == "invalid_register_query"
    post(D + "registers", status=400, raw=b'{"session":1,"session":1}')
    post(D + "registers", dict(REGISTERS, session=1), 404)
    for body in (None, [], {"duration": 0}, {"duration": True}, {"duration": 604801},
                 {"duration": 4294967297}, {"duration": 1, "interface": "other"}):
        post(D + "capture/start", body, 400)
    post(D + "devices", {"session": -1}, 400)
    post(D + "import", status=400, raw=b"")
    post(D + "import", status=400, raw=bytes(1024 * 1024 + 1))
    post(D + "sessions")
    if not disable_auth:
        # No driver traffic or management polling. A quiet link must not trip
        # the liveness watchdog, nor should heartbeats create fake revisions.
        idle = post(D + "capture/start", {})
        pid = child(proc)
        time.sleep(6.2)
        row = post(D + "sessions")["sessions"][0]
        assert row["duration"] == 28800 and row["state"] == "running", row
        assert row["revision"] == 1 and row["elapsed_ms"] >= 6000, row
        assert child(proc) == pid
        assert post(D + "registers", {**idle, **REGISTERS})["registers"] == []
        post(D + "capture/stop", idle)
        for _ in range(40):
            result = post(D + "sessions")["sessions"][0]
            if result["state"] == "cancelled":
                break
            time.sleep(.05)
        assert result["state"] == "cancelled" and result["final"], result
        print("PASS 8h default accepted, quiet heartbeat without new revisions, cancellation")
    post("simulator/start")
    post("simulator/config", {"tags": [{"name": "s", "type": "saw", "address": "1!400101"}]})

    def create_reader(name, host):
        group = dict(GROUP, node=name)
        post("node", {"name": name, "plugin": "Modbus TCP", "params": {
            "connection_mode": 0, "transport_mode": 0, "interval": 0, "host": host,
            "port": 17502, "timeout": 1000, "address_base": 1}})
        post("group", dict(group, interval=100))
        post("tags", dict(group, tags=[{"name": "word0", "address": "1!400101", "type": 4,
                                       "attribute": 1, "precision": 0}]))

    create_reader(GROUP["node"], "127.0.0.1")
    time.sleep(1.2)
    readings = []

    def counters():
        response = client.get(BASE + "metrics", params={"category": "driver", "node": GROUP["node"]},
                              timeout=2)
        response.raise_for_status()
        metrics = {line.split("{")[0]: int(line.split()[-1]) for line in response.text.splitlines()
                   if line.startswith(("tag_reads_total{", "tag_read_errors_total{"))}
        return metrics["tag_reads_total"], metrics["tag_read_errors_total"]

    before, errors = counters()

    def sample():
        assert proc.poll() is None
        tag = post("read", GROUP)["tags"][0]
        assert not tag.get("error") and isinstance(tag.get("value"), int), tag
        readings.append((time.monotonic(), tag["value"]))

    def session(job):
        rows = post(D + "sessions")["sessions"]
        row = next(r for r in rows if r["session"] == job["session"])
        if row["state"] in ("uploading", "running", "stopping", "reused") or row["reason"] == "worker_unavailable":
            assert "worker_usage" not in row
        elif row["state"] in ("completed", "partial") or row["reason"] in (
                "worker_terminated", "unsupported_capture", "timeout", "worker_stalled"):
            assert row["worker_usage"]["cpu_us"] > 0
            assert row["worker_usage"]["peak_rss_kib"] > 0
        return row

    def wait(job, expected, seconds=6):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            sample()
            row = session(job)
            if row["state"] not in ("uploading", "running", "stopping"):
                assert row["state"] == expected, row
                return row
            time.sleep(.08)
        raise AssertionError(("stuck", job))

    def preview(job):
        until = time.monotonic() + 2
        while time.monotonic() < until:
            sample()
            row = session(job)
            assert row["state"] == "running" and not row["final"], row
            if row["has_result"]:
                result = post(D + "devices", job)
                assert result["session"] == job["session"] and result["state"] == "running"
                assert result["revision"] >= row["revision"] > 0 and not result["final"]
                assert result["published_at"] >= row["published_at"] > 0
                assert result["source"] == "live" and "reads" not in result
                return result
            assert row["revision"] == row["published_at"] == 0
            time.sleep(.05)
        raise AssertionError("no live snapshot")

    def check_offline():
        baseline = post(D + "import", raw=(FIXTURES / "baseline.pcapng").read_bytes())
        row = wait(baseline, "completed")
        assert row["revision"] == 1 and row["final"] and row["published_at"] > 0
        result = post(D + "devices", baseline)
        assert result["source"] == "file"
        assert result["devices"][0]["units"] == [1] and "registers" not in result
        block = result["hosts"][0]["services"][0]["units"][0]["clients"][0]["connections"][0]["blocks"][0]
        assert block["start"] == 100 and block["count"] == 3 and block["timing_samples"] == 1
        assert block["poll_interval_ms"] is None and block["response_time_ms"] >= 0
        assert row["register_count"] == 3 and row["register_dropped_samples"] == 0
        query = {**baseline, **REGISTERS}
        page = post(D + "registers", dict(query, start=100, limit=2))
        assert page["total"] == 3 and page["next"] == 102 and page["final"] and not page["partial"]
        assert page["revision"] == 1 and page["published_at"] == row["published_at"]
        assert [p["raw"] for p in page["registers"]] == ["027E", "41BC"]
        last = post(D + "registers", dict(query, start=page["next"], revision=page["revision"]))
        assert last["next"] is None and last["registers"][0]["raw"] == "CCCD"
        assert post(D + "registers", dict(query, changed_only=True))["total"] == 0
        assert post(D + "registers", dict(query, revision=2), 409)["error"] == "revision_changed"
        assert row["history_samples"] == 3 and row["history_evicted"] == 0
        at = page["registers"][0]["raw_at"]
        snap = post(D + "snapshot", dict(query, at=at, revision=1))
        assert snap["clock_source"] == "capture"
        assert [p["raw"] for p in snap["values"]] == ["027E", "41BC", "CCCD"]
        assert all(p["observed"] and p["observed_at"] == at for p in snap["values"])
        assert not post(D + "snapshot", dict(query, at=at - 1))["values"]
        assert not post(D + "changes", {**query, "from": at, "to": at})["events"]
        readings = [dict(id="pressure", at=at, value="6.38"), dict(id="temperature", at=at, value="23.6")]
        matches = post(D + "match", dict(query, readings=readings, window_ms=0))
        assert [(r["id"], r["candidates"][0]["address"], r["candidates"][0]["type"])
                for r in matches["results"]] == [("pressure", 100, "INT16"), ("temperature", 101, "FLOAT")]
        assert post(D + "match", dict(query, readings=readings, revision=2), 409)["error"] == "revision_changed"
        return baseline

    def staged():
        names = []
        for fd in Path(f"/proc/{proc.pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except FileNotFoundError:
                continue
            if target.startswith(str(root / "persistence") + "/") and target.endswith(" (deleted)"):
                names.append(target)
        return names

    def chunk(job, seq, data, status=200):
        encoded = base64.b64encode(data).decode("ascii")
        return post(D + "import/chunk", dict(job, seq=seq, data=encoded), status)

    def check_chunks():
        assert capabilities["max_file_bytes"] == 200 * 1024 ** 2
        assert capabilities["max_chunk_bytes"] == 512 * 1024
        assert capabilities["max_import_bytes"] == 1024 ** 2
        body = (FIXTURES / "baseline.pcapng").read_bytes()
        start = D + "import/start"
        finish = D + "import/finish"
        args = dict(filename="测试.pcapng", total_bytes=len(body), network="lab", request_id="run-1")
        for bad in (dict(total_bytes=0), dict(total_bytes=200 * 1024 ** 2 + 1),
                    dict(total_bytes=1.5), dict(filename="../bad"), dict(filename=""),
                    dict(network="a" * 65), dict(request_id=False), dict(path="/tmp/other")):
            post(start, dict(args, **bad), 400)
        begun = post(start, args)
        assert begun["next_seq"] == begun["received_bytes"] == 0
        assert begun["max_chunk_bytes"] == capabilities["max_chunk_bytes"]
        job = {"session": begun["session"]}
        assert session(job)["state"] == "uploading" and len(staged()) == 1
        post(start, dict(args, filename="other"), 409)
        post(start, dict(args, request_id="other"), 409)
        post(D + "capture/start", {"duration": 1}, 409)
        post(D + "import", status=409, raw=body)
        post(finish, {"session": 999999}, 404)
        post(finish, job, 409)
        for invalid in ("", "invalid", "AAB=", "=ABC", "AB==", "!!!!", "AA=A", "a b=", None):
            post(D + "import/chunk", dict(job, seq=0, data=invalid), 400)
        chunk(job, -1, body, 400)
        chunk(job, 0, body + b"x", 400)
        chunk(job, 0, bytes(capabilities["max_chunk_bytes"] + 1), 400)
        first = chunk(job, 0, body[:17])
        assert first["next_seq"] == 1 and first["received_bytes"] == 17
        assert chunk(job, 0, body[:17]) == first == post(start, args)
        chunk(job, 0, body[:16], 409)
        assert chunk(job, 2, body[17:], 409) == {"error": "unexpected_seq", "next_seq": 1}
        assert post(finish, job, 409)["error"] == "incomplete_upload"
        last = chunk(job, 1, body[17:])
        assert last == chunk(job, 1, body[17:]) and last["received_bytes"] == len(body)
        result = post(finish, job)
        assert result == dict(job, reused=False) == post(finish, job)
        row = wait(job, "completed")
        assert row["processed_bytes"] == row["received_bytes"] == row["total_bytes"] == len(body)
        assert row["next_seq"] == 2 and row["network"] == "lab"
        assert row["filename"] == args["filename"] and not staged()
        chunk(job, 2, body, 409)
        assert post(D + "devices", job)["devices"][0]["matched_reads"] == 1
        again = {"session": post(start, dict(args, request_id="run-2"))["session"]}
        chunk(again, 0, body)
        assert post(finish, again) == dict(job, reused=True) == post(finish, again)
        assert session(again)["state"] == "reused" and not staged()
        assert post(D + "registers", {**again, **REGISTERS}, 409)["error"] == "no_result"
        assert post(D + "registers", {**job, **REGISTERS})["total"] == 3
        other = {"session": post(start, dict(args, network="other", request_id="run-3"))["session"]}
        chunk(other, 0, body)
        assert post(finish, other) == dict(other, reused=False)
        wait(other, "completed")
        direct = post(D + "import", raw=body)
        wait(direct, "completed")
        unnamed = post(start, {"filename": "different.pcapng", "total_bytes": len(body)})
        same = {"session": unnamed["session"]}
        chunk(same, 0, body)
        assert post(finish, same) == dict(direct, reused=True) and not staged()
        entry = {"filename": "test", "total_bytes": 4}
        for _ in range(2):
            bad = {"session": post(start, entry)["session"]}
            chunk(bad, 0, b"oops")
            assert post(finish, bad) == dict(bad, reused=False)
            assert wait(bad, "failed")["reason"] == "unsupported_capture"
            assert not staged()
        cancel = {"session": post(start, entry)["session"]}
        chunk(cancel, 0, b"x")
        post(D + "import/cancel", cancel)
        cancelled = wait(cancel, "cancelled")
        assert cancelled["received_bytes"] == 1 and "worker_usage" not in cancelled
        assert not staged()
        post(finish, cancel, 409)
        print("PASS chunk validation, resume, retries, duplicate files, cancellation and file cleanup", flush=True)

    def check_capacity():
        # Drive the output cap through the actual gateway, including history
        # eviction and repeated retrieval of the largest cached inventories.
        data = saturated_capture()
        first = None
        prior, prior_errors = counters()
        for i in range(8):
            job = post(D + "import", raw=data)
            first = first or job
            row = wait(job, "partial")
            assert row["final"] and 0 < row["worker_usage"]["cpu_us"] <= 5_100_000
            doc = post(D + "devices", job)
            assert doc["partial"] and doc["diagnostics"]["truncated_blocks"] > 0
            assert len(doc["devices"]) == 256 and sum(h["matched_reads"] for h in doc["hosts"]) == 512
            assert len(json.dumps(doc, separators=(",", ":"))) < 384 * 1024
            assert post(D + "devices", job) == doc
        assert len(post(D + "sessions")["sessions"]) == 4
        post(D + "devices", first, 404)
        post(D + "registers", {**first, **REGISTERS}, 404)
        current, current_errors = counters()
        assert current > prior and current_errors == prior_errors
        print("PASS 8 capped inventories, 256 endpoints and 512 reads each, truncation and history eviction")

    def check_large():
        path = root / "large.pcap"
        size = 200 * 1024 ** 2
        pairs = 8 * 3600 * 10  # Eight hours of capture time, not wall-clock uptime.
        stride, rest = divmod(size - len(classic_pcap([])), pairs)
        with path.open("wb") as f:
            header = classic_pcap([])
            f.write(header)
            # One long 100 ms polling session interleaved with non-IP frames.
            # Valid traffic spans the entire file and crosses chunk boundaries.
            for i in range(pairs):
                frames = [ask(seq=10 + i * len(QUERY)), answer(seq=20 + i * len(REPLY))]
                entry = classic_pcap(frames, times_ms=[100 * i, 100 * i + 5])[len(header):]
                f.write(entry)
                count = stride - len(entry) - 16
                if i < rest:
                    count += 1
                f.write(struct.pack("<IIII", 1700000000 + i // 10, i % 10 * 100000 + 10000, count, count))
                f.write(bytes(count))
        assert path.stat().st_size == size
        reader = Path(sys.argv[1]).resolve() / "neuron-discovery-replay"
        expected = json.loads(subprocess.check_output([reader, "--inventory", path]))
        assert expected["devices"][0]["matched_reads"] == pairs and not expected.get("partial")
        block = expected["hosts"][0]["services"][0]["units"][0]["clients"][0]["connections"][0]["blocks"][0]
        assert block["last_seen"] - block["first_seen"] == (pairs - 1) * 100 + 5
        assert block["timing_samples"] == 128 and block["matched_reads"] == pairs
        assert block["poll_interval_ms"] == 100 and block["response_time_ms"] == 5
        initial = post(D + "import/start", {"filename": path.name, "total_bytes": size})
        job = {"session": initial["session"]}
        prior, prior_errors = counters()
        rss = {}
        started = time.monotonic()
        with path.open("rb") as f:
            for seq in range(400):
                part = f.read(initial["max_chunk_bytes"])
                row = chunk(job, seq, part)
                assert row["next_seq"] == seq + 1 and row["received_bytes"] == f.tell()
                if (seq + 1) % 20 == 0:
                    assert session(job)["received_bytes"] == f.tell()
                    status = Path(f"/proc/{proc.pid}/status").read_text()
                    rss[(seq + 1) // 2] = int(status.split("VmRSS:")[1].split()[0])
        assert len(staged()) == 1 and max(rss.values()) - min(rss.values()) < 32 * 1024, rss
        assert post(D + "import/finish", job) == dict(job, reused=False)
        progress = []
        until = time.monotonic() + 12
        while time.monotonic() < until:
            row = session(job)
            progress.append(row["processed_bytes"])
            if row["state"] != "running":
                break
            time.sleep(.03)
        assert row["state"] == "completed" and progress[-1] == size and not staged(), row
        assert progress == sorted(progress) and len(set(progress)) > 1, progress
        assert post(D + "devices", job) == expected
        registers = post(D + "registers", {**job, **REGISTERS})["registers"]
        assert [r["raw"] for r in registers] == ["027E", "41BC", "CCCD"]
        assert all(r["samples"] == pairs and r["steps"] == pairs - 1 and not r["changes"]
                   and r["raw_at"] == block["last_seen"] for r in registers)
        assert row["history_samples"] == 6000 and row["history_evicted"] == 3 * pairs - 6000
        early = post(D + "snapshot", {**job, **REGISTERS, "at": block["first_seen"]})
        assert early["partial"] and early["history_truncated"] and not early["values"]
        assert row["archive_available"] and row["archive_samples"] == 3*pairs - 6000
        assert row["saved_revision"] == row["revision"] and not row["storage_error"]
        archived = {**job, **REGISTERS, "archive": True, "revision": row["revision"]}
        # The block starts at the request. The first value arrives 5 ms later.
        first = registers[0]["first_seen"]
        assert first == block["first_seen"] + 5
        assert not post(D + "snapshot", dict(archived, at=first-1))["values"]
        oldest = post(D + "snapshot", dict(archived, at=first))
        assert oldest["archive"] and not oldest["partial"] and oldest["history_samples"] == 3*pairs
        assert [p["raw"] for p in oldest["values"]] == ["027E", "41BC", "CCCD"]
        found = post(D + "match", dict(archived, window_ms=0,
                     readings=[dict(id="early", value="23.6", at=first)]))
        assert found["results"][0]["candidates"][0]["address"] == 101
        print("PASS first snapshot and FLOAT match beyond the last 6000 samples", flush=True)
        late = post(D + "snapshot", {**job, **REGISTERS, "at": block["last_seen"]})
        assert not late["partial"] and late["total"] == 3 and late["evicted_through"] < block["last_seen"]
        current, current_errors = counters()
        elapsed = time.monotonic() - started
        assert current - prior >= elapsed * 7.5 and current_errors == prior_errors
        print(f"PASS 200 MiB / 400 chunks / {pairs} reads, CLI equality and cleanup in {elapsed:.2f}s, "
              f"{len(set(progress))} file progress samples, "
              f"{current - prior} driver reads, RSS KiB by MiB {rss}", flush=True)
        return started, time.monotonic()

    check_chunks()
    check_capacity()
    # Maximum address count and history, with many more matches than slots.
    records = reads([(i, 42000, 1, 3, (i % 16)*125, [0]*125) for i in range(48)])
    filled = post(D + "import", raw=records)
    filled_row = wait(filled, "completed")
    assert (filled_row["register_count"], filled_row["history_samples"]) == (2000, 6000)
    search = {**filled, **REGISTERS, "readings": [
        dict(id=str(i).zfill(64), at=EPOCH+25, value="0") for i in range(50)]}

    def search_all(_):
        with requests.Session() as reader:
            reader.trust_env = False
            reader.headers.update(client.headers)
            reply = reader.post(BASE + D + "match", json=search, timeout=5)
            if reply.status_code == 409:
                assert reply.json()["error"] == "match_busy"
                return False
            reply.raise_for_status()
            results = reply.json()["results"]
            assert len(results) == 50 and all(len(r["candidates"]) == 50 and r["truncated"] for r in results)
            return True

    with ThreadPoolExecutor(max_workers=3) as pool:
        done = sum(pool.map(search_all, range(3)))
    assert done and counters()[1] == errors
    print(f"PASS 6000 samples, 50 readings x 50 candidates, {done} complete, {3-done} busy")
    mixed = [(0, 42000, 1, 3, 7, [10, 11])]
    mixed += [(i, 42000, 2, 3, 0, [i]*125) for i in range(1, 49)]
    mixed.append((100, 42000, 1, 3, 7, [20]))
    quiet = post(D + "import", raw=reads(mixed))
    wait(quiet, "completed")
    between = post(D + "snapshot", {**quiet, **REGISTERS, "at": EPOCH+75})
    assert between["history_truncated"] and between["evicted_through"] < between["at"]
    assert [(v["address"], v["raw"]) for v in between["values"]] == [(8, "000B")]
    print("PASS unavailable predecessor marked partial, future value excluded")
    if disable_auth:
        # Drive the upload and the read API over independent HTTP connections.
        with ThreadPoolExecutor(max_workers=1) as pool, requests.Session() as reader:
            reader.trust_env = False
            reader.headers.update(client.headers)
            future = pool.submit(check_large)
            while not future.done():
                response = reader.post(BASE + "read", json=GROUP, timeout=2)
                response.raise_for_status()
                tag = response.json()["tags"][0]
                assert not tag.get("error") and isinstance(tag.get("value"), int)
                readings.append((time.monotonic(), tag["value"]))
                time.sleep(.05)
            beginning, end = future.result()
        during = [(t, v) for t, v in readings if beginning <= t <= end]
        assert len(set(v for t, v in during)) >= 2
        checkpoints = [beginning] + [t for t, v in during] + [end]
        longest = max(b - a for a, b in zip(checkpoints, checkpoints[1:]))
        print(f"PASS {len(during)} concurrent REST reads during import, max sample gap {longest:.3f}s")
    frames = handshake() + [ask(), ask(seq=10 + len(QUERY)), answer()]
    retry = post(D + "import", raw=classic_pcap(frames, times_ms=[0, 1, 2, 3, 12003, 12004]))
    wait(retry, "completed")
    result = post(D + "devices", retry)
    assert result["devices"][0]["protocol"] == "modbus-tcp"
    assert result["devices"][0]["matched_reads"] == 1
    assert result["diagnostics"]["expired_requests"] == 1
    assert result["diagnostics"]["ambiguous_transactions"] == 0
    for raw, diagnostic in (
            (classic_pcap([ask(), answer(), b"short"]), "malformed_frames"),
            (classic_pcap([ask(), answer(), ask(seq=22)])[:-4], "source_errors"),
            (classic_pcap([ask(), answer(seq=21), ask(client=42425),
                           answer(client=42425)]), "tcp_gaps")):
        job = post(D + "import", raw=raw)
        assert wait(job, "partial")["has_result"]
        report = post(D + "devices", job)
        assert report["partial"] and report["diagnostics"][diagnostic] == 1
        assert report["devices"][0]["matched_reads"] == 1
        points = post(D + "registers", {**job, **REGISTERS})
        assert points["partial"] and points["total"] == 3 and points["final"]
    print("PASS transaction recovery, malformed frame, truncated file and per-flow isolation")

    sample()
    old = check_offline()
    post(D + "devices", dict(old, after_revision=0), 400)
    missing = post(D + "import", raw=(FIXTURES / "missing-response.pcapng").read_bytes())
    wait(missing, "completed")
    assert post(D + "devices", missing)["devices"][0]["protocol"] is None
    assert post(D + "registers", {**missing, **REGISTERS})["total"] == 0
    invalid = post(D + "import", raw=b"invalid file")
    assert wait(invalid, "failed")["reason"] == "unsupported_capture"
    post(D + "devices", invalid, 409)
    post(D + "registers", {**invalid, **REGISTERS}, 409)
    assert post(D + "devices", old)["devices"][0]["port"] == 17502
    print("PASS auth, input validation, offline discovery and malformed capture")
    live = post(D + "capture/start", {"duration": 4})
    post(D + "capture/start", {"duration": 1}, 409)
    post(D + "import", status=409, raw=b"busy")
    post(D + "devices", live, 409)
    post(D + "registers", {**live, **REGISTERS}, 409)
    live_begin, _ = counters()
    start = len(readings)
    first = preview(live)
    for cursor in (None, "0", -1, True, 0.5):
        post(D + "devices", dict(live, after_revision=cursor), 400)
    post(D + "devices", dict(live, after_revision=1000000), 409)
    post(D + "devices", dict(live, after_revision=0, extra=1), 400)
    assert post(D + "devices", dict(live, after_revision=0))["mode"] == "reset"
    assert any(d["port"] == 17502 and d["matched_reads"] > 0 for d in first["devices"])
    assert all(h["ip"] != "127.0.0.2" for h in first["hosts"])
    # The same isolated simulator listens on both loopback addresses. Start
    # a second ordinary acquisition node only after the first result exists.
    create_reader("fixture-late-reader", "127.0.0.2")

    def fetch_repeatedly():
        with requests.Session() as reader:
            reader.trust_env = False
            reader.headers.update(client.headers)
            snapshots = {}
            last = first["revision"]
            for _ in range(35):
                response = reader.post(BASE + D + "devices", json=live, timeout=2)
                response.raise_for_status()
                report = response.json()
                rev = report["revision"]
                assert report["session"] == live["session"] and rev >= last
                assert snapshots.setdefault(rev, report) == report
                # Every point page must match the inventory version it names.
                response = reader.post(BASE + D + "registers",
                                       json={**live, **REGISTERS, "revision": rev}, timeout=2)
                if response.status_code == 409:
                    assert response.json()["error"] == "revision_changed"
                else:
                    response.raise_for_status()
                    page = response.json()
                    device = next(d for d in report["devices"] if d["port"] == 17502 and d["ip"] == "127.0.0.1")
                    assert page["published_at"] == report["published_at"] and page["revision"] == rev
                    assert page["total"] == 1 and page["registers"][0]["samples"] == device["matched_reads"]
                last = rev
                time.sleep(.025)
            return snapshots

    observed = {first["revision"]: first}
    with ThreadPoolExecutor(max_workers=3) as pool:
        readers = [pool.submit(fetch_repeatedly) for _ in range(3)]
        while not all(r.done() for r in readers):
            sample()
            time.sleep(.05)
        for reader in readers:
            for rev, report in reader.result().items():
                assert observed.setdefault(rev, report) == report
    until = time.monotonic() + 2.2
    while time.monotonic() < until:
        second = preview(live)
        observed[second["revision"]] = second
        if any(s["port"] == 17502 and s["protocol"] == "modbus-tcp" and s["matched_reads"] > 0
               for h in second["hosts"] if h["ip"] == "127.0.0.2" for s in h["services"]):
            break
        time.sleep(.05)
    else:
        raise AssertionError("second simulator address missing during capture")
    assert second["revision"] > first["revision"]
    cursor = first["revision"]
    merged = {(d["ip"], d["port"]): d for d in first["devices"]}
    hosts = {h["ip"]: h for h in first["hosts"]}
    while cursor < second["revision"]:
        delta = post(D + "devices", dict(live, after_revision=cursor))
        assert delta["mode"] == "delta" and delta["revision"] == cursor + 1
        for item in delta["devices"]:
            merged[item["ip"], item["port"]] = item
        for item in delta["hosts"]:
            hosts[item["ip"]] = item
        cursor += 1
    assert list(merged.values()) == second["devices"] and list(hosts.values()) == second["hosts"]
    assert second["diagnostics"]["frames"] > first["diagnostics"]["frames"]
    # Stop requests against an old session cannot affect this one.
    post(D + "capture/stop", old)
    final_row = wait(live, "completed")
    assert final_row["final"] and final_row["revision"] > max(observed)
    print("PASS new endpoint during capture, 105 concurrent REST reads, revisions", sorted(observed))
    live_end, live_errors = counters()
    assert live_end - live_begin >= 30 and live_errors == errors, (live_end, live_begin, live_errors)
    inventory = post(D + "devices", live)
    assert inventory["source"] == "live"
    for key in ("session", "state", "revision", "published_at", "final"):
        assert inventory[key] == final_row[key]
    assert post(D + "devices", live) == inventory
    assert post(D + "devices", dict(live, after_revision=cursor)) == dict(inventory, mode="reset")
    same = post(D + "devices", dict(live, after_revision=inventory["revision"]))
    assert same["mode"] == "unchanged" and same["final"] and "hosts" not in same and "devices" not in same
    devices = inventory["devices"]
    assert any(d["port"] == 17502 and d["protocol"] == "modbus-tcp" and
               d["matched_reads"] > 5 and d["units"] == [1] for d in devices), devices
    host = next(h for h in inventory["hosts"] if h["ip"] == "127.0.0.1")
    service = next(s for s in host["services"] if s["port"] == 17502)
    unit = service["units"][0]
    assert unit["unit"] == 1 and unit["clients"][0]["ip"] == "127.0.0.1"
    conn = unit["clients"][0]["connections"][0]
    block = conn["blocks"][0]
    assert conn["protocol"] == "modbus-tcp" and conn["port"] != service["port"]
    assert (block["function"], block["area"], block["start"], block["count"]) == (3, "holding", 100, 1)
    assert block["matched_reads"] == service["matched_reads"] == block["timing_samples"]
    assert 75 <= block["poll_interval_ms"] <= 150 and block["first_seen"] < block["last_seen"], block
    assert block["exceptions"] == 0 and block["response_time_ms"] >= 0, block
    points = post(D + "registers", {**live, **REGISTERS, "revision": final_row["revision"]})
    reg = points["registers"][0]
    assert points["total"] == 1 and points["final"] and points["source"] == "live"
    assert reg["address"] == 100 and reg["samples"] == block["matched_reads"]
    assert reg["raw_at"] == block["last_seen"] and reg["changes"] > 0
    assert reg["evidence"]["connection"] == conn["connection"]
    locator = {**live, **REGISTERS, "revision": final_row["revision"]}
    snap = post(D + "snapshot", dict(locator, at=reg["raw_at"]))
    assert snap["clock_source"] == "gateway"
    assert snap["values"][0]["raw"] == reg["raw"] and snap["source"] == "live"
    assert snap["values"][0]["response_id"] == reg["evidence"]["response_id"]
    changes = post(D + "changes", {**locator, "from": reg["first_seen"], "to": reg["raw_at"]})
    assert sum(e["kind"] == "value" for e in changes["events"]) == reg["changes"]
    screen = [dict(id="live", at=reg["raw_at"], value=str(int(reg["raw"], 16)))]
    candidates = post(D + "match", dict(locator, readings=screen, window_ms=0))["results"][0]["candidates"]
    assert any(c["address"] == 100 and c["order"] == "AB" and c["scale"] == 1 for c in candidates)
    assert post(D + "snapshot", dict(locator, at=reg["raw_at"], revision=first["revision"]), 409)["error"] == "revision_changed"
    print("PASS history, changes and reading search on the sealed live revision")
    assert post(D + "registers", {**live, **REGISTERS, "revision": first["revision"]}, 409)["error"] == "revision_changed"
    print("PASS authorized register pages, live version alignment, change counts and evidence")
    print("PASS live hierarchy and 100 ms driver polling", block)
    assert len(set(v for _, v in readings[start:])) >= 2
    print("PASS live discovery on existing connection", devices)

    for sig, reason in [(signal.SIGKILL, "worker_terminated"), (signal.SIGSTOP, "timeout")]:
        job = post(D + "capture/start", {"duration": 2})
        pid = child(proc)
        cached = preview(job)
        prior, _ = counters()
        os.kill(pid, sig)
        failed = wait(job, "failed")
        assert failed["reason"] == reason and failed["has_result"] and not failed["final"]
        retained = post(D + "devices", job)
        assert retained["revision"] == failed["revision"] >= cached["revision"]
        assert retained["state"] == "failed" and not retained["final"]
        points = post(D + "registers", {**job, **REGISTERS, "revision": failed["revision"]})
        assert points["state"] == "failed" and not points["final"] and points["total"] == 1
        cached_point = points["registers"][0]
        snap = post(D + "snapshot", {**job, **REGISTERS, "at": cached_point["raw_at"]})
        assert snap["state"] == "failed" and not snap["final"] and snap["values"][0]["raw"] == cached_point["raw"]
        if retained["revision"] == cached["revision"]:
            assert retained == dict(cached, state="failed")
        assert not Path(f"/proc/{pid}").exists()
        if sig == signal.SIGSTOP:
            current, current_errors = counters()
            assert current - prior >= 15 and current_errors == errors
        check_offline()
        print("PASS worker", reason, "reaped and next import succeeded")
    post(D + "devices", old, 404)
    if disable_auth:
        # Retire old changes, then stall a long session. The latest complete
        # checkpoint must still be available as soon as the worker is reaped.
        long_job = post(D + "capture/start", {"duration": 604800})
        pid = child(proc)
        initial = preview(long_job)["revision"]
        until = time.monotonic() + 9
        while session(long_job)["revision"] <= initial + capabilities["delta_history"]:
            assert time.monotonic() < until
            sample()
            time.sleep(.1)
        reset = post(D + "devices", dict(long_job, after_revision=initial))
        assert reset["mode"] == "reset" and reset["devices"] and reset["hosts"]
        recent = post(D + "devices", dict(long_job, after_revision=reset["revision"] - 1))
        assert recent["mode"] == "delta" and recent["revision"] == reset["revision"]
        assert os.readlink(f"/proc/{pid}/exe") == str(root / WORKER)
        prior, _ = counters()
        paused = time.monotonic()
        os.kill(pid, signal.SIGSTOP)
        failed = wait(long_job, "failed", 7)
        elapsed = time.monotonic() - paused
        assert failed["reason"] == "worker_stalled" and failed["duration"] == 604800, failed
        assert failed["has_result"] and not failed["final"] and not Path(f"/proc/{pid}").exists()
        assert session(long_job)["elapsed_ms"] == failed["elapsed_ms"]
        latest = post(D + "devices", dict(long_job, after_revision=initial))
        assert latest["mode"] == "reset" and latest["revision"] >= reset["revision"]
        assert latest["state"] == "failed" and not latest["final"]
        current, current_errors = counters()
        assert current - prior >= 30 and current_errors == errors
        print(f"PASS delta eviction, stalled 7d session reaped in {elapsed:.2f}s, {current-prior} driver reads")
        check_offline()
    job = post(D + "capture/start", {"duration": 61})
    pid = child(proc)
    cached = preview(job)
    post(D + "capture/stop", job)
    cancelled = wait(job, "cancelled", 2)
    assert cancelled["final"] and cancelled["revision"] > cached["revision"], cancelled
    assert cancelled["worker_usage"]["cpu_us"] > 0
    assert post(D + "devices", job)["state"] == "cancelled"
    assert post(D + "registers", {**job, **REGISTERS})["final"]
    assert post(D + "capture/stop", job)["sessions"][0] == cancelled
    assert not Path(f"/proc/{pid}").exists()
    (root / WORKER).rename(root / "unavailable")
    job = post(D + "capture/start", {"duration": 1})
    missing_row = wait(job, "failed")
    assert missing_row["reason"] == "worker_unavailable" and not missing_row["has_result"]
    assert missing_row["revision"] == 0 and not missing_row["final"]
    post(D + "devices", job, 409)
    if disable_auth and "--cpu-fault" in sys.argv[2:]:
        # A temporary, low-priority stand-in keeps pulsing but spends CPU
        # continuously. It self-terminates even if the supervisor fails.
        stub = root / WORKER
        stub.write_text(f"#!{sys.executable} -I\n" + """
import os, time
os.nice(19)
end = time.monotonic() + 12
while time.monotonic() < end:
    if os.fstat(0).st_size == 0:
        os.pwrite(0, bytes([2]), 0)
    until = time.monotonic() + 0.1
    while time.monotonic() < until:
        pass
""")
        stub.chmod(0o700)
        prior, _ = counters()
        hot = post(D + "capture/start", {"duration": 28800})
        failed = wait(hot, "failed", 14)
        assert failed["reason"] == "worker_cpu_limit", failed
        assert failed["worker_usage"]["cpu_us"] >= 5000000 and not failed["has_result"]
        current, current_errors = counters()
        assert current - prior >= 30 and current_errors == errors
        print("PASS busy worker with heartbeats reaped by CPU budget",
              failed["elapsed_ms"], "ms,", current - prior, "driver reads")
    (root / "unavailable").rename(root / WORKER)
    check_offline()
    sample()
    assert len(set(v for _, v in readings)) >= 4, readings
    after, final_errors = counters()
    assert final_errors == errors and after > before
    print(f"PASS driver counters, {after - before} tag reads, {final_errors - errors} new errors")
    gap = max(b[0] - a[0] for a, b in zip(readings, readings[1:]))
    print(f"PASS cancellation and missing worker, {len(readings)} good REST reads, "
          f"{len(set(v for _, v in readings))} distinct values, max sample gap {gap:.3f}s")
    active = post(D + "capture/start", {"duration": 28800})
    pid = child(proc)
    preview(active)
    closing = time.monotonic()
    proc.terminate()
    worker = Path(f"/proc/{pid}")
    while worker.exists() and time.monotonic() < closing + 8:
        time.sleep(.02)
    assert not worker.exists(), "discovery worker still present after 8 seconds"
    reaped = time.monotonic() - closing
    print(f"PASS active capture worker reaped in {reaped:.2f}s")
    proc.wait(timeout=max(0, closing + 8 - time.monotonic()))
    print(f"PASS gateway shutdown with active capture in {time.monotonic() - closing:.2f}s")


def main():
    if [name for _, name in socket.if_nameindex()] != ["lo"] or not __debug__:
        raise SystemExit("requires a fresh isolated network namespace and Python assertions")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for disable_auth in (False, True):
        print("Running Neuron with", "--disable_auth" if disable_auth else "local JWT")
        run_gateway(disable_auth)


def run_gateway(disable_auth):
    with tempfile.TemporaryDirectory(prefix="discovery-lab-") as tmp:
        root = Path(tmp)
        setup(Path(sys.argv[1]).resolve(), root)
        with (root / "test.log").open("wb") as log:
            args = ["./neuron", "--log"]
            if disable_auth:
                args.append("--disable_auth")
            proc = subprocess.Popen(args, cwd=root, stdout=log,
                                    stderr=subprocess.STDOUT,
                                    env=dict(os.environ, NEURON_DISCOVERY_INTERFACE="lo",
                                             NEURON_DISCOVERY_STORAGE="",
                                             NEURON_DISCOVERY_TMPDIR=str(root / "persistence"),
                                             LD_LIBRARY_PATH=str(root)))
            try:
                exercise(proc, root, disable_auth)
            except Exception:
                print((root / "test.log").read_text(errors="replace")[-1200:])
                raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


if __name__ == "__main__":
    main()
