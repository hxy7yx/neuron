"""Local-only acquisition isolation test. Run under unshare as documented."""
import argparse
import base64
import json
import math
import multiprocessing
import os
import resource
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from threading import Thread

import requests

from test_isolation import BASE, D, FIXTURES, GROUP, REGISTERS, WORKER, child, setup
from test_replay import QUERY, REPLY, answer, ask, classic_pcap

LOCAL = "127.0.0.1"
PLC_PORT = 17503
BROKER_PORT = 17883
TOPIC = "lab/pressure"
POLL = struct.Struct("=QQ")
TICKS = os.sysconf("SC_CLK_TCK")
PERIOD_MS = 100


def responder(listener, delay_ms, path):
    """One simulated 16-bit word, with repeatable device service time."""
    with listener, path.open("wb", buffering=0) as samples:
        while True:
            conn, _ = listener.accept()
            with conn:
                value = 0
                while True:
                    query = conn.recv(12, socket.MSG_WAITALL)
                    if not query:
                        break
                    assert query[2:] == QUERY[2:-2] + b"\0\1", query
                    begin = time.monotonic_ns()
                    if delay_ms:
                        time.sleep(delay_ms / 1000)
                    elapsed = time.monotonic_ns() - begin
                    value = (value + 1) % 30000
                    conn.sendall(query[:4] + b"\0\5\1\3\2" + struct.pack("!H", value))
                    samples.write(POLL.pack(begin, elapsed))


def background(listener, rate, count):
    """Fixed fixture bytes on a connected local socket pair. No target input."""
    batch = 8
    queries, replies = [b"".join(struct.pack("!H", i) + msg[2:] for i in range(batch))
                        for msg in (QUERY, REPLY)]
    with listener, socket.create_connection(listener.getsockname(), timeout=2) as client:
        server, _ = listener.accept()
        with server:
            client.settimeout(None)
            for conn in (server, client):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            due = time.monotonic()
            while True:
                client.sendall(queries)
                assert server.recv(len(queries), socket.MSG_WAITALL) == queries
                server.sendall(replies)
                assert client.recv(len(replies), socket.MSG_WAITALL) == replies
                count.value += batch
                now = time.monotonic()
                due = max(now, due + batch / rate)
                time.sleep(due - now)


@contextmanager
def local_process(target, port, *args):
    with socket.socket() as listener:
        listener.bind((LOCAL, port))
        listener.listen(1)
        p = multiprocessing.get_context("spawn").Process(target=target, args=(listener, *args))
        p.start()
        try:
            yield listener.getsockname()[1]
            assert p.is_alive(), (target.__name__, p.exitcode)
        finally:
            p.terminate()
            p.join(3)
            if p.is_alive():
                p.kill()
                p.join()


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


class Gateway:
    def __init__(self, build, root, stack):
        self.root = root
        self.http = stack.enter_context(requests.Session())
        self.http.trust_env = False
        self.delivered = self.bad_messages = 0
        setup(build, root)
        self.polls = root / "polls.bin"
        self.polls.touch(mode=0o600)
        shutil.copyfile(build / "tests/discovery/libdiscovery-poll-meter.so",
                        root / "plugins/libplugin-modbus-tcp.so")
        for path in ("plugins/libplugin-mqtt-v2.so", "plugins/schema/mqtt-v2.json"):
            shutil.copyfile(build / path, root / path)
        (root / "config/default_plugins.json").write_text(json.dumps({
            "plugins": ["libplugin-modbus-tcp.so", "libplugin-mqtt-v2.so"]}))
        (root / "broker.conf").write_text(
            f"listener {BROKER_PORT} {LOCAL}\nuser root\nallow_anonymous true\npersistence false\n")
        log = stack.enter_context((root / "test.log").open("wb"))

        def start(argv, **options):
            p = subprocess.Popen(argv, cwd=root, stderr=log, **options)
            stack.callback(stop, p)
            return p

        # Some distribution builds flush DLT logs to a system FIFO on exit.
        # Keep those logs local to this ephemeral, non-persistent broker.
        os.mkfifo(root / "dlt", 0o600)
        pipe = os.open(root / "dlt", os.O_RDWR | os.O_NONBLOCK)
        stack.callback(os.close, pipe)
        self.broker = start(["mosquitto", "-c", "broker.conf"], stdout=log,
                            env=dict(os.environ, DLT_PIPE_DIR=str(root)))
        for _ in range(100):
            assert self.broker.poll() is None
            try:
                with socket.create_connection((LOCAL, BROKER_PORT), timeout=.5):
                    break
            except ConnectionRefusedError:
                time.sleep(.03)
        self.sub = start(["mosquitto_sub", "-h", LOCAL, "-p", str(BROKER_PORT),
                          "-t", TOPIC, "-q", "1"], stdout=subprocess.PIPE)
        Thread(target=self.consume, daemon=True).start()
        self.proc = start(["./neuron", "--log", "--disable_auth"], stdout=log,
                          env=dict(os.environ, NEURON_DISCOVERY_INTERFACE="lo",
                                   NEURON_DISCOVERY_TMPDIR=str(root / "persistence"), NEURON_DISCOVERY_STORAGE="",
                                   LD_LIBRARY_PATH=str(root)))
        for _ in range(150):
            assert self.proc.poll() is None
            try:
                if self.http.post(BASE + D + "sessions", timeout=2).status_code == 200:
                    break
            except requests.ConnectionError:
                pass
            time.sleep(.04)
        else:
            raise RuntimeError("management interface did not start")
        self.post("node", {"name": GROUP["node"], "plugin": "Modbus TCP", "params": {
            "connection_mode": 0, "transport_mode": 0, "interval": 0, "host": LOCAL,
            "port": PLC_PORT, "timeout": 1000, "address_base": 1}})
        self.post("group", dict(GROUP, interval=PERIOD_MS))
        self.post("tags", dict(GROUP, tags=[{"name": "word0", "address": "1!400101",
                                           "type": 4, "attribute": 1, "precision": 0}]))
        self.post("node", {"name": "up", "plugin": "MQTT V2", "params": {
            "client-id": "pressure", "host": LOCAL, "port": BROKER_PORT, "version": 5, "qos": 1}})
        self.post("subscribe", {"driver": GROUP["node"], "group": GROUP["group"],
                                 "app": "up", "params": {"topic": TOPIC}})
        for _ in range(100):
            if self.delivered >= 12 and self.polls.stat().st_size >= 12 * POLL.size:
                break
            time.sleep(.1)
        else:
            raise RuntimeError(("no measured telemetry", self.delivered, self.polls.stat().st_size))

    def consume(self):
        for line in self.sub.stdout:
            try:
                message = json.loads(line)
                tag = message["tags"][0]
                if (message["device"] == GROUP["node"] and message["group"] == GROUP["group"]
                        and tag["name"] == "word0" and isinstance(tag.get("value"), int)
                        and not tag.get("error")):
                    self.delivered += 1
                    continue
            except (ValueError, IndexError, TypeError, KeyError):
                pass
            self.bad_messages += 1

    def post(self, path, data=None, status=200, raw=None):
        res = self.http.post(BASE + path, json=data, data=raw, timeout=3)
        assert res.status_code == status, (path, res.status_code, res.text[:160])
        body = res.json()
        if status == 200:
            assert not body.get("error"), (path, body)
        return body

    def metrics(self, kind, node):
        res = self.http.get(BASE + "metrics", params={"category": kind, "node": node}, timeout=3)
        res.raise_for_status()
        return {line.split("{")[0]: int(line.split()[-1]) for line in res.text.splitlines()
                if line.startswith(("tag_reads_total{", "tag_read_errors_total{",
                                    "send_msg_errors_total{", "cached_msgs{"))}

    def counters(self):
        assert all(p.poll() is None for p in (self.proc, self.sub, self.broker))
        driver = self.metrics("driver", GROUP["node"])
        app = self.metrics("app", "up")
        return dict(reads=driver["tag_reads_total"], errors=driver["tag_read_errors_total"],
                    mqtt_errors=app["send_msg_errors_total"], deliveries=self.delivered,
                    bad_messages=self.bad_messages, cached=app["cached_msgs"])

    def jobs(self):
        return self.post(D + "sessions")["sessions"]

    def worker(self, duration):
        pid = child(self.proc)
        # Wait until the actual worker has installed its resource limits.
        for _ in range(60):
            if resource.prlimit(pid, resource.RLIMIT_NOFILE)[0] <= 32:
                break
            time.sleep(.01)
        assert os.getpriority(os.PRIO_PROCESS, pid) == 19
        assert resource.prlimit(pid, resource.RLIMIT_AS)[0] <= 96 * 1024 ** 2
        cpu_cap = 5 + ((duration * 5 + 99) // 100 if duration > 60 else 0)
        assert resource.prlimit(pid, resource.RLIMIT_CPU)[0] <= cpu_cap
        assert resource.prlimit(pid, resource.RLIMIT_FSIZE)[0] <= 384 * 1024
        return pid


def process_sample(pid):
    path = Path("/proc") / str(pid)
    # The gateway also starts system utilities. Exclude all children here.
    fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
    mem = {line.split(":")[0]: int(line.split()[1]) for line in (path / "status").read_text().splitlines()
           if line.startswith(("VmRSS:", "VmHWM:", "Threads:"))}
    return dict(cpu=int(fields[11]) + int(fields[12]),
                fds=len(list((path / "fd").iterdir())), **mem)


def distribution(values):
    ordered = sorted(values)
    assert ordered
    return {str(q): round(ordered[math.ceil(q * len(ordered) / 100) - 1], 4) for q in (50, 95, 99, 100)}


def check_lab():
    if not __debug__ or [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("run with Python assertions in an isolated loopback-only network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


@contextmanager
def lab(build, delay):
    with tempfile.TemporaryDirectory(prefix="discovery-pressure-") as tmp:
        root = Path(tmp)
        try:
            with ExitStack() as stack:
                stack.enter_context(local_process(responder, PLC_PORT, delay, root / "service.bin"))
                yield Gateway(build, root, stack)
        except BaseException:
            log = root / "test.log"
            if log.exists():
                with log.open("rb") as f:
                    f.seek(max(0, log.stat().st_size - 1600))
                    print(f.read().decode(errors="replace"))
            raise


class Window:
    """One bounded measurement window, with resource and acquisition samples."""
    def __init__(self, gateway, name, generated):
        self.g = gateway
        self.generated = generated
        self.row = dict(phase=name)
        self.latency = []
        self.cache = 0
        self.rss = self.worker_peak = self.worker_us = self.disk = 0
        self.counters = gateway.counters()
        self.before = process_sample(gateway.proc.pid)
        self.position = gateway.polls.stat().st_size
        self.service = gateway.root / "service.bin"
        self.service_pos = self.service.stat().st_size
        self.origin = generated.value
        self.begin = time.monotonic_ns()
        self.last = 0

    def account(self, row):
        usage = row["worker_usage"]
        assert usage["cpu_us"] > 0 and usage["peak_rss_kib"] > 0, row
        self.worker_us += usage["cpu_us"]
        self.worker_peak = max(self.worker_peak, usage["peak_rss_kib"])

    def tick(self):
        if time.monotonic() < self.last + .2:
            return
        self.last = time.monotonic()
        t = time.monotonic_ns()
        tag = self.g.post("read", GROUP)["tags"][0]
        self.latency.append((time.monotonic_ns() - t) / 1e6)
        assert not tag.get("error") and isinstance(tag.get("value"), int), tag
        self.rss = max(self.rss, process_sample(self.g.proc.pid)["VmRSS"])
        self.cache = max(self.cache, self.g.metrics("app", "up")["cached_msgs"])
        # O_TMPFILE appears as a deleted inode only while a descriptor exists.
        total = 0
        for fd in Path(f"/proc/{self.g.proc.pid}/fd").iterdir():
            try:
                if os.readlink(fd).startswith(str(self.g.root / "persistence") + "/"):
                    total += fd.stat().st_blocks * 512
            except FileNotFoundError:
                continue
        self.disk = max(self.disk, total)

    def finish(self):
        end = time.monotonic_ns()
        seconds = (end - self.begin) / 1e9
        sent = self.generated.value - self.origin
        after = process_sample(self.g.proc.pid)
        now = self.g.counters()
        deltas = {k: v - self.counters[k] for k, v in now.items() if k != "cached"}
        with self.g.polls.open("rb") as f:
            f.seek(self.position)
            records = list(POLL.iter_unpack(f.read()))
        # Measure actual group execution and start-to-start intervals separately.
        span = [(t, d) for t, d in records if self.begin <= t < end]
        assert len(span) >= 2, (self.row, len(span))
        intervals = [(b[0] - a[0]) / 1e6 for a, b in zip(span, span[1:])]
        # Pair each complete driver call with its simulated device delay.
        # Keep the full unadjusted latency for the release threshold.
        with self.service.open("rb") as f:
            f.seek(self.service_pos)
            responses = ((t, d) for t, d in POLL.iter_unpack(f.read()) if t >= self.begin)
        paired = []
        reply = next(responses, None)
        for t, d in span:
            while reply and reply[0] < t:
                reply = next(responses, None)
            if reply and reply[0] + reply[1] <= t + d:
                paired.append((reply[1], d - reply[1]))
        assert len(paired) >= len(span) - 1, (len(paired), len(span))
        self.row.update(deltas, elapsed=round(seconds, 3), polls=len(span),
                        poll_ms=distribution([d / 1e6 for t, d in span]),
                        paired=len(paired), device_ms=distribution([s / 1e6 for s, d in paired]),
                        other_ms=distribution([d / 1e6 for s, d in paired]),
                        interval_ms=distribution(intervals), rest_ms=distribution(self.latency),
                        generated=sent, cached_max=max(now["cached"], self.cache),
                        gateway_cpu=round(100 * (after["cpu"] - self.before["cpu"]) / TICKS / seconds, 3),
                        worker_cpu=round(self.worker_us / (10000 * seconds), 3),
                        worker_cpu_us=self.worker_us,
                        gateway_rss_kib=max(self.rss, after["VmRSS"]), end_rss_kib=after["VmRSS"],
                        worker_hwm_kib=self.worker_peak, persistence_bytes=self.disk,
                        fds=after["fds"], threads=after["Threads"])
        return self.row


class LiveView:
    """Reconstruct the latest devices and hosts using the optional cursor."""
    def __init__(self):
        self.revision = self.deltas = self.checks = self.unchanged = 0
        self.devices, self.hosts = {}, {}
        self.register_checks = 0
        self.history_checks = 0

    def poll(self, g, job):
        patch = g.post(D + "devices", dict(job, after_revision=self.revision))
        mode = patch["mode"]
        if mode == "unchanged":
            assert patch["revision"] == self.revision and "devices" not in patch and "hosts" not in patch
            self.unchanged += 1
            return
        if mode == "reset":
            self.devices.clear()
            self.hosts.clear()
        else:
            assert mode == "delta" and patch["revision"] == self.revision + 1
            self.deltas += 1
        self.revision = patch["revision"]
        for item in patch["devices"]:
            self.devices[item["ip"], item["port"]] = item
        for item in patch["hosts"]:
            self.hosts[item["ip"]] = item
        full = g.post(D + "devices", job)
        if full["revision"] == self.revision:
            assert list(self.devices.values()) == full["devices"]
            assert list(self.hosts.values()) == full["hosts"]
            assert patch["diagnostics"] == full["diagnostics"]
            page = g.post(D + "registers", {**job, **REGISTERS, "port": PLC_PORT})
            if page["revision"] == self.revision and page["registers"]:
                assert page["registers"][0]["samples"] == self.devices[LOCAL, PLC_PORT]["matched_reads"]
                assert page["published_at"] == full["published_at"]
                self.register_checks += 1
                point = page["registers"][0]
                snap = g.post(D + "snapshot", {**job, **REGISTERS, "port": PLC_PORT, "at": point["raw_at"]})
                if snap["revision"] == self.revision:
                    assert snap["values"][0]["raw"] == point["raw"]
                    assert snap["values"][0]["response_id"] == point["evidence"]["response_id"]
                    self.history_checks += 1
            self.checks += 1


def observe(g, w, duration, port=None, fault=None):
    job = g.post(D + "capture/start", {"duration": duration})
    pid = g.worker(duration)
    view = LiveView() if duration > 60 else None
    elapsed = 0
    next_check = 60000
    assert g.post(D + "import/start", {"filename": "busy.pcap", "total_bytes": 24},
                  status=409)["error"] == "discovery_busy"
    injected = False
    limit = time.monotonic() + duration + 4
    while True:
        assert time.monotonic() < limit, ("worker stuck", job)
        w.tick()
        row = g.jobs()[0]
        assert row["session"] == job["session"]
        assert row["duration"] == duration and row["elapsed_ms"] >= elapsed
        elapsed = row["elapsed_ms"]
        if row["state"] not in ("running", "stopping"):
            break
        if view and row["has_result"]:
            view.poll(g, job)
            if elapsed >= next_check and duration * 1000 - elapsed > 500:
                assert child(g.proc) == pid
                print("Continuous", job["session"], elapsed, "ms, revision", view.revision,
                      "matched comparisons", view.checks, flush=True)
                next_check += 60000
        elif row["has_result"] and not injected:
            preview = g.post(D + "devices", job)
            assert preview["revision"] >= row["revision"]
            if fault:
                assert os.readlink(f"/proc/{pid}/exe") == str(g.root / WORKER)
                if fault == "cancel":
                    g.post(D + "capture/stop", job)
                else:
                    os.kill(pid, signal.SIGSTOP if fault == "timeout" else signal.SIGKILL)
                injected = True
        time.sleep(.1)
    assert not Path(f"/proc/{pid}").exists()
    w.account(row)
    assert row["has_result"], row
    report = g.post(D + "devices", job)
    assert row["saved_revision"] == row["revision"] and not row["storage_error"], row
    assert row["archive_available"], row
    w.row.update(archive_samples=row["archive_samples"], saved_revision=row["saved_revision"])
    diag = report["diagnostics"]
    by_port = {d["port"]: d["matched_reads"] for d in report["devices"]
               if d["protocol"] == "modbus-tcp"}
    for service, matches in by_port.items():
        page = g.post(D + "registers", {**job, **REGISTERS, "port": service, "revision": row["revision"]})
        assert page["final"] == row["final"] and not page["dropped_samples"]
        assert page["total"] == (1 if service == PLC_PORT else 3)
        assert all(r["samples"] == matches for r in page["registers"])
        locator = {**job, **REGISTERS, "port": service, "revision": row["revision"]}
        point = page["registers"][0]
        snap = g.post(D + "snapshot", dict(locator, at=point["raw_at"]))
        assert snap["values"][0]["raw"] == point["raw"] and snap["history_samples"] <= 6000
        events = g.post(D + "changes", {**locator, "from": point["first_seen"], "to": point["raw_at"]})
        assert events["history_evicted"] == row["history_evicted"]
        if service != PLC_PORT:
            assert [r["raw"] for r in page["registers"]] == ["027E", "41BC", "CCCD"]
            archive = g.post(D + "snapshot", dict(locator, archive=True, at=point["first_seen"]))
            assert archive["history_evicted"] == row["history_evicted"] - row["archive_samples"]
            if archive["history_evicted"]:
                # A long run can roll the disk ring many times. Check both
                # the reported gap and an older value still on disk.
                assert archive["history_truncated"] and not archive["values"]
                archive = g.post(D + "snapshot", dict(locator, archive=True, at=point["raw_at"]-2000))
                assert not archive["history_truncated"]
            assert archive["values"][0]["raw"] == "027E"
            earlier = archive["values"][0]["observed_at"]
            readings = [dict(id="r1", value="6.38", at=point["raw_at"])]
            matches = g.post(D + "match", dict(locator, readings=readings, window_ms=0))
            assert matches["results"][0]["candidates"][0]["address"] == 100
            if earlier < point["raw_at"]:
                readings.append(dict(id="r2", value="6.38", at=earlier))
                joint = g.post(D + "match", dict(locator, readings=readings, window_ms=0,
                                                  archive=True, same_point=True))
                best = joint["consensus"]["candidates"][0]
                assert best["address"] == 100 and best["matched"] == 2 and best["distinct_values"] == 1
                assert len(set(best["response_ids"])) == 2
    w.row.update(session=row["session"], state=row["state"], reason=row["reason"],
                 revisions=row["revision"], frames=diag["frames"], dropped=diag["dropped"],
                 discovered=by_port.get(PLC_PORT, 0), load_reads=by_port.get(port, 0))
    if fault:
        assert injected
        if fault == "cancel":
            assert row["state"] == "cancelled" and row["final"], row
        else:
            assert row["state"] == "failed" and row["reason"] == fault and not row["final"], row
    else:
        assert row["state"] in ("completed", "partial") and row["final"], row
        if view:
            assert elapsed >= duration * 1000 and view.deltas > 0 and view.checks > 0 and view.unchanged > 0
            assert view.register_checks > 0 and view.history_checks > 0
            w.row.update(duration=duration, elapsed_ms=elapsed, deltas=view.deltas,
                         register_checks=view.register_checks, history_checks=view.history_checks,
                         comparisons=view.checks, unchanged=view.unchanged)
        assert PLC_PORT in by_port and (not port or port in by_port), report["devices"]
        assert set(by_port) <= {PLC_PORT, port}, by_port


def run_phase(g, name, seconds, generated, port=None, repeats=1):
    w = Window(g, name, generated)
    if name.endswith("baseline"):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            w.tick()
            time.sleep(.05)
    elif name in ("worker_terminated", "timeout", "cancel"):
        for _ in range(repeats):
            start = time.monotonic()
            observe(g, w, 3, port, name)
            # A known file must still parse after each live worker dies.
            job = g.post(D + "import", raw=(FIXTURES / "baseline.pcapng").read_bytes())
            wait_file(g, w, job)
            while time.monotonic() < start + 6:
                w.tick()
                time.sleep(.05)
        w.row["injections"] = repeats
    elif name == "imports":
        imports(g, w, seconds)
    else:
        observe(g, w, seconds, port)
    return w.finish()


def wait_file(g, w, job):
    deadline = time.monotonic() + 12
    while True:
        row = g.jobs()[0]
        assert row["session"] == job["session"]
        if row["state"] == "completed":
            break
        assert row["state"] == "running" and time.monotonic() < deadline, row
        w.tick()
        time.sleep(.03)
    w.account(row)
    assert g.post(D + "devices", job)["devices"][0]["matched_reads"] == 1
    assert g.post(D + "registers", {**job, **REGISTERS})["total"] == 3


def imports(g, w, seconds):
    # A bounded stream of 16 MiB captures. Each has its own source network,
    # so a cache hit cannot stand in for parser work.
    prefix = classic_pcap([ask(), answer()])
    chunk = 512 * 1024
    def frame(n):
        return struct.pack("<IIII", 1700000001, 0, n - 16, n - 16) + bytes(n - 16)
    unit = frame(32768)
    head = base64.b64encode(prefix + frame(32768 - len(prefix)) + unit * 15).decode()
    middle = base64.b64encode(unit * 16).decode()
    count = 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        p = g.post(D + "import/start", dict(filename="test.pcap", network=f"line-{count}",
                                            total_bytes=chunk * 32))
        job = {"session": p["session"]}
        for i in range(32):
            w.tick()
            res = g.post(D + "import/chunk", dict(job, seq=i, data=middle if i else head))
            assert res["received_bytes"] == chunk * (i + 1)
        assert g.post(D + "import/finish", job) == dict(job, reused=False)
        wait_file(g, w, job)
        count += 1
    w.row.update(imports=count, uploaded_mib=16 * count)


def check(row, baseline, fds):
    """Keep acquisition, upstream and capture failures separately visible."""
    p95 = row["poll_ms"]["95"]
    row["delta_ms"] = round(p95 - baseline, 4)
    row["delta_percent"] = round((p95 / baseline - 1) * 100, 2)
    flags = []
    if p95 > baseline * 1.10:
        flags.append("poll_p95")
    if row["errors"] or abs(row["reads"] - row["polls"]) > 2:
        flags.append("acquisition")
    if row["polls"] < row["elapsed"] * 1000 / PERIOD_MS * .85 or row["interval_ms"]["100"] > 2 * PERIOD_MS:
        flags.append("poll_gaps")
    if row["deliveries"] < row["polls"] * .85 or row["mqtt_errors"] or row["bad_messages"] or row["cached_max"]:
        flags.append("northbound")
    if row["fds"] > fds + 2:
        flags.append("descriptors")
    if row.get("dropped") or row.get("state") == "partial":
        flags.append("capture_loss")
    if row["phase"] in ("normal_live", "high_live", "soak", "continuous"):
        if row["discovered"] < .9 * (row["polls"] - 2):
            flags.append("poll_coverage")
        if row["phase"] != "normal_live" and row["load_reads"] < .9 * row["generated"]:
            flags.append("load_coverage")
    row["flags"] = flags


def run(args, report):
    generated = multiprocessing.get_context("spawn").Value("Q", 0)
    with lab(args.build, args.delay_ms) as g:
        base_fds = process_sample(g.proc.pid)["fds"]
        failed = []
        initial_rss = process_sample(g.proc.pid)["VmRSS"]
        start = time.monotonic()

        def phase(name, seconds, base=None, port=None):
            row = run_phase(g, name, seconds, generated, port, args.fault_repeats)
            row.update(since_start_s=round(time.monotonic() - start, 3),
                       target_rate=args.rate if port or name.startswith(("high", "recovery")) or name == "imports" else 0,
                       delay_ms=args.delay_ms, period_ms=PERIOD_MS)
            check(row, base or row["poll_ms"]["95"], base_fds)
            if row["gateway_rss_kib"] > initial_rss + 32 * 1024:
                row["flags"].append("rss_growth")
            if row["target_rate"] and row["generated"] < .90 * row["target_rate"] * row["elapsed"]:
                row["flags"].append("insufficient_load")
            if row["flags"]:
                failed.append((name, row["flags"]))
            print(json.dumps(row, separators=(",", ":")), file=report, flush=True)
            print(name, row["elapsed"], "s", row["polls"], "polls", row["errors"], "errors",
                  row["poll_ms"]["95"], "ms P95", row["delta_percent"], "%", row["flags"], flush=True)
            return row["poll_ms"]["95"]

        normal = phase("normal_baseline", args.seconds)
        phase("normal_live", args.seconds, normal)
        with local_process(background, 0, args.rate, generated) as port:
            time.sleep(.7)
            high = phase("high_baseline", args.seconds)
            phase("high_live", args.seconds, high, port)
            phase("imports", args.seconds, high)
            for name in ("worker_terminated", "timeout", "cancel"):
                phase(name, 3, high, port)
            for _ in range(args.soak_windows):
                phase("soak", 60, high, port)
            if args.continuous_seconds:
                phase("continuous", args.continuous_seconds, high, port)
            phase("recovery_baseline", args.seconds, high)
        assert len(g.jobs()) == 4
        print("Review flags:", failed, flush=True)
        return 1 if failed else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=20, choices=range(5, 61), metavar="5..60")
    parser.add_argument("--rate", type=int, default=4000, choices=range(1000, 10001), metavar="1000..10000")
    parser.add_argument("--delay-ms", type=int, default=5, choices=range(0, 21), metavar="0..20")
    parser.add_argument("--fault-repeats", type=int, default=3, choices=range(1, 11))
    parser.add_argument("--soak-windows", type=int, default=0, choices=range(481), metavar="0..480")
    parser.add_argument("--continuous-seconds", type=int, choices=range(61, 28801), metavar="61..28800")
    options = parser.parse_args()
    options.build = options.build.resolve()
    check_lab()
    with options.report.open("x") as output:
        raise SystemExit(run(options, output))
