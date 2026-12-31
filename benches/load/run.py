"""Run one cell of the load suite, and write its record to `target/load/`.

    python3 -I benches/load/run.py CELL SERVER GENERATOR [--rounds N] [--seconds S] [--group GROUP]

SERVER and GENERATOR are SSH destinations with Ubuntu 26.04 on x86_64, `sudo` with no password, and this
checkout in `~/rsnetwork`. One destination two times puts both ends on one host, on loopback and on
separate CPUs. `docs/content/benchmarks.md` gives the cells and the rule of the comparison.
"""

import argparse
import concurrent.futures
import dataclasses
import functools
import json
import math
import re
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Each server has one CPU, a port of its own from this one on, and cleartext on the port that is 100 higher.
SERVERS = {
    "rsnetwork": "target/release/examples/load server {} tests/tls",
    "rsnetwork-tokio": "target/release/examples/h2_interop server {} tests/tls",
    "hyper": "benches/rivals/hyper/target/release/rsnetwork-rival-hyper {} tests/tls",
    "h2o": "benches/rivals/h2o/target/rsnetwork-rival-h2o {} tests/tls",
    "nginx": "benches/rivals/nginx/run.sh {} tests/tls",
}
PORT = 8443
PACKAGES = ("bpftrace build-essential clang cmake curl docker.io hyperfine libc-ares-dev libc6-dbg libev-dev "
            "libssl-dev liburing-dev nginx pkg-config xz-utils zlib1g-dev")
CLIENT = "target/release/examples/load client"
TOOLS = "benches/load/target"
NIGHTHAWK = "envoyproxy/nighthawk-dev@sha256:49354226f58b00d5a4c7b3fe8eef63dc9f725fa48ce3686b31043f88f0802dad"
GROUPS = ("X25519MLKEM768", "X25519")
ROUNDS = 6
T_975 = 2.5706  # two-sided 95%, five degrees of freedom
IDLE = 5_000
GIB, PART = 1 << 30, 8 << 20


@dataclasses.dataclass
class Loop:
    """A closed loop against each server in turn, and then the same requests at each fixed rate."""

    servers: tuple
    load: str  # the flags of h2load, or gcannon with its three requests
    bodies: tuple  # the bytes of each response, in the order of the requests
    connections: int = 1  # of each server CPU, and at least one of each CPU of the generator
    scheme: str = "https"
    rates: tuple = ()  # the requests in each second, or 70% of the "own" or of the "lowest" saturation
    fixed: str = ""  # the flags of Nighthawk


ALL, FOUR, TWO = tuple(SERVERS), ("rsnetwork", "hyper", "h2o", "nginx"), ("rsnetwork", "nginx")
# The bodies of the JSON and of the static profile of HttpArena, and the mixed load, which adds a POST of 1 KiB.
JSON = (203, 888, 1695, 2556, 4190, 6707, 8397)
FILES = (8192, 25600, 18432, 204800, 61440, 12288, 22528, 204800, 307200, 35840, 122880, 56320, 18432, 22528, 15344,
         71680, 46080, 8192, 6144, 2883)
MIXED = (1024, 1024, 1024, 8192, 65536)
H1 = "--protocol http1 --connections 64"
STREAMS = "--max-active-requests 100 --max-concurrent-streams 100"
LOOPS = {
    "http2-small": Loop(ALL, "-m100", (1024,), rates=("own", "lowest"), fixed=f"--protocol http2 {STREAMS}"),
    "http1-small": Loop(FOUR, "gcannon", (2,), 64, "http"),
    "http1-rate": Loop(FOUR, "--h1", (2,), 16, "http", (10_000, "lowest"), H1),
    "http1-json": Loop(FOUR, "--h1", JSON, 64),
    "http1-files": Loop(FOUR, "--h1", FILES, 16),
    "http1-echo": Loop(FOUR[:3], f"--h1 -d {TOOLS}/echo", (10240,), 8, rates=(10_000, "lowest"),
                       fixed=f"{H1} --request-method POST --request-body-size 10240"),
    "http1-mixed": Loop(FOUR, "--h1", MIXED, 16, rates=(10_000, "lowest"), fixed=H1),
    "http2-mixed": Loop(FOUR, "-m32", MIXED, rates=(10_000, "lowest"), fixed=f"--protocol http2 {STREAMS}"),
    "http2-files": Loop(FOUR, "-m32", FILES, 4),
    "http3-small": Loop(TWO, "--h3 -m64", (1,)),
    "http3-files": Loop(TWO, "--h3 -m64", FILES),
    # Nighthawk sends more packets for each HTTP/3 request than h2load, so the saturation of h2load gives it no rate.
    "http3-mixed": Loop(TWO, "--h3 -m32", MIXED, rates=(10_000, 30_000), fixed=f"--protocol http3 {STREAMS}"),
}
# Our client in two variants, which `floors` compares: the rule of netem for UDP datagrams on a path with a round
# trip of 20 ms, or None for the plain path. Then the path and the options of both, of the floor, and of the case.
PACED = "rate=10000 streams=100"
FLOORS = {
    "isolation": {f"HTTP/{n}": (None, "1024", f"version={n} {PACED}", "", "stalled=1") for n in (2, 3)},
    "cancellation": {f"HTTP/{n}": (None, "1024", f"version={n} {PACED}", "", "cancelled=1000") for n in (2, 3)},
    "migration": {"HTTP/3": ("delay 10ms", str(1 << 25), "version=3", "", f"moved={1 << 24}")},
    "establishment": {
        "open": ("delay 10ms", "alt-svc", "fresh=1 requests=50", "version=3", ""),
        "slow UDP": ("delay 160ms", "alt-svc", "fresh=1 requests=20", "version=2", ""),
        "no UDP": ("loss 100%", "alt-svc", "fresh=1 requests=20", "version=2", ""),
        "warm": ("delay 10ms", "alt-svc", "requests=50", "version=3", ""),
    },
}


def on(host, command):
    """The output of `command` in the checkout on `host`."""
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/rsn-load-%C", "-o",
           "ControlPersist=60", host]
    place = "cd rsnetwork && ulimit -n 65536 && export PATH=$HOME/.cargo/bin:$PATH"
    done = subprocess.run([*ssh, f"{place} && {command}"], capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{host}: {command}\nexit {done.returncode}\n{done.stdout[-3000:]}{done.stderr[-3000:]}")
    return done.stdout


def turned(names, turn):
    """`names` in the order of the round `turn`."""
    turn %= len(names)
    return [*names[turn:], *names[:turn]]


class Pair:
    """The two hosts, the servers that run, and each window of the record."""

    def __init__(self, server, generator, group):
        self.server, self.generator, self.one, self.group = server, generator, server == generator, group
        self.pids, self.windows, self.loads, self.udp = {}, [], {}, None
        count = int(on(generator, "nproc"))
        # On one host, the server has the first CPU, or the first ones, and the next one stays free.
        self.own, self.cpus = 1, list(range(2 if self.one else 0, count))
        route = "ip -4 -o addr show scope global | awk '!/tailscale|docker/ { split($4, a, \"/\"); print a[1]; exit }'"
        self.address = "127.0.0.1" if self.one else on(server, route).strip()

    def setup(self):
        fastest = ("CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 "
                   "cargo build --quiet --release --locked")
        ours = f"{fastest} -p rsnetwork-rsasync --example load -p rsnetwork-tokio --example h2_interop"
        # Loopback gets the MTU of Ethernet: else a server that probes the path sends packets of 16 KiB. A login gets
        # no message of the day: its programs take 55 ms of a CPU, and that can be the CPU of the server.
        install = (f"sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y {PACKAGES} "
                   "> /dev/null && sudo systemctl stop nginx && sudo ip link set lo mtu 1500 && "
                   "sudo sed -i /pam_motd/d /etc/pam.d/sshd && "
                   "sudo sysctl -qw net.core.rmem_max=16777216 net.core.wmem_max=16777216 net.core.somaxconn=16384 "
                   "net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range='10000 65535'")
        sizes = {GIB, PART, 1 << 25, 1 << 20, *(size for loop in LOOPS.values() for size in loop.bodies)}
        files = ("mkdir -p benches/rivals/nginx/target/files && cd benches/rivals/nginx/target/files && "
                 f"for n in {' '.join(map(str, sizes))}; do head -c $n /dev/zero > $n; done")
        both = {self.server, self.generator}
        builds = [(host, ours) for host in both] + [
            (self.server, f"cd benches/rivals/hyper && {fastest}"), (self.server, "benches/rivals/h2o/build.sh"),
            (self.server, files), (self.generator, "benches/load/generators.sh"),
            (self.generator, f"sudo docker pull -q {NIGHTHAWK}")]
        with concurrent.futures.ThreadPoolExecutor() as pool:
            list(pool.map(lambda host: on(host, install), both))
            list(pool.map(lambda build: on(*build), builds))

    def start(self, name, arguments="", cpus=1):
        """Starts the server `name` on the first `cpus` CPUs, and waits until it answers with 1 KiB."""
        self.own = cpus
        command = SERVERS[name].format(self.url(name)[8:])
        pid = on(self.server, f"(setsid nohup taskset -c 0-{cpus - 1} {command} {arguments} < /dev/null "
                              f"> /tmp/load-{name}.log 2>&1 & echo $!)")
        size = on(self.server, f"curl -sk --retry 50 --retry-delay 1 --retry-connrefused {self.url(name)}/1024 | wc -c")
        if int(size) != 1024:
            raise SystemExit(f"{name}: a body of {size} bytes")
        self.pids[name] = on(self.server, f"echo {pid.strip()} $(pgrep -P {pid.strip()})").split()

    def stop(self, name):
        pid = self.pids.pop(name)[0]
        on(self.server, f"kill {pid}; while kill -0 {pid} 2> /dev/null; do sleep 0.1; done")

    def url(self, name, scheme="https"):
        return f"{scheme}://{self.address}:{PORT + list(SERVERS).index(name) + 100 * (scheme == 'http')}"

    def netem(self, udp):
        """Gives loopback a round trip of 20 ms, and its UDP datagrams the rule `udp`, or removes both with None."""
        if udp == self.udp:
            return
        rules, add = ["sudo tc qdisc del dev lo root 2> /dev/null || true"], "sudo tc qdisc add dev lo"
        if udp:
            rules += [f"{add} root handle 1: prio bands 2 priomap{' 0' * 16}",
                      f"{add} parent 1:1 netem delay 10ms limit 1000000", f"{add} parent 1:2 netem {udp} limit 1000000",
                      "sudo tc filter add dev lo parent 1: protocol ip u32 match ip protocol 17 0xff flowid 1:2"]
        on(self.server, " && ".join(f"{{ {rule}; }}" for rule in rules))
        self.udp = udp

    def pss(self, name):
        """The proportional set size of each process of the server `name`, in bytes."""
        maps = " ".join(f"/proc/{pid}/smaps_rollup" for pid in self.pids[name])
        return 1024 * int(on(self.server, f"sudo cat {maps} | awk '/^Pss:/ {{ s += $2 }} END {{ print s }}'"))

    def sample(self):
        """The seconds of each CPU of each host in which it was not idle, softirq included, and the UDP counters of
        the server host. Both start at an arbitrary value. The kernel measures the idle time exactly, and gives it in
        steps of 10 ms, so a window of a few responses has no CPU cost. It samples each busy time at the timer tick,
        which sees nothing of a load that a timer paces."""
        def counters(host):
            now, *out = on(host, "date +%s.%N; grep '^cpu[0-9]' /proc/stat; "
                                 "nstat -asz UdpInDatagrams UdpOutDatagrams").splitlines()
            rows = [line.split() for line in out if line[0] != "#"]
            return {name: float(now) - (int(value[3]) + int(value[4])) / 100 if name[:3] == "cpu" else int(value[0])
                    for name, *value in rows}
        server = counters(self.server)
        return time.monotonic(), server, server if self.one else counters(self.generator)

    def window(self, kind, variant, load, read, server=None, cpus=None, counted=None):
        """Runs `load` on `cpus` of the generator, all by default, against `server`, which is the variant by default.
        `read` takes the values from its output. `counted` is a shorter load and its reader, for the counts."""
        server, cpus = server or variant, cpus or self.cpus
        pin = f"taskset -c {','.join(map(str, cpus))} "
        short, reader = counted or (load, read)
        self.loads[kind, variant] = (self.udp, server, cpus, pin + short, reader)
        load = pin + load
        start, before, others = self.sample()
        out = on(self.generator, load)
        end, after, loads = self.sample()
        own = range(self.own) if self.one else range(sum(key.startswith("cpu") for key in after))
        busy = sum(loads[f"cpu{n}"] - others[f"cpu{n}"] for n in cpus)
        window = {"kind": kind, "variant": variant, "server": server, "command": load, **read(out),
                  "server_cpu_s": sum(after[f"cpu{n}"] - before[f"cpu{n}"] for n in own),
                  "server_pss": self.pss(server), "generator_busy": busy / len(cpus) / (end - start),
                  **{key: after[key] - before[key] for key in after if key.startswith("Udp")}}
        window["server_ns"] = window["server_cpu_s"] / self.units(window) * 1e9
        self.windows.append(window)
        numbers = {key: round(value, 3) for key, value in window.items() if isinstance(value, (int, float))}
        print(kind, variant, numbers)
        return window

    @staticmethod
    def units(window):
        """What the costs of a window divide by: its bytes for a bulk transfer, and else its responses."""
        return window.get("responses") or window["bytes"]

    def count(self):
        """Runs each load one more time, and counts the system calls, the copies of libc and their bytes, and the
        allocations of its server, and on one host also of a client that has the last CPU. The probes take time, so
        these windows give no cost."""
        libc, sides = "uprobe:/lib/x86_64-linux-gnu/libc.so.6:", f"cpu < {self.own} || cpu == {self.cpus[-1]}"
        copies = ",".join(f"{libc}__memmove_{isa}_unaligned_erms" for isa in ("avx", "avx512", "evex"))
        memory = ",".join(libc + name for name in ("malloc", "calloc", "realloc", "posix_memalign", "aligned_alloc"))
        script = ("BEGIN { @load = -1; printf(\"ready\\n\"); } self:signal:SIGUSR1 { @load++; printf(\"ready\\n\"); } "
                  f"tracepoint:raw_syscalls:sys_enter /{sides}/ {{ @syscalls[@load, cpu] = count(); }} "
                  f"{copies} /{sides}/ {{ @copies[@load, cpu] = count(); @copied[@load, cpu] = sum(arg2); }} "
                  f"{memory} /{sides}/ {{ @allocations[@load, cpu] = count(); }}")
        loads = [(key, load) for key, load in self.loads.items() if key[0] != "warm-up"]
        # A signal before the first line would end bpftrace, so each step waits for its line.
        ready = "until [ $(grep -c ready /tmp/counts) -gt {} ]; do sleep 0.05; done 2> /dev/null"
        on(self.server, "sudo rm -f /tmp/counts; (setsid nohup sudo bpftrace -B line -o /tmp/counts "
                        f"-e {shlex.quote(script)} < /dev/null > /tmp/bpftrace.log 2>&1 &); {ready.format(0)}")
        windows = []
        try:
            for number, ((kind, variant), (udp, server, cpus, load, read)) in enumerate(loads):
                self.netem(udp)
                on(self.server, f"sudo pkill -USR1 -x bpftrace; {ready.format(number + 1)}")
                windows.append({"kind": "counts", "of": kind, "variant": variant, "server": server,
                                "client": self.one and cpus == self.cpus[-1:], **read(on(self.generator, load))})
        finally:
            # Probes that stay make each later window slower.
            out = on(self.server, "sudo pkill -INT -x bpftrace; while pgrep -x bpftrace > /dev/null; "
                                  "do sleep 0.1; done; cat /tmp/counts")
        for name, number, cpu, value in re.findall(r"@(\w+)\[(-?\d+), (\d+)\]: (\d+)", out):
            window = windows[int(number)]
            side = "server" if int(cpu) < self.own else "client"
            if side == "server" or window["client"]:
                key = f"{side}_{name}"
                window[key] = window.get(key, 0) + int(value) / self.units(window)
        self.windows += windows
        for window in windows:
            numbers = {key: float(f"{value:.3g}") for key, value in window.items() if key[:7] in ("server_", "client_")}
            print("counts of", window["of"], window["variant"], numbers)

    def h2load(self, name, flags, bodies, scheme="https"):
        urls = " ".join(f"{self.url(name, scheme)}/{size}" for size in bodies)
        return f"{TOOLS}/bin/h2load {flags} --groups={self.group} {urls}"

    def nighthawk(self, name, flags, rate, seconds, bodies=(2,), scheme="https", group=None, sessions=0):
        """The command of Nighthawk with `rate` requests in each second, of `bodies`, and one POST after several."""
        version, count = re.search(r"--protocol http(\d)", flags)[1], len(self.cpus)
        extension = "type.googleapis.com/envoy.extensions.transport_sockets"
        tls = {"sni": "server.test", "max_session_keys": sessions, "common_tls_context": {
            "alpn_protocols": [{"1": "http/1.1", "2": "h2", "3": "h3"}[version]], "tls_params": {
                "tls_minimum_protocol_version": "TLSv1_3", "tls_maximum_protocol_version": "TLSv1_3",
                "ecdh_curves": [group or self.group]}}}
        socket = {"name": "envoy.transport_sockets.tls", "typed_config": {
            "@type": f"{extension}.tls.v3.UpstreamTlsContext", **tls}}
        if version == "3":
            socket = {"name": "envoy.transport_sockets.quic", "typed_config": {
                "@type": f"{extension}.quic.v3.QuicUpstreamTransport", "upstream_tls_context": tls}}
        if scheme == "https":
            flags += f" --transport-socket {shlex.quote(json.dumps(socket))}"
        if len(bodies) > 1:
            options = [{"request_method": "GET", "request_headers": [{"header": {"key": ":path", "value": f"/{size}"}}]}
                       for size in bodies]
            options.append({"request_method": "POST", "request_body_size": 1024})
            source = {"name": "nighthawk.in-line-options-list-request-source-plugin", "typed_config": {
                "@type": "type.googleapis.com/nighthawk.request_source.InLineOptionsListRequestSourceConfig",
                "options_list": {"options": options}}}
            flags += f" --request-source-plugin-config {shlex.quote(json.dumps(source))}"
        return (f"sudo docker run --rm --network host --cpuset-cpus {self.cpus[0]}-{self.cpus[-1]} --entrypoint "
                f"nighthawk_client {NIGHTHAWK} --address-family v4 --concurrency {count} --rps {int(rate / count)} "
                f"--duration {seconds} {flags} --output-format json {self.url(name, scheme)}/{bodies[0]} "
                "2> /dev/null || true")


def h2load(out):
    """The values of the summary of h2load, with no failed response."""
    done, *failed = map(int, re.search(r"(\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", out).groups())
    if any(failed):
        raise SystemExit(out)
    seconds, unit = re.search(r"finished in ([\d.]+)(ms|s)", out).groups()
    return {"responses": done, "seconds": float(seconds) / (1000 if unit == "ms" else 1),
            "tls": " ".join(re.findall(r"(?:Application protocol|Cipher|Negotiated Group): (.*)", out))}


def gcannon(out):
    """The values of the report of gcannon, with no failed response."""
    result = json.loads(out)
    if result["status"]["2xx"] != result["responses"] or any(result["errors"].values()):
        raise SystemExit(out)
    return {"responses": result["responses"], "seconds": result["elapsed_sec"], "tls": ""}


def nighthawk(out):
    """The percentiles of a window at a fixed rate, from the scheduled start of each request."""
    result = next(r for r in json.loads(out)["results"] if r["name"] == "global")
    counters = {c["name"]: int(c["value"]) for c in result["counters"]}
    statistic = {s["id"]: s for s in result["statistics"]}
    latency = statistic["benchmark_http_client.request_to_response"]["percentiles"]
    at = {f"p{p}": next(float(e["duration"][:-1]) * 1e3 for e in latency if e["percentile"] >= p / 100)
          for p in (50, 99, 99.9)}
    failures = ("http_4xx", "http_5xx", "stream_resets", "pool_connection_failure")
    blocked = int(statistic.get("sequencer.blocking", {"count": 0})["count"])
    return {"responses": counters["benchmark.http_2xx"], "seconds": float(result["execution_duration"][:-1]), **at,
            "failed": sum(counters.get(f"benchmark.{name}", 0) for name in failures),
            "not_started": counters.get("benchmark.pool_overflow", 0) + blocked,
            **{name: counters.get(f"ssl.{name}", 0) for name in ("handshake", "session_reused")},
            "tls": ",".join(name for name in counters if name.startswith(("ssl.curves.", "ssl.ciphers.")))}


def timed(load, size, reader=lambda out: json.loads(out.splitlines()[0])):
    """The command and the reader of `load`, which transfers `size` bytes: its duration, and its own CPU time.
    `reader` takes the output of the load itself, by default of our client."""
    def read(out):
        real, *cpu = map(float, out.split()[-3:])
        return {"tls": reader(out)["tls"], "responses": 0, "bytes": size, "seconds": real,
                "client_ns": sum(cpu) / size * 1e9, "gbit_s": size * 8 / real / 1e9, "seconds_gib": real * GIB / size}
    # Six digits, because bash 5.3 rounds 0.9996 s to three digits as `0.:00`.
    return f"bash -c {shlex.quote(f'TIMEFORMAT=\"%6R %6U %6S\"; time {load}')} 2>&1", read


def ratio(rival, ours):
    """R, above 1 when ours is better, of two costs with one value for each round, and its 95% interval."""
    logs = [math.log(r / o) for r, o in zip(rival, ours)]
    mean = statistics.fmean(logs)
    half = T_975 * statistics.stdev(logs) / math.sqrt(ROUNDS) if len(logs) == ROUNDS else math.nan
    return "{:.2f} [{:.2f}, {:.2f}]".format(*map(math.exp, (mean, mean - half, mean + half)))


def report(windows, kind, cost, scale=1.0, ours="rsnetwork"):
    """The median cost of each variant in the windows of `kind`, and R of ours against it."""
    costs = {}
    for window in windows:
        if window["kind"] == kind and cost in window:
            costs.setdefault(window["variant"], []).append(window[cost] * scale)
    lines = [f"{kind:24} {cost:11} {name:16} {statistics.median(values):12.3f}   R {ratio(values, costs[ours])}"
             for name, values in costs.items() if ours in costs]
    print("\n".join(lines))
    return lines


def kinds(windows):
    return dict.fromkeys(window["kind"] for window in windows)


def loops(pair, rounds, seconds, loop):
    """The closed loop of a cell against each server, and then its fixed rates."""
    count = len(pair.cpus)
    threads = f"-t {count} -c {max(count, loop.connections)}"
    for name in loop.servers:
        pair.start(name)
    if "echo" in loop.load:
        on(pair.generator, f"head -c {loop.bodies[0]} /dev/zero > {TOOLS}/echo")

    def closed(kind, name, seconds):
        load, read = pair.h2load(name, f"{threads} -D{seconds} {loop.load}", loop.bodies, loop.scheme), h2load
        if loop.load == "gcannon":
            raw = ",".join(f"{TOOLS}/{request}.raw" for request in ("get", "post", "chunked"))
            load = f"{TOOLS}/bin/gcannon {pair.url(name, 'http')} --raw {raw} {threads} -d {seconds}s -p 1 --json"
            read = gcannon
        return pair.window(kind, name, load, read)

    def fixed(rate, name):
        kind = f"{rate}/s"
        if rate in ("own", "lowest"):
            kind, rate = f"70% of {rate}", 0.7 * (saturation[name] if rate == "own" else min(saturation.values()))
        load = pair.nighthawk(name, f"{loop.fixed} --open-loop", rate, seconds, loop.bodies, loop.scheme)
        window = pair.window(kind, name, load, nighthawk)
        window["offered"] = int(rate / count) * count
        window["short"] = window["failed"] > 0 or window["responses"] < 0.99 * window["offered"] * window["seconds"]

    warm = min(2, seconds)
    saturation = {name: closed("warm-up", name, warm)["responses"] / warm for name in loop.servers}
    for turn in range(rounds):
        for name in turned(loop.servers, turn):
            closed("saturation", name, seconds)
            for rate in loop.rates:
                fixed(rate, name)
    lines = report(pair.windows, "saturation", "server_ns")
    for kind in kinds(w for w in pair.windows if "short" in w):
        whole = [w for w in pair.windows if w["kind"] == kind and not any(
            v["short"] for v in pair.windows if v["kind"] == kind and v["server"] == w["server"])]
        kept = {w["server"] for w in whole}
        lines += [f"{kind}: short windows of {name}" for name in loop.servers if name not in kept]
        for cost in ("p50", "p99", "p99.9", "server_ns"):
            lines += report(whole, kind, cost)
    return lines


def handshakes(pair, rounds, seconds):
    """Connections of one request each, with full and with resumed handshakes (`psk_dhe_ke`), of each group."""
    for name in FOUR:
        pair.start(name, "65536" if name == "rsnetwork" else "")
    flags = "--protocol http1 --connections 8 --max-requests-per-connection 1"
    for turn in range(rounds):
        for name in turned(FOUR, turn):
            for group in GROUPS:
                # libh2o gives no session tickets.
                for kind, sessions in (("full", 0), ("resumed", 1000))[:1 if name == "h2o" else 2]:
                    load = pair.nighthawk(name, flags, 1_000_000, seconds, group=group, sessions=sessions)
                    pair.window(f"{group} {kind}", name, load, nighthawk)
    return [line for kind in kinds(pair.windows) for line in report(pair.windows, kind, "server_ns")]


def http3_bulk(pair, rounds, seconds):
    """One download of 4 GiB over one connection, and over loopback also the 32 MiB transfer of NET-H3-1."""
    for name in TWO:
        pair.start(name)
    client = pair.cpus[-1:]

    def peer(name, parts, size):
        load = pair.h2load(name, f"--h3 -n{parts}", (size,))
        return timed(load, parts * size, h2load)

    def own(size):
        return timed(f"{CLIENT} {pair.url('rsnetwork')[8:]} tests/tls /{size} version=3", size)

    for turn in range(rounds):
        for name in turned(TWO, turn):
            pair.window("bulk h2load", name, *peer(name, 4, GIB), cpus=client, counted=peer(name, 1, PART))
        pair.window("bulk rsnetwork", "rsnetwork", *own(4 * GIB), cpus=client, counted=own(PART))
    lines = []
    for kind in ("bulk h2load", "bulk rsnetwork"):
        for cost in ("server_ns", "client_ns", "seconds_gib"):
            lines += report(pair.windows, kind, cost)
    if pair.one:
        load = f"taskset -c {client[0]} {CLIENT} {pair.url('rsnetwork')[8:]} tests/tls /{32 << 20} version=3"
        out = on(pair.generator, "hyperfine -N --style none --warmup 5 --runs 100 --export-json /dev/stdout "
                                 f"{shlex.quote(load)}")
        lines.append("32 MiB transfer: mean {mean:.4f} s, sigma {stddev:.4f} s".format(**json.loads(out)["results"][0]))
        print(lines[-1])
    return lines


def client_bulk(pair, rounds, seconds):
    """512 transfers of 8 MiB, 32 at a time, with our client and with h2load, against our server on four CPUs. h2load
    drops the bytes of a GET, and our client reads them in place, or copies them into a buffer of its caller."""
    pair.start("rsnetwork", cpus=4)
    on(pair.generator, f"head -c {PART} /dev/zero > {TOOLS}/part")
    ours = {"GET": {"rsnetwork": "", "rsnetwork into": f"into={PART}"}, "PUT": {"rsnetwork": f"put={PART}"}}
    theirs = {"GET": "", "PUT": f"-H ':method: PUT' -d {TOOLS}/part"}

    def load(version, method, client, count):
        streams = ("--h1 -c32", "-c1 -m32")[version - 1]
        if client == "h2load":
            command = pair.h2load("rsnetwork", f"-n{count} {streams} {theirs[method]}", (PART,))
            return timed(command, PART * count, h2load)
        return timed(f"{CLIENT} {pair.url('rsnetwork')[8:]} tests/tls /{PART} version={version} requests={count} "
                     f"streams=32 {ours[method][client]}", PART * count)

    for turn in range(rounds):
        for version in (1, 2):
            for method in ours:
                for client in turned((*ours[method], "h2load"), turn):
                    pair.window(f"HTTP/{version} {method}", client, *load(version, method, client, 512), "rsnetwork",
                                pair.cpus[-1:], load(version, method, client, 32))
    return [line for kind in kinds(pair.windows) for cost in ("client_ns", "seconds_gib")
            for line in report(pair.windows, kind, cost)]


def floors(pair, rounds, seconds, cases):
    """Our client against each server, with no disturbance (the floor) and with one."""
    for name in TWO:
        pair.start(name)
    for turn in range(rounds):
        for kind, (udp, path, options, *variants) in cases.items():
            pair.netem(udp)
            for name in TWO:
                for variant, own in turned(tuple(zip(("floor", "case"), variants)), turn):
                    load = f"{CLIENT} {pair.url(name)[8:]} tests/tls /{path} seconds={seconds} {options} {own}"
                    pair.window(f"{name} {kind}", variant, load, json.loads, name, pair.cpus[-1:])
    costs = ("p50", "p99", "p99.9", "gap_ms", "recovery_ms")
    return [line for kind in kinds(pair.windows) for cost in costs
            for line in report(pair.windows, kind, cost, ours="case")]


def idle_memory(pair, rounds, seconds):
    """The memory of 5,000 connections that open in 5 s, each idle between its first and its second request, which
    comes `seconds` after the last connection."""
    cases = {"--h1": FOUR, "--alpn-list=h2": FOUR, "--h3": TWO}

    def held(name):
        kernel = on(pair.server, "awk '/^(TCP|UDP):/ { print $NF }' /proc/net/sockstat").split()
        charged = on(pair.server, f"curl -sk {pair.url(name)}/charged") if name == "rsnetwork" else 0
        return {"pss": pair.pss(name), "kernel": 4096 * sum(map(int, kernel)), "charged": int(charged)}

    for turn in range(rounds):
        for flag, names in cases.items():
            for name in turned(names, turn):
                pair.start(name)
                url = f"{pair.url(name)}/1024"
                h2load(on(pair.generator, pair.h2load(name, f"{flag} -c100 -n2000", (1024,))))
                time.sleep(1)
                before = held(name)
                script = f"printf '0\\t{url}\\n{(5 + seconds) * 1000}\\t{url}\\n' > /tmp/idle.tsv"
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    load = pair.h2load(name, f"{flag} -t{len(pair.cpus)} -c{IDLE} -r{IDLE // 5} "
                                             "--timing-script-file=/tmp/idle.tsv", ())
                    run = pool.submit(on, pair.generator, f"{script}; {load}")
                    time.sleep(5 + seconds / 2)
                    after = held(name)
                    done = h2load(run.result())
                pair.stop(name)
                if done["responses"] != 2 * IDLE:
                    raise SystemExit(f"{name}: {done}")
                window = {"kind": f"idle {flag}", "variant": name, "connections": IDLE, **done,
                          **{key: (after[key] - before[key]) / IDLE for key in after}}
                pair.windows.append(window)
                print(window)
    lines = []
    for flag in cases:
        lines += report(pair.windows, f"idle {flag}", "pss")
        charged = [w["charged"] for w in pair.windows if w["kind"] == f"idle {flag}" and w["variant"] == "rsnetwork"]
        lines.append(f"idle {flag}: rsnetwork charges {statistics.median(charged):.0f}")
        print(lines[-1])
    return lines


def main():
    cells = {**{name: functools.partial(loops, loop=loop) for name, loop in LOOPS.items()},
             **{name: functools.partial(floors, cases=cases) for name, cases in FLOORS.items()},
             "handshakes": handshakes, "client-bulk": client_bulk, "http3-bulk": http3_bulk, "idle-memory": idle_memory}
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cell", choices=cells)
    parser.add_argument("server")
    parser.add_argument("generator")
    parser.add_argument("--rounds", type=int, default=ROUNDS, help="6 give intervals; fewer are a dry run")
    parser.add_argument("--seconds", type=int, default=5, help="the length of a window")
    parser.add_argument("--group", choices=GROUPS, default=GROUPS[0], help="the key exchange of the generators")
    args = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    if args.cell in FLOORS and args.server != args.generator:
        raise SystemExit("this cell runs on one host")
    pair = Pair(args.server, args.generator, args.group)
    pair.setup()
    facts = f"uname -rv; lscpu | grep -m1 'Model name'; nproc; nginx -v 2>&1; {TOOLS}/bin/h2load --version || true"
    revision = subprocess.check_output(["git", "describe", "--always", "--dirty", "--abbrev=40"], cwd=ROOT, text=True)
    record = {"cell": args.cell, "revision": revision.strip(), "one_host": pair.one, "rounds": args.rounds,
              "hosts": {host: on(host, facts).splitlines() for host in (args.server, args.generator)},
              "windows": pair.windows}
    try:
        lines = cells[args.cell](pair, args.rounds, args.seconds)
        busy = max((window["generator_busy"] for window in pair.windows if "generator_busy" in window), default=0)
        lines.append(f"the generator was at most {busy:.0%} busy")
        print(lines[-1])
        record["report"] = lines
        if pair.loads:
            pair.count()
    finally:
        pair.netem(None)
        for name in list(pair.pids):
            pair.stop(name)
        path = ROOT / "target" / "load" / f"{args.cell}-{time.strftime('%Y%m%dT%H%M%S')}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(record, indent=1))
        print(path)
        for host in {args.server, args.generator}:
            on(host, "sudo ip link set lo mtu 65536")


if __name__ == "__main__":
    main()
