"""Run one cell of the load suite against the rivals, and write its record to `target/load/`.

    python3 -I benches/load/run.py CELL SERVER GENERATOR [--rounds N] [--seconds S]

SERVER and GENERATOR are SSH destinations with Ubuntu 26.04 on x86_64, `sudo` with no password, and this
checkout in `~/rsnetwork`. One destination two times puts both ends on one host, on loopback and on
separate CPUs. `docs/content/benchmarks.md` gives the cells and the rule of the comparison.
"""

import argparse
import concurrent.futures
import json
import math
import re
import shlex
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Each server has one CPU, and a port of its own from this one on.
SERVERS = {
    "rsnetwork": "target/release/examples/load server {} tests/tls",
    "rsnetwork-tokio": "target/release/examples/h2_interop server {} tests/tls",
    "hyper": "benches/rivals/hyper/target/release/rsnetwork-rival-hyper {} tests/tls",
    "h2o": "benches/rivals/h2o/target/rsnetwork-rival-h2o {} tests/tls",
    "nginx": "benches/rivals/nginx/run.sh {} tests/tls",
}
PORT = 8443
PACKAGES = ("build-essential clang cmake curl docker.io hyperfine libc-ares-dev libev-dev libssl-dev nginx "
            "pkg-config xz-utils zlib1g-dev")
CLIENT = "target/release/examples/load client"
H2LOAD = "benches/load/target/bin/h2load"
NIGHTHAWK = "envoyproxy/nighthawk-dev@sha256:49354226f58b00d5a4c7b3fe8eef63dc9f725fa48ce3686b31043f88f0802dad"
GROUP = "X25519MLKEM768"
TLS = {"name": "envoy.transport_sockets.tls", "typed_config": {
    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext", "sni": "server.test",
    "common_tls_context": {"alpn_protocols": ["h2"], "tls_params": {
        "tls_minimum_protocol_version": "TLSv1_3", "tls_maximum_protocol_version": "TLSv1_3", "ecdh_curves": [GROUP]}}}}
ROUNDS = 6
T_975 = 2.5706  # two-sided 95%, five degrees of freedom
IDLE = 5_000
GIB = 1 << 30


def on(host, command):
    """The output of `command` in the checkout on `host`."""
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/rsn-load-%C", "-o",
           "ControlPersist=60", host, f"cd rsnetwork && export PATH=$HOME/.cargo/bin:$PATH && {command}"]
    done = subprocess.run(ssh, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{host}: {command}\nexit {done.returncode}\n{done.stdout[-3000:]}{done.stderr[-3000:]}")
    return done.stdout


class Pair:
    """The two hosts, the servers that run, and each window of the record."""

    def __init__(self, server, generator):
        self.server, self.generator, self.one = server, generator, server == generator
        self.pids, self.windows = {}, []
        count = int(on(generator, "nproc"))
        # On one host, CPU 0 is of the server, and CPU 1 stays free.
        self.cpus = list(range(2 if self.one else 0, count))
        route = "ip -4 -o addr show scope global | awk '!/tailscale|docker/ { split($4, a, \"/\"); print a[1]; exit }'"
        self.address = "127.0.0.1" if self.one else on(server, route).strip()

    def setup(self):
        fastest = ("CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 "
                   "cargo build --quiet --release --locked")
        ours = f"{fastest} -p rsnetwork-rsasync --example load -p rsnetwork-tokio --example h2_interop"
        # Loopback gets the MTU of Ethernet: else a server that probes the path sends packets of 16 KiB.
        install = (f"sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y {PACKAGES} "
                   "> /dev/null && sudo systemctl stop nginx && sudo ip link set lo mtu 1500 && "
                   "sudo sysctl -qw net.core.rmem_max=16777216 net.core.wmem_max=16777216 net.core.somaxconn=16384")
        both = {self.server, self.generator}
        builds = [(host, ours) for host in both] + [
            (self.server, f"cd benches/rivals/hyper && {fastest}"), (self.server, "benches/rivals/h2o/build.sh"),
            (self.generator, "benches/load/h2load.sh"), (self.generator, f"sudo docker pull -q {NIGHTHAWK}")]
        with concurrent.futures.ThreadPoolExecutor() as pool:
            list(pool.map(lambda host: on(host, install), both))
            list(pool.map(lambda build: on(*build), builds))

    def start(self, name):
        """Starts the server `name`, and waits until it answers with 1 KiB."""
        port = PORT + list(SERVERS).index(name)
        command = SERVERS[name].format(f"{self.address}:{port}")
        pid = on(self.server, f"ulimit -n 65536; (setsid nohup taskset -c 0 {command} < /dev/null "
                              f"> /tmp/load-{name}.log 2>&1 & echo $!)")
        size = on(self.server, f"curl -sk --retry 50 --retry-delay 1 --retry-connrefused {self.url(name)}/1k | wc -c")
        if int(size) != 1024:
            raise SystemExit(f"{name}: a body of {size} bytes")
        self.pids[name] = on(self.server, f"echo {pid.strip()} $(pgrep -P {pid.strip()})").split()

    def stop(self, name):
        pid = self.pids.pop(name)[0]
        on(self.server, f"kill {pid}; while kill -0 {pid} 2> /dev/null; do sleep 0.1; done")

    def url(self, name):
        return f"https://{self.address}:{PORT + list(SERVERS).index(name)}"

    def sample(self):
        """The busy seconds of each CPU of each host, softirq included, and the UDP counters of the server host."""
        def busy(host):
            out = on(host, "grep ^cpu /proc/stat; nstat -asz UdpInDatagrams UdpOutDatagrams")
            rows = [line.split() for line in out.splitlines() if line and line[0] != "#"]
            return {name: (sum(map(int, value[:8])) - int(value[3]) - int(value[4])) / 100
                    if name.startswith("cpu") else int(value[0]) for name, *value in rows}
        server = busy(self.server)
        return time.monotonic(), server, server if self.one else busy(self.generator)

    def window(self, kind, name, load, read):
        """Runs `load` on the generator against the server `name`. `read` takes the values from its output."""
        start, before, others = self.sample()
        out = on(self.generator, load)
        end, after, loads = self.sample()
        cpu, busy = "cpu0" if self.one else "cpu", sum(loads[f"cpu{n}"] - others[f"cpu{n}"] for n in self.cpus)
        window = {"kind": kind, "server": name, "command": load, **read(out),
                  "server_cpu_s": after[cpu] - before[cpu], "generator_busy": busy / len(self.cpus) / (end - start),
                  **{key: after[key] - before[key] for key in after if key.startswith("Udp")}}
        for units in ("responses", "bytes"):
            if units in window:
                window["server_ns"] = window["server_cpu_s"] / window[units] * 1e9
        self.windows.append(window)
        numbers = {key: round(value, 3) for key, value in window.items() if isinstance(value, (int, float))}
        print(kind, name, numbers, flush=True)
        return window

    def pinned(self, command, count=None):
        return f"taskset -c {','.join(map(str, self.cpus[:count]))} {command}"


def h2load(out):
    """The values of the summary of h2load, with no failed response."""
    done, *failed = map(int, re.search(r"(\d+) succeeded, (\d+) failed, (\d+) errored, (\d+) timeout", out).groups())
    tls = [re.search(rf"{line}: (.*)", out)[1] for line in ("Application protocol", "Cipher", "Negotiated Group")]
    if any(failed) or GROUP not in tls[2]:
        raise SystemExit(out)
    seconds, unit = re.search(r"finished in ([\d.]+)(ms|s)", out).groups()
    return {"responses": done, "seconds": float(seconds) / (1000 if unit == "ms" else 1), "tls": " ".join(tls)}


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
            "tls": ",".join(name for name in counters if name.startswith(("ssl.curves.", "ssl.ciphers.")))}


def ratio(rival, ours):
    """R, above 1 when ours is better, of two costs with one value for each round, and its 95% interval."""
    logs = [math.log(r / o) for r, o in zip(rival, ours)]
    mean = statistics.fmean(logs)
    half = T_975 * statistics.stdev(logs) / math.sqrt(ROUNDS) if len(logs) == ROUNDS else math.nan
    return "{:.2f} [{:.2f}, {:.2f}]".format(*map(math.exp, (mean, mean - half, mean + half)))


def report(windows, kind, cost, scale=1.0, ours="rsnetwork"):
    """The median cost of each server in the windows of `kind`, and R of ours against it."""
    costs = {}
    for window in windows:
        if window["kind"] == kind:
            costs.setdefault(window["server"], []).append(window[cost] * scale)
    lines = [f"{kind:16} {cost:10} {name:16} {statistics.median(values):12.3f}   R {ratio(values, costs[ours])}"
             for name, values in costs.items() if ours in costs]
    print("\n".join(lines))
    return lines


def http2_small(pair, rounds, seconds):
    """1 KiB responses to 100 streams of each connection: at saturation, and at fixed rates."""
    names, count = list(SERVERS), len(pair.cpus)
    for name in names:
        pair.start(name)

    def closed(kind, name, seconds):
        return pair.window(kind, name, pair.pinned(
            f"{H2LOAD} -t{count} -c{count} -m100 -D{seconds} --groups={GROUP} {pair.url(name)}/1k"), h2load)

    def fixed(kind, name, rate):
        load = (f"sudo docker run --rm --network host --cpuset-cpus {pair.cpus[0]}-{pair.cpus[-1]} --entrypoint "
                f"nighthawk_client {NIGHTHAWK} --address-family v4 --protocol http2 --open-loop --concurrency {count} "
                f"--rps {int(rate / count)} --duration {seconds} --max-active-requests 100 --max-concurrent-streams 100 "
                f"--transport-socket {shlex.quote(json.dumps(TLS))} --output-format json {pair.url(name)}/1k "
                "2> /dev/null || true")
        window = pair.window(kind, name, load, nighthawk)
        window["offered"] = int(rate / count) * count
        window["short"] = window["failed"] > 0 or window["responses"] < 0.99 * window["offered"] * window["seconds"]

    rates = {name: closed("warm-up", name, 2)["responses"] / 2 for name in names}
    for turn in range(rounds):
        for name in names[turn % len(names):] + names[:turn % len(names)]:
            closed("saturation", name, seconds)
            fixed("70% of own", name, 0.7 * rates[name])
            fixed("70% of lowest", name, 0.7 * min(rates.values()))
    lines = report(pair.windows, "saturation", "server_ns")
    for kind in ("70% of own", "70% of lowest"):
        whole = [w for w in pair.windows if w["kind"] == kind and not any(
            v["short"] for v in pair.windows if v["kind"] == kind and v["server"] == w["server"])]
        lines += [f"{kind}: short windows of {name}" for name in names if name not in {w["server"] for w in whole}]
        for cost in ("p50", "p99", "p99.9", "server_ns"):
            lines += report(whole, kind, cost)
    return lines


def http3_bulk(pair, rounds, seconds):
    """One download of 4 GiB over one connection, and over loopback also the 32 MiB transfer of NET-H3-1."""
    names = ["rsnetwork", "nginx"]
    for name in names:
        pair.start(name)
    on(pair.server, f"head -c {GIB} /dev/zero > benches/rivals/nginx/target/files/{GIB >> 10}k")

    def times(out):
        real, *cpu = map(float, out.split()[-3:])
        return {"bytes": 4 * GIB, "seconds": real, "client_ns": sum(cpu) / (4 * GIB) * 1e9}

    for turn in range(rounds):
        for name in names[turn % 2:] + names[:turn % 2]:
            loads = {"h2load": f"{H2LOAD} --h3 -n4 --groups={GROUP} {pair.url(name)}/{GIB >> 10}k"}
            if name == "rsnetwork":
                loads["rsnetwork"] = f"{CLIENT} {pair.url(name)[8:]} tests/tls /{4 * GIB >> 10}k"
            for client, load in loads.items():
                timed = f"bash -c {shlex.quote(f'TIMEFORMAT=\"%R %U %S\"; time {load}')} 2>&1"
                read = times if client == "rsnetwork" else lambda out: {"tls": h2load(out)["tls"], **times(out)}
                window = pair.window(f"bulk {client}", name, pair.pinned(timed, 1), read)
                window["gbit_s"] = window["bytes"] * 8 / window["seconds"] / 1e9
                window["seconds_gib"] = window["seconds"] / 4
    lines = []
    for kind in ("bulk h2load", "bulk rsnetwork"):
        for cost in ("server_ns", "client_ns", "seconds_gib"):
            lines += report(pair.windows, kind, cost)
    if pair.one:
        load = shlex.quote(pair.pinned(f"{CLIENT} {pair.url('rsnetwork')[8:]} tests/tls /32768k", 1))
        out = on(pair.generator, f"hyperfine -N --style none --warmup 5 --runs 100 --export-json /dev/stdout {load}")
        lines.append("32 MiB transfer: mean {mean:.4f} s, sigma {stddev:.4f} s".format(**json.loads(out)["results"][0]))
        print(lines[-1])
    return lines


def idle_memory(pair, rounds, seconds):
    """The memory of 5,000 connections that open in 5 s, each idle between its first and its second request."""
    cases = {"--h1": ["rsnetwork", "h2o", "nginx"], "--alpn-list=h2": ["rsnetwork", "hyper", "h2o", "nginx"],
             "--h3": ["rsnetwork", "nginx"]}

    def held(name):
        maps = " ".join(f"/proc/{pid}/smaps_rollup" for pid in pair.pids[name])
        pss = on(pair.server, f"sudo cat {maps} | awk '/^Pss:/ {{ s += $2 }} END {{ print s * 1024 }}'")
        kernel = on(pair.server, "awk '/^(TCP|UDP):/ { print $NF }' /proc/net/sockstat").split()
        charged = on(pair.server, f"curl -sk {pair.url(name)}/charged") if name == "rsnetwork" else 0
        return {"pss": float(pss), "kernel": 4096 * sum(map(int, kernel)), "charged": int(charged)}

    for turn in range(rounds):
        for flag, names in cases.items():
            for name in names[turn % len(names):] + names[:turn % len(names)]:
                pair.start(name)
                url = f"{pair.url(name)}/1k"
                load = f"ulimit -n 65536; {H2LOAD} {flag} --groups={GROUP}"
                h2load(on(pair.generator, f"{load} -c100 -n2000 {url}"))
                time.sleep(1)
                before = held(name)
                script = f"printf '0\\t{url}\\n{seconds * 1000}\\t{url}\\n' > /tmp/idle.tsv"
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    run = pool.submit(on, pair.generator, f"{script}; {load} -t{len(pair.cpus)} -c{IDLE} "
                                                          f"-r{IDLE // 5} --timing-script-file=/tmp/idle.tsv")
                    time.sleep(seconds * 0.7)
                    after = held(name)
                    done = h2load(run.result())
                pair.stop(name)
                if done["responses"] != 2 * IDLE:
                    raise SystemExit(f"{name}: {done}")
                window = {"kind": f"idle {flag}", "server": name, "connections": IDLE, **done,
                          **{key: (after[key] - before[key]) / IDLE for key in after}}
                pair.windows.append(window)
                print(window, flush=True)
    lines = []
    for flag in cases:
        lines += report(pair.windows, f"idle {flag}", "pss")
        charged = [w["charged"] for w in pair.windows if w["kind"] == f"idle {flag}" and w["server"] == "rsnetwork"]
        lines.append(f"idle {flag}: rsnetwork charges {statistics.median(charged):.0f}")
        print(lines[-1])
    return lines


def main():
    cells = {"http2-small": (http2_small, 5), "http3-bulk": (http3_bulk, 0), "idle-memory": (idle_memory, 10)}
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("cell", choices=cells)
    parser.add_argument("server")
    parser.add_argument("generator")
    parser.add_argument("--rounds", type=int, default=ROUNDS, help="6 give intervals; fewer are a dry run")
    parser.add_argument("--seconds", type=int, help="the length of a window")
    args = parser.parse_args()
    cell, seconds = cells[args.cell]
    pair = Pair(args.server, args.generator)
    pair.setup()
    facts = "uname -rv; lscpu | grep -m1 'Model name'; nproc; nginx -v 2>&1; " + f"{H2LOAD} --version || true"
    revision = subprocess.check_output(["git", "describe", "--always", "--dirty", "--abbrev=40"], cwd=ROOT, text=True)
    record = {"cell": args.cell, "revision": revision.strip(), "one_host": pair.one, "rounds": args.rounds,
              "hosts": {host: on(host, facts).splitlines() for host in (args.server, args.generator)},
              "windows": pair.windows}
    try:
        record["report"] = cell(pair, args.rounds, args.seconds or seconds)
    finally:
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
