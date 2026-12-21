#!/usr/bin/env bash
# The HTTP/2 probes of N211 and N234: HTTPS HTTP/2 responses of 1 KiB, on a pair of hosts. Node 1
# runs each server of PROBE_SERVERS in turn, on CPUs 0 and 1 (`taskset`), with one worker for each:
#
# - `tokio`: the interop endpoint on the Tokio binding (`h2_interop server`, route `/1k`).
# - `rsasync`: the interop endpoint on the local workers of the rsasync binding, one listener on
#   each worker (`ALPN=h2 WORKERS=2 h1_interop_rsasync server local`, route `/1k`).
# - `hyper`: hyper with h2 and tokio-rustls in its fastest configuration (`benches/rivals/hyper`).
#
# The rsnetwork servers build with frame pointers and line tables for the profile. Node 2 runs
# Nighthawk, the load generator of Envoy, at the digest below: open loop at a fixed rate, one
# connection of at most 100 streams for each of its event loops, TLS 1.3 to `server.test` with ALPN
# `h2`. The traffic uses the private addresses of the pair. The security group of the pair must let
# node 2 reach TCP port 8443 of node 1.
#
# Run it from the checkout as the local recipe of an ephemeral pair target:
#
#   DEV_MACHINE_AWS_PLACEMENT_GROUP=dev-machines-Placement-0IP54JA2PNQH DEV_MACHINE_MAX_LEASE_MINUTES=150 \
#     ~/dev-machines/dev-machine run rsnetwork aws-pair-x64 --ephemeral --execute --local \
#     bash rsnetwork-tokio/tests/h2/probe.sh
#
# The steps for each server:
#
# 1. Each offered rate of PROBE_RATES with X25519 and 15 connections, until a window achieves less
#    than 99% of its offered rate or a response fails. The saturation is the highest achieved rate.
# 2. Five windows at 70% of the saturation with X25519, with 15 and then with 60 connections.
# 3. One window at that rate with X25519MLKEM768 and 15 connections.
# 4. One window at that rate with X25519 and 15 connections that counts the events of the server
#    with `perf stat` for 10 seconds. It counts the send and receive system calls, the calls of
#    `io_uring_enter` and the requests that they submit, the futex calls, and the context switches
#    (N235). It estimates responses from the achieved rate and the elapsed time that perf reports.
# 5. One window at the saturation with 60 connections: its server CPUs show the CPUs that stay idle.
# 6. For an rsnetwork server, an inclusive profile at 70% with 15 connections: `perf record` of
#    20 s with call graphs, and the functions above 3% with their children, with no inlined frame
#    and no frame of the runtime that only wraps the next one.
#
# With `PROBE_COST=1`, the probe gives the cost record of N239 instead: each server runs at the
# fixed rate `PROBE_RATE_<server>` (for example `PROBE_RATE_tokio=154680`), with no saturation
# search. It runs one window, the counted window, and a profile of 20 s with no call graph, whose
# lines `SELF` give the share of the samples of each library and symbol of the server process, also
# for hyper. `cost.py` beside this script sums them into the components of a cost record. The lines
# `DETAIL` give the same profile with the sample count of each symbol and no lower limit. With
# `PROBE_BASE=<revision>`, node 1 also builds that revision from a Git archive in a directory and a
# target directory of its own, and the servers `base_tokio` and `base_rsasync` of `PROBE_SERVERS`
# run it at the rate of their binding. A target with one node runs the server and the generator on that node:
# `PROBE_CPUS` (default `0,1`) gives the CPUs of the server, and its rsasync workers, and
# `PROBE_GENERATOR_CPUS` the CPUs of Nighthawk. `PROBE_CONNECTIONS` (default 15) gives the
# connections of the cost windows.
#
# Each window is 30 s. It prints one line: the offered and the achieved rate, p50, p99, and
# p99.9 of Nighthawk, its overflows, the requests that its sequencer blocked, the CPUs that the
# server process used, and the CPU use of the generator host. The two CPU counts cover about 10 s
# of steady load, after 8 s of warm-up. The server count divides by the uptime of its host over the
# same interval. A window with a failed response also prints `COUNTERS`, each
# counter of Nighthawk, then the increments of the TCP counters of the server host in the window,
# and the last errors of the server. A window that gives no result prints `FAILED`, the error of
# Nighthawk, whether the server runs, and the end of the server log, and the probe goes on.
set -euo pipefail

target="${PROBE_TARGET:-aws-pair-x64}"
port=8443
servers="${PROBE_SERVERS:-tokio rsasync hyper}"
cost="${PROBE_COST:-}"
cpus="${PROBE_CPUS:-0,1}"
workers="$(tr ',' '\n' <<<"$cpus" | wc -l | tr -d ' ')"
connections_cost="${PROBE_CONNECTIONS:-15}"
pin="${PROBE_GENERATOR_CPUS:+--cpuset-cpus $PROBE_GENERATOR_CPUS}"
rates="${PROBE_RATES:-20000 40000 60000 80000 100000 130000 160000 200000 240000 280000 320000 360000}"
# The events of the counted window of N235: the sends and the receives of each I/O path, the
# submissions of io_uring, the futex calls of the locks, and the context switches.
events=duration_time,syscalls:sys_enter_sendto,syscalls:sys_enter_sendmsg,syscalls:sys_enter_writev,syscalls:sys_enter_write,syscalls:sys_enter_recvfrom,syscalls:sys_enter_read,syscalls:sys_enter_io_uring_enter,io_uring:io_uring_submit_req,syscalls:sys_enter_futex,context-switches
image=envoyproxy/nighthawk-dev@sha256:49354226f58b00d5a4c7b3fe8eef63dc9f725fa48ce3686b31043f88f0802dad

hosts="$(~/dev-machines/dev-machine nodes rsnetwork "$target" --live | sed -n 's/^[0-9][0-9]*=//p')"
server="$(sed -n 1p <<<"$hosts")"
client="$(sed -n 2p <<<"$hosts")"
# A target with one node runs the generator beside the server.
client="${client:-$server}"
[ -n "$server" ] || { echo "the target has no live node" >&2; exit 1; }
# Runs the command `$2` on host `$1`. A command over SSH has no login shell, so it gets the path of
# the toolchain here.
on() {
	# The command expands here, on purpose: it carries the values of this script.
	# shellcheck disable=SC2029
	~/dev-machines/ssh-bin/ssh "ubuntu@$1" "PATH=\$HOME/.cargo/bin:\$PATH; $2"
}

echo "== hosts"
echo "revision: $(git rev-parse HEAD)$(git diff --quiet HEAD || echo ' (with local changes)')"
for host in "$server" "$client"; do on "$host" 'uname -rv; nproc; lscpu | grep -m1 "Model name"'; done
on "$server" 'lscpu -e=CPU,CORE,SOCKET | head -3'
address="$(on "$server" "ip -4 -o addr show scope global | awk '!/tailscale/ { split(\$4, a, \"/\"); print a[1]; exit }'")"
echo "server address: $address"

echo "== setup"
on "$client" "sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y docker.io > /dev/null && sudo docker pull -q $image && sudo docker --version"
for group in X25519 X25519MLKEM768; do
	tls="{\"name\":\"envoy.transport_sockets.tls\",\"typed_config\":{\"@type\":\"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext\",\"sni\":\"server.test\",\"common_tls_context\":{\"tls_params\":{\"tls_minimum_protocol_version\":\"TLSv1_3\",\"tls_maximum_protocol_version\":\"TLSv1_3\",\"ecdh_curves\":[\"$group\"]},\"alpn_protocols\":[\"h2\"]}}}"
	on "$client" "cat > /tmp/tls-$group.json" <<<"$tls"
done
on "$server" "command -v perf > /dev/null || (sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y linux-tools-\$(uname -r) linux-tools-common > /dev/null); perf --version"
on "$server" 'cd ~/rsnetwork && CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="-C force-frame-pointers=yes" cargo build --quiet --release --locked -p rsnetwork-tokio --example h2_interop -p rsnetwork-rsasync --example h1_interop_rsasync'
if [ -n "${PROBE_BASE:-}" ]; then
	echo "base: $(git rev-parse "$PROBE_BASE")"
	git archive "$PROBE_BASE" | on "$server" 'rm -rf ~/rsnetwork-base && mkdir ~/rsnetwork-base && tar -x -C ~/rsnetwork-base'
	on "$server" 'cd ~/rsnetwork-base && CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="-C force-frame-pointers=yes" cargo build --quiet --release --locked -p rsnetwork-tokio --example h2_interop -p rsnetwork-rsasync --example h1_interop_rsasync'
fi
on "$server" 'cd ~/rsnetwork/benches/rivals/hyper && cargo build --quiet --release --locked'
ticks="$(on "$server" 'getconf CLK_TCK')"
# Each event of the counted window must exist on the server host.
on "$server" "sudo perf stat -x, -e $events -- true 2>&1 >/dev/null | cut -d, -f1,3"

# Reads the JSON of Nighthawk on its input, and prints the line of a window.
parse='
import json, sys
rate, group, ticks, s0, s1, g0, g1, code, connections, counts = sys.argv[1:11]
(t0, u0), (t1, u1) = (map(float, s.split()) for s in (s0, s1))
d = json.load(sys.stdin)
g = next(r for r in d["results"] if r["name"] == "global")
counters = {c["name"]: int(c["value"]) for c in g["counters"]}
seconds = float(g["execution_duration"].rstrip("s"))
latency = next(s for s in g["statistics"] if s["id"] == "benchmark_http_client.request_to_response")
def at(p):
    return next((float(e["duration"].rstrip("s")) * 1e3 for e in latency["percentiles"] if e["percentile"] >= p), float("nan"))
blocked = next((int(s["count"]) for s in g["statistics"] if s["id"] == "sequencer.blocking"), 0)
achieved = counters.get("benchmark.http_2xx", 0) / seconds
failures = ("benchmark.http_4xx", "benchmark.http_5xx", "benchmark.stream_resets", "benchmark.pool_connection_failure")
failed = sum(counters.get(name, 0) for name in failures)
overflow = counters.get("benchmark.pool_overflow", 0)
curves = ",".join(name[len("ssl.curves."):] for name in counters if name.startswith("ssl.curves."))
server = (t1 - t0) / float(ticks) / (u1 - u0)
a, b = ([int(x) for x in line.split()[1:]] for line in (g0, g1))
total = sum(y - x for x, y in zip(a, b))
generator = (total - (b[3] - a[3]) - (b[4] - a[4])) / total
verdict = "ok" if achieved >= 0.99 * int(rate) and failed == 0 and code == "0" else "short"
print("WINDOW connections=%s group=%s handshake=%s offered=%s achieved=%.0f p50=%.3fms p99=%.3fms p999=%.3fms overflow=%d blocked=%d failed=%d server_cpus=%.3f generator_busy=%.0f%% %s" % (connections, group, curves, rate, achieved, at(0.5), at(0.99), at(0.999), overflow, blocked, failed, server, generator * 100, verdict))
if failed:
    print("COUNTERS " + " ".join("%s=%d" % item for item in sorted(counters.items())))
if counts:
    # The CPU interval includes SSH calls outside the perf interval.
    events = {}
    for line in counts.splitlines():
        if line.count(",") >= 2:
            value, unit, event, *_ = line.split(",")
            events[event.split(":")[-1]] = float(value)
    responses = achieved * events.pop("duration_time") / 1e9
    print("COUNTS for each response: " + " ".join("%s=%.3f" % (k, v / responses) for k, v in events.items()))
'

# Offers the rate `$1` for `$2` seconds with `PROBE_CONNECTIONS` connections and X25519, and prints
# nothing.
load() {
	on "$client" "sudo docker run --rm --network host $pin --entrypoint /usr/local/bin/nighthawk_client $image --address-family v4 --protocol http2 --open-loop --concurrency $connections_cost --rps $(($1 / connections_cost)) --duration $2 --max-active-requests 100 --max-concurrent-streams 100 --transport-socket \"\$(cat /tmp/tls-X25519.json)\" --output-format json https://$address:$port/1k > /dev/null 2>&1"
}

# Runs one window at the total offered rate `$1` with the group `$2` and `$3` connections, and
# prints its line, which ends with `ok` when it achieved 99% of the offered rate with no failed
# response.
window() {
	local rate=$1 group=$2 connections=$3 counted=${4:-}
	on "$client" "sudo docker run --rm --network host $pin --entrypoint /usr/local/bin/nighthawk_client $image --address-family v4 --protocol http2 --open-loop --concurrency $connections --rps $((rate / connections)) --duration 30 --max-active-requests 100 --max-concurrent-streams 100 --transport-socket \"\$(cat /tmp/tls-$group.json)\" --output-format json https://$address:$port/1k > /tmp/nh.json 2> /tmp/nh.err; echo \$? > /tmp/nh.exit" &
	local load=$!
	# The increments of the TCP counters of the server start here.
	on "$server" 'nstat -n || true'
	sleep 8
	local s0 g0 s1 g1
	# The ticks of the server and the uptime of its host, read together.
	s0="$(on "$server" "echo \$(awk '{ print \$14 + \$15 }' /proc/$pid/stat) \$(cut -d' ' -f1 /proc/uptime)")"
	g0="$(on "$client" "head -1 /proc/stat")"
	local counts=""
	if [ -n "$counted" ]; then
		counts="$(on "$server" "sudo perf stat -x, -e $events -p $pid -- sleep 10 2>&1 >/dev/null")"
	else
		sleep 10
	fi
	s1="$(on "$server" "echo \$(awk '{ print \$14 + \$15 }' /proc/$pid/stat) \$(cut -d' ' -f1 /proc/uptime)")"
	g1="$(on "$client" "head -1 /proc/stat")"
	wait "$load"
	if ! on "$client" 'test -s /tmp/nh.json'; then
		echo "FAILED connections=$connections group=$group offered=$rate exit=$(on "$client" 'cat /tmp/nh.exit') short"
		on "$client" 'tail -3 /tmp/nh.err'
		on "$server" "kill -0 $pid && echo 'the server runs' || echo 'the server ended'; tail -5 /tmp/probe-$name.log"
		return
	fi
	local line
	line="$(on "$client" 'cat /tmp/nh.json' |
		python3 -I -c "$parse" "$rate" "$group" "$ticks" "$s0" "$s1" "$g0" "$g1" "$(on "$client" 'cat /tmp/nh.exit')" "$connections" "$counts")"
	echo "$line"
	if [[ "$line" == *COUNTERS* ]]; then
		# The TCP counters of the server host since the start of the window, and the errors of the server.
		on "$server" "nstat | grep -E 'Tcp(Ext)?(ListenOverflows|ListenDrops|AttemptFails|EstabResets|TCPAbortOn[A-Za-z]+|TCPBacklogDrop|TCPMemoryPressures)' || true; grep ERROR /tmp/probe-$name.log | tail -5"
	fi
}

for name in $servers; do
	# A base server runs the build of `PROBE_BASE`, at the rate of its binding.
	binding="${name#base_}"
	root=rsnetwork
	[ "$binding" = "$name" ] || root=rsnetwork-base
	case "$binding" in
	tokio) command='./target/release/examples/h2_interop server' ;;
	rsasync) command="env ALPN=h2 WORKERS=$workers ./target/release/examples/h1_interop_rsasync server local" ;;
	hyper) command='./benches/rivals/hyper/target/release/rsnetwork-rival-hyper' ;;
	*) echo "unknown server $name" >&2; exit 1 ;;
	esac
	echo "== server $name"
	pid="$(on "$server" "cd ~/$root && (setsid nohup taskset -c $cpus $command 0.0.0.0:$port tests/tls > /tmp/probe-$name.log 2>&1 & echo \$!)")"
	sleep 2
	on "$server" "cat /tmp/probe-$name.log; grep Cpus_allowed_list /proc/$pid/status; ls /proc/$pid/task | wc -l"

	if [ -n "$cost" ]; then
		rate="$(eval echo "\${PROBE_RATE_$binding:-}")"
		[ -n "$rate" ] || { echo "PROBE_COST needs PROBE_RATE_$binding" >&2; exit 1; }
		echo "== $name cost at $rate"
		window "$rate" X25519 "$connections_cost"
		window "$rate" X25519 "$connections_cost" counted
		load "$rate" 35 &
		load_pid=$!
		sleep 8
		on "$server" "cd /tmp && sudo perf record -q -F 999 -p $pid -o /tmp/self.perf -- sleep 20 > /dev/null 2>&1; sudo perf report -q -i /tmp/self.perf --stdio --no-children --sort dso,symbol --percent-limit 0.1 2> /dev/null | grep -E '^ +[0-9]' | cut -c1-220 | sed 's/^/SELF /'"
		on "$server" "sudo perf report -q -i /tmp/self.perf --stdio --no-children --sort dso,symbol -n 2> /dev/null | grep -E '^ +[0-9]' | sed -E 's/ +(- +- *)?\$//; s/^/DETAIL /'"
		wait "$load_pid"
		on "$server" "grep -c ERROR /tmp/probe-$name.log || true; sudo kill $pid || true; sleep 1"
		continue
	fi

	saturation=0
	for rate in $rates; do
		line="$(window "$rate" X25519 15)"
		echo "$line"
		achieved="$(sed -n 's/.* achieved=\([0-9]*\) .*/\1/p' <<<"$line")"
		[ "${achieved:-0}" -gt "$saturation" ] && saturation=$achieved
		# A window prints more lines after a failure: its verdict is in its first line.
		[[ "$(head -1 <<<"$line")" == WINDOW*" ok" ]] || break
	done
	echo "saturation $name: $saturation"
	if [ "$saturation" -eq 0 ]; then
		on "$server" "tail -5 /tmp/probe-$name.log; sudo kill $pid || true; sleep 1"
		continue
	fi
	rate=$((saturation * 70 / 100))
	rate=$((rate - rate % 60))

	echo "== $name at 70% of the saturation: $rate"
	for connections in 15 60; do
		for _ in 1 2 3 4 5; do window "$rate" X25519 "$connections"; done
	done
	window "$rate" X25519MLKEM768 15
	echo "== $name counts at $rate"
	window "$rate" X25519 15 counted
	echo "== $name at the saturation with 60 connections"
	window "$((saturation - saturation % 60))" X25519 60

	if [ "$name" != hyper ]; then
		echo "== $name inclusive profile at $rate"
		load "$rate" 35 &
		load_pid=$!
		sleep 8
		on "$server" "cd /tmp && sudo perf record -q -F 499 -g -p $pid -o /tmp/probe.perf -- sleep 20 > /dev/null 2>&1; sudo perf report -q -i /tmp/probe.perf --stdio --children --sort symbol --percent-limit 3 -g none 2> /dev/null | grep -E '^ +[0-9]' | grep -v -E '\(inlined\)|0x0000|catch_unwind|poll_future|poll_inner|thread_start|__rust_begin|Harness<|Core<|Box<dyn|with_budget|enter_runtime|blocking::|Scoped<' | head -80 | cut -c1-220"
		wait "$load_pid"
	fi
	on "$server" "grep -c ERROR /tmp/probe-$name.log || true; sudo kill $pid || true; sleep 1"
done
