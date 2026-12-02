#!/usr/bin/env bash
# The measurement of N117: the two placements of the rsasync local server, one listener on each
# worker in a reuse-port group (`local`) and one acceptor (`acceptor`), on a pair of hosts. Node 1
# runs the HTTP/1.1 interop endpoint (`h1_interop_rsasync server <placement>`, route `/`) on
# WORKERS local workers. Node 2 runs Nighthawk, the load generator of Envoy, at the digest of N211:
# open loop at a fixed rate, HTTP/1.1 over TLS 1.3 to `server.test` with the default group,
# X25519MLKEM768. The traffic uses the private addresses of the pair. The security group of the
# pair must let node 2 reach TCP port 8443 of node 1.
#
# Run it from the checkout as the local recipe of an ephemeral pair target:
#
#   DEV_MACHINE_AWS_PLACEMENT_GROUP=dev-machines-pair \
#     ~/dev-machines/dev-machine run rsnetwork aws-pair-x64 --ephemeral --execute --local \
#     bash rsnetwork-rsasync/tests/h1/probe.sh
#
# The workloads, each on 8 event loops of Nighthawk:
#
# - `few`: 8 long connections, one for each worker when the spread is even.
# - `many`: 256 long connections.
# - `churn`: one request on each new TLS connection.
#
# For each workload and each placement, each offered rate of its list runs until a window
# achieves less than 99% of its offered rate or a request fails: the saturation is the highest
# achieved rate. Then each placement runs three windows at 70% of the lower saturation of the two.
# Each window is 20 s. It prints one line: the placement, the workload, the offered and the
# achieved rate, p50, p99, and p99.9, the failures, the requests that the sequencer of Nighthawk
# blocked, and the CPUs that the server process used during 8 s of steady load.
set -euo pipefail

target="${PROBE_TARGET:-aws-pair-x64}"
port=8443
workers="${WORKERS:-8}"
loops=8
image=envoyproxy/nighthawk-dev@sha256:49354226f58b00d5a4c7b3fe8eef63dc9f725fa48ce3686b31043f88f0802dad

hosts="$(~/dev-machines/dev-machine nodes rsnetwork "$target" --live | sed -n 's/^[0-9][0-9]*=//p')"
server="$(sed -n 1p <<< "$hosts")"
client="$(sed -n 2p <<< "$hosts")"
[ -n "$server" ] && [ -n "$client" ] || {
	echo "the pair has no two live nodes" >&2
	exit 1
}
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
address="$(on "$server" "ip -4 -o addr show scope global | awk '!/tailscale/ { split(\$4, a, \"/\"); print a[1]; exit }'")"
echo "server address: $address, workers: $workers"

echo "== setup"
on "$client" "sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y docker.io > /dev/null && sudo docker pull -q $image && sudo docker --version"
tls='{"name":"envoy.transport_sockets.tls","typed_config":{"@type":"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext","sni":"server.test","common_tls_context":{"tls_params":{"tls_minimum_protocol_version":"TLSv1_3","tls_maximum_protocol_version":"TLSv1_3","ecdh_curves":["X25519MLKEM768"]},"alpn_protocols":["http/1.1"]}}}'
on "$client" "cat > /tmp/tls.json" <<< "$tls"
on "$server" 'cd ~/rsnetwork && cargo build --quiet --release --locked -p rsnetwork-rsasync --example h1_interop_rsasync'
ticks="$(on "$server" 'getconf CLK_TCK')"

# Starts the server of the placement `$1`, and sets $pid.
start() {
	on "$server" "pkill -x h1_interop_rsas || true; cd ~/rsnetwork && (WORKERS=$workers setsid nohup ./target/release/examples/h1_interop_rsasync server $1 0.0.0.0:$port tests/tls > /tmp/probe-server.log 2>&1 &); sleep 1; cat /tmp/probe-server.log"
	pid="$(on "$server" 'pgrep -x h1_interop_rsas')"
}

# Reads the JSON of Nighthawk on its input, and prints the line of a window.
parse='
import json, sys
placement, workload, rate, ticks, s0, s1, code = sys.argv[1:8]
d = json.load(sys.stdin)
g = next(r for r in d["results"] if r["name"] == "global")
counters = {c["name"]: int(c["value"]) for c in g["counters"]}
seconds = float(g["execution_duration"].rstrip("s"))
latency = next(s for s in g["statistics"] if s["id"] == "benchmark_http_client.request_to_response")
def at(p):
    return next((float(e["duration"].rstrip("s")) * 1e3 for e in latency["percentiles"] if e["percentile"] >= p), float("nan"))
blocked = next((int(s["count"]) for s in g["statistics"] if s["id"] == "sequencer.blocking"), 0)
achieved = counters.get("benchmark.http_2xx", 0) / seconds
failures = ("benchmark.http_4xx", "benchmark.http_5xx", "benchmark.stream_resets", "benchmark.pool_connection_failure", "upstream_cx_connect_fail")
failed = sum(counters.get(name, 0) for name in failures)
server = (float(s1) - float(s0)) / float(ticks) / 8
verdict = "ok" if achieved >= 0.99 * int(rate) and failed == 0 and code == "0" else "short"
print("WINDOW placement=%s workload=%s offered=%s achieved=%.0f p50=%.3fms p99=%.3fms p999=%.3fms failed=%d blocked=%d server_cpus=%.2f %s" % (placement, workload, rate, achieved, at(0.5), at(0.99), at(0.999), failed, blocked, server, verdict))
'

# The options of Nighthawk for the workload `$1`.
shape() {
	case $1 in
	few) echo "--connections 1" ;;
	many) echo "--connections 32" ;;
	churn) echo "--connections 32 --max-requests-per-connection 1" ;;
	esac
}

# Runs one window of the placement `$1` and the workload `$2` at the total offered rate `$3`, and
# prints its line, which ends with `ok` when it achieved 99% of the offered rate with no failure.
window() {
	local placement=$1 workload=$2 rate=$3
	on "$client" "sudo docker run --rm --network host --entrypoint /usr/local/bin/nighthawk_client $image --address-family v4 --protocol http1 --open-loop --concurrency $loops --rps $((rate / loops)) --duration 20 $(shape "$workload") --max-active-requests 1000 --transport-socket \"\$(cat /tmp/tls.json)\" --output-format json https://$address:$port/ > /tmp/nh.json 2> /tmp/nh.err; echo \$? > /tmp/nh.exit" &
	local load=$!
	sleep 8
	local s0 s1
	s0="$(on "$server" "awk '{ print \$14 + \$15 }' /proc/$pid/stat")"
	sleep 8
	s1="$(on "$server" "awk '{ print \$14 + \$15 }' /proc/$pid/stat")"
	wait "$load"
	on "$client" 'cat /tmp/nh.json' |
		python3 -I -c "$parse" "$placement" "$workload" "$rate" "$ticks" "$s0" "$s1" "$(on "$client" 'cat /tmp/nh.exit')"
}

# The offered rates of each workload, in order.
rates() {
	case $1 in
	few) echo "10000 20000 40000 60000 80000 100000 140000 200000" ;;
	many) echo "20000 50000 100000 150000 200000 300000 400000 600000" ;;
	churn) echo "1000 2000 4000 8000 12000 16000 24000 32000" ;;
	esac
}

for workload in few many churn; do
	declare -A saturation
	for placement in local acceptor; do
		echo "== saturation: $placement $workload"
		start "$placement"
		best=0
		for rate in $(rates "$workload"); do
			line="$(window "$placement" "$workload" "$rate")"
			echo "$line"
			achieved="$(sed -n 's/.* achieved=\([0-9]*\) .*/\1/p' <<< "$line")"
			[ "${achieved:-0}" -gt "$best" ] && best=$achieved
			[[ "$line" == *" ok" ]] || break
		done
		saturation[$placement]=$best
		echo "saturation: $placement $workload $best"
	done
	low=${saturation[local]}
	[ "${saturation[acceptor]}" -lt "$low" ] && low=${saturation[acceptor]}
	rate=$((low * 70 / 100))
	rate=$((rate - rate % loops))
	for placement in local acceptor; do
		echo "== 70% of the lower saturation: $placement $workload $rate"
		start "$placement"
		for _ in 1 2 3; do window "$placement" "$workload" "$rate"; done
	done
	unset saturation
done
on "$server" "grep -c ERROR /tmp/probe-server.log || true; pkill -x h1_interop_rsas || true"
