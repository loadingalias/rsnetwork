#!/usr/bin/env bash
# The bulk probe of N322 and N616: one download over one raw QUIC stream, with GSO and GRO, and the
# same download on an attached channel, on a local worker of rsasync, on a pair of hosts. Node 1 runs
# `quic_bulk server`, and node 2 runs one `quic_bulk client` for each download. Both build with frame
# pointers and line tables for the profile. The traffic uses the private addresses of the pair, with
# an MTU of 1,500 bytes. The security group of the pair must let node 2 reach UDP and TCP port 4433
# of node 1, for example the fabric group of the stack.
#
# Run it from the checkout as the local recipe of an ephemeral pair target:
#
#   DEV_MACHINE_AWS_PLACEMENT_GROUP=dev-machines-Placement-0IP54JA2PNQH DEV_MACHINE_MAX_LEASE_MINUTES=90 \
#     ~/dev-machines/dev-machine run rsnetwork aws-pair-x64 --ephemeral --execute --local \
#     env PROBE_TARGET=aws-pair-x64 bash rsnetwork-rsasync/tests/quic/probe.sh
#
# The steps:
#
# 1. The hosts, the kernel, the MTU, and socket buffers of 16 MiB at most (`rmem_max`,
#    `wmem_max`).
# 2. PROBE_RUNS runs (5) of a download of PROBE_BYTES (4 GiB) in each of PROBE_FORMS (`stream
#    channel`). Each prints the line of the client and of the server, and the busy CPU time of each
#    host, softirq included, from `/proc/stat`.
# 3. The `io_uring` instance of each process, from its open files.
# 4. A profile of each end during one more download of each form: `perf record` at 999 Hz, and the
#    functions above 1% of self time, and the split between the kernel and the process.
set -euo pipefail

target="${PROBE_TARGET:-aws-pair-x64}"
bytes="${PROBE_BYTES:-4294967296}"
runs="${PROBE_RUNS:-5}"
read -ra forms <<<"${PROBE_FORMS:-stream channel}"
port=4433
bulk=./target/release/examples/quic_bulk

hosts="$(~/dev-machines/dev-machine nodes rsnetwork "$target" --live | sed -n 's/^[0-9][0-9]*=//p')"
server="$(sed -n 1p <<<"$hosts")"
client="$(sed -n 2p <<<"$hosts")"
[ -n "$server" ] && [ -n "$client" ] || { echo "the pair has no two live nodes" >&2; exit 1; }
# Runs the command `$2` on host `$1`. A command over SSH has no login shell, so it gets the path of
# the toolchain here.
on() {
	~/dev-machines/ssh-bin/ssh "ubuntu@$1" "PATH=\$HOME/.cargo/bin:\$PATH; $2"
}

echo "== hosts"
echo "revision: $(git rev-parse HEAD)$(git diff --quiet HEAD || echo ' (with local changes)')"
for host in "$server" "$client"; do
	on "$host" 'sudo ip link set dev "$(ip -o route show default | awk "{ print \$5; exit }")" mtu 1500'
	on "$host" 'uname -rv; nproc; lscpu | grep -m1 "Model name"; ip -o link show | awk "!/lo:|tailscale/ { print \$2, \$4, \$5; exit }"'
done
address="$(on "$server" "ip -4 -o addr show scope global | awk '!/tailscale/ { split(\$4, a, \"/\"); print a[1]; exit }'")"
echo "server address: $address"

echo "== setup"
for host in "$server" "$client"; do
	on "$host" 'sudo sysctl -qw net.core.rmem_max=16777216 net.core.wmem_max=16777216 kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0'
	on "$host" "command -v perf > /dev/null || (sudo apt-get -qq update && sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y linux-tools-\$(uname -r) linux-tools-common > /dev/null); perf --version"
done
build='cd ~/rsnetwork && CARGO_PROFILE_RELEASE_DEBUG=line-tables-only RUSTFLAGS="-C force-frame-pointers=yes" cargo build --quiet --release --locked -p rsnetwork-rsasync --example quic_bulk'
on "$server" "$build" &
on "$client" "$build" &
wait
on "$server" "cd ~/rsnetwork && (setsid nohup $bulk server 0.0.0.0:$port tests/tls > /tmp/bulk-server.log 2>&1 &); sleep 1; cat /tmp/bulk-server.log"
pid="$(on "$server" 'pgrep -x quic_bulk')"

# The busy CPU time of a host in seconds, from the first line of `/proc/stat`: each field but idle
# and iowait, in ticks of 1/100 s.
busy='head -1 /proc/stat | awk "{ print (\$2 + \$3 + \$4 + \$7 + \$8 + \$9) / 100 }"'

# Runs one download with the client command `$1`, and prints its lines.
run() {
	local s0 c0 s1 c1 line
	s0="$(on "$server" "$busy")"
	c0="$(on "$client" "$busy")"
	line="$(on "$client" "cd ~/rsnetwork && timeout 120 $1")"
	s1="$(on "$server" "$busy")"
	c1="$(on "$client" "$busy")"
	echo "$line"
	on "$server" 'tail -1 /tmp/bulk-server.log'
	echo "HOSTS server_busy_seconds=$(awk -v a="$s0" -v b="$s1" 'BEGIN { print b - a }') client_busy_seconds=$(awk -v a="$c0" -v b="$c1" 'BEGIN { print b - a }')"
}

echo "== $runs runs of $bytes bytes"
# `seq 1 0` of macOS counts down, so the loop counts itself.
for ((number = 1; number <= runs; number++)); do
	for form in "${forms[@]}"; do
		echo "-- run $number, $form"
		run "$bulk client $address:$port tests/tls $bytes $form"
	done
done

echo "== io_uring"
on "$server" "sudo ls -l /proc/$pid/fd | grep -c io_uring | sed 's/^/server io_uring instances: /'"
# The handshake and the idle timeout of the client bound its wait.
on "$client" "cd ~/rsnetwork; $bulk client $address:$port tests/tls $bytes > /dev/null & client=\$!; sleep 1; sudo ls -l /proc/\$client/fd | grep -c io_uring | sed 's/^/client io_uring instances: /'; wait \$client"

for form in "${forms[@]}"; do
	echo "== profile, $form"
	on "$server" "sudo sh -c 'setsid nohup perf record -q -F 999 -g -p $pid -o /tmp/server.perf > /dev/null 2>&1 &'"
	sleep 1
	run "sudo perf record -q -F 999 -g -o /tmp/client.perf -- $bulk client $address:$port tests/tls $bytes $form"
	on "$server" 'sudo pkill -INT -x perf; timeout 60 sh -c "while pgrep -x perf > /dev/null; do sleep 0.2; done"'
	for end in server client; do
		host="$server"
		[ "$end" = client ] && host="$client"
		for sort in symbol dso; do
			echo "-- $form, $end, by $sort"
			on "$host" "sudo perf report -q -i /tmp/$end.perf --stdio --no-children -g none --sort $sort --percent-limit 1 2> /dev/null | grep -E '^ +[0-9]' | sed -E 's/[ -]+\$//' | head -40"
		done
	done
done
on "$server" "kill $pid; grep -c 'Err(' /tmp/bulk-server.log | sed 's/^/server lines with an error: /'"
