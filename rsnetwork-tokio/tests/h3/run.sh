#!/usr/bin/env bash
# Runs the HTTP/3 cells of an independent client against the endpoint of the interop runs
# (`tests/h2/interop.rs`), which serves HTTP/3 on the UDP port of its TCP port (N409). CURL names
# a curl with HTTP/3, for example `CURL=/opt/homebrew/opt/curl/bin/curl` on macOS. Each cell
# prints `CELL <peer> <case> PASS|FAIL <detail>`, and the run exits with 1 after a failed cell.
set -uo pipefail
CURL=${CURL:-curl}
ROOT=$(git rev-parse --show-toplevel)
OUT=$(mktemp -d)
trap 'kill $(jobs -p) 2> /dev/null; rm -rf "$OUT"' EXIT
if ! "$CURL" --version | grep -q HTTP3; then
	echo "CELL curl http3 FAIL $CURL has no HTTP/3"
	exit 1
fi
openssl x509 -inform der -in "$ROOT/tests/tls/ca.der" -out "$OUT/ca.pem"
(cd "$ROOT" && cargo build --locked --quiet -p rsnetwork-tokio --example h2_interop) || exit 1
"$ROOT/target/debug/examples/h2_interop" server 127.0.0.1:0 "$ROOT/tests/tls" > "$OUT/log" 2>&1 &
for _ in $(seq 50); do
	grep -q LISTEN "$OUT/log" && break
	sleep 0.1
done
PORT=$(sed -n 's/^LISTEN 127.0.0.1:\([0-9]*\)$/\1/p' "$OUT/log")
URL() { echo "https://server.test:$PORT$1"; }
P=(-o /dev/null -w '%{url} %{num_connects} %{http_version}\n' --http3-only --cacert "$OUT/ca.pem"
	--resolve "server.test:$PORT:127.0.0.1")
"$CURL" -sS -Z "${P[@]}" -H 'priority: u=7' "$(URL /urgency/low)" --next "${P[@]}" -H 'priority: u=0' \
	"$(URL /urgency/high)" > "$OUT/urgency"
if [ "$(awk '{ print $1 }' "$OUT/urgency" | tr '\n' ' ')" = "$(URL /urgency/high) $(URL /urgency/low) " ] &&
	[ "$(awk '{ connects += $2 } END { print connects }' "$OUT/urgency")" = 1 ] &&
	[ "$(awk '{ print $3 }' "$OUT/urgency" | sort -u)" = 3 ]; then
	echo "CELL curl urgency PASS u=0 completed first on one HTTP/3 connection"
else
	echo "CELL curl urgency FAIL $(tr '\n' ';' < "$OUT/urgency")"
	exit 1
fi
