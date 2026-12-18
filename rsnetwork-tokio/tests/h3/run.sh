#!/usr/bin/env bash
# Runs the HTTP/3 cells of an independent client against the endpoint of the interop runs
# (`tests/h2/interop.rs`), which serves HTTP/3 on the UDP port of its TCP port (N409). CURL names
# a curl with HTTP/3, for example `CURL=/opt/homebrew/opt/curl/bin/curl` on macOS. Each cell
# prints `CELL <peer> <case> PASS|FAIL <detail>`, and the run exits with 1 after a failed cell.
set -uo pipefail
CURL=${CURL:-curl}
ROOT=$(git rev-parse --show-toplevel)
OUT=$(mktemp -d) || exit 1
trap 'kill $(jobs -p) 2> /dev/null; rm -rf "$OUT"' EXIT
if ! "$CURL" -q --version | grep -q HTTP3; then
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
[ -n "$PORT" ] || { cat "$OUT/log"; exit 1; }
URL() { echo "https://server.test:$PORT$1"; }
peer=(--cacert "$OUT/ca.pem" --resolve "server.test:$PORT:127.0.0.1" --noproxy '*' --max-time 30)

# A fresh curl process must learn the UDP port from the previous response alone.
check_version() {
	local version=$1 alt="h3=\":$PORT\"; ma=60" result
	shift
	[ "$version" = 3 ] && alt=
	if ! result=$("$@" "${peer[@]}" -sS -o /dev/null -w '%{response_code} %{http_version} %{size_download}|%header{alt-svc}' "$(URL /1k)") ||
		[ "$result" != "200 $version 1024|$alt" ]; then
		echo "CELL curl selection FAIL expected HTTP/$version, got $result"
		exit 1
	fi
	echo "CELL curl selection PASS $result"
}
check_version 1.1 "$CURL" -q --http1.1
check_version 2 "$CURL" -q --alt-svc "$OUT/alt"
check_version 3 "$CURL" -q --alt-svc "$OUT/alt"
if [ "$(uname -s)" = Darwin ]; then
	blocked=(sandbox-exec -p '(version 1)(allow default)(deny network-outbound (remote udp "*:*"))' "$CURL" -q)
	if "${blocked[@]}" "${peer[@]}" --http3-only -s -o /dev/null "$(URL /1k)"; then
		echo "CELL curl fallback FAIL UDP is available"
		exit 1
	fi
	check_version 2 "${blocked[@]}" --http3
fi

P=("${peer[@]}" -o /dev/null -w '%{url} %{num_connects} %{http_version}\n' --http3-only --fail)
"$CURL" -q -sS -Z "${P[@]}" -H 'priority: u=7' "$(URL /urgency/low)" --next "${P[@]}" -H 'priority: u=0' \
	"$(URL /urgency/high)" > "$OUT/urgency" || exit 1
if [ "$(awk '{ print $1 }' "$OUT/urgency" | tr '\n' ' ')" = "$(URL /urgency/high) $(URL /urgency/low) " ] &&
	[ "$(awk '{ connects += $2 } END { print connects }' "$OUT/urgency")" = 1 ] &&
	[ "$(awk '{ print $3 }' "$OUT/urgency" | sort -u)" = 3 ]; then
	echo "CELL curl urgency PASS u=0 completed first on one HTTP/3 connection"
else
	echo "CELL curl urgency FAIL $(tr '\n' ';' < "$OUT/urgency")"
	exit 1
fi
