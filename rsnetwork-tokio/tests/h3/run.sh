#!/usr/bin/env bash
# Runs the HTTP/3 cells of an independent client against the endpoint of the interop runs
# (`tests/h2/interop.rs`), which serves HTTP/3 on the UDP port of its TCP port (N409). CURL names
# a curl with HTTP/3, for example `CURL=/opt/homebrew/opt/curl/bin/curl` on macOS.
# Use `run.sh qpack` for the independent QPACK client. Both h3spec modes run the full suite.
# N405 uses `h3spec-no-early-data`. The N4 exit requires `h3spec` with no pending case.
set -uo pipefail
CURL=${CURL:-curl}
ROOT=$(git rev-parse --show-toplevel)
OUT=$(mktemp -d) || exit 1
cleanup() {
	if [ -n "${server:-}" ]; then
		kill "$server" 2>/dev/null
		wait "$server" 2>/dev/null
	fi
	rm -r -- "$OUT"
}
server=
trap cleanup EXIT
openssl x509 -inform der -in "$ROOT/tests/tls/ca.der" -out "$OUT/ca.pem" || exit 1
(cd "$ROOT" && cargo build --locked --quiet -p rsnetwork-tokio --example h2_interop) || exit 1
"$ROOT/target/debug/examples/h2_interop" server 127.0.0.1:0 "$ROOT/tests/tls" > "$OUT/log" 2>&1 &
server=$!
for _ in $(seq 50); do
	grep -q LISTEN "$OUT/log" && break
	sleep 0.1
done
PORT=$(sed -n 's/^LISTEN 127.0.0.1:\([0-9]*\)$/\1/p' "$OUT/log")
[ -n "$PORT" ] || { cat "$OUT/log"; exit 1; }
case ${1:-curl} in
	qpack)
		python3 -I -m venv "$OUT/peer" || exit 1
		"$OUT/peer/bin/pip" install --disable-pip-version-check --only-binary=:all: -q aioquic==1.9.3 pylsqpack==1.1.3 || exit 1
		"$OUT/peer/bin/python" -I "$ROOT/rsnetwork-tokio/tests/h3/qpack.py" "$PORT" "$OUT/ca.pem"
		exit $? ;;
	h3spec|h3spec-no-early-data)
		case $(uname -sm) in
			"Linux x86_64") target=linux-x86_64; sha=c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830 ;;
			"Darwin arm64") target=mac-arm64; sha=a8ca5692abd82ffe09c9f8595b91b87a1700acd6900617b81d8434558006ac32 ;;
			*) echo "No h3spec binary for this host" >&2; exit 1 ;;
		esac
		curl -qfsSL "https://github.com/kazu-yamamoto/h3spec/releases/download/v0.1.15/h3spec-$target" -o "$OUT/h3spec" || exit 1
		[ "$(openssl dgst -sha256 -r "$OUT/h3spec" | cut -d' ' -f1)" = "$sha" ] || exit 1
		chmod 700 "$OUT/h3spec" || exit 1
		# The test certificate names server.test. Only this loopback probe omits validation.
		"$OUT/h3spec" -n 127.0.0.1 "$PORT" | tee "$OUT/result" || exit 1
		# Hspec returns success even when a case stays pending.
		grep -qx '86 examples, 0 failures' "$OUT/result" && exit 0
		[ "$1" = h3spec-no-early-data ] || exit 1
		grep -qx '86 examples, 0 failures, 1 pending' "$OUT/result" || exit 1
		grep -Fq 'PENDING: 0-RTT is not possible.' "$OUT/result" || exit 1
		echo "N413 still requires the 0-RTT case for the N4 exit."
		exit 0 ;;
	curl) ;;
	*) echo "Usage: $0 [curl|qpack|h3spec|h3spec-no-early-data]" >&2; exit 1 ;;
esac
if ! "$CURL" -q --version | grep -q HTTP3; then
	echo "CELL curl http3 FAIL $CURL has no HTTP/3"
	exit 1
fi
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
