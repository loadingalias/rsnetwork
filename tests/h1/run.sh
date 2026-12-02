#!/usr/bin/env bash
# Runs the HTTP/1.1 interop matrix of N110 on each binding, against the peers that
# `rsnetwork-tokio/tests/h2/peers.sh` built: curl, h2load (`--h1`), and the Go client of `peer.go`
# against the rsnetwork server, and the rsnetwork client against nginx, h2o, and the Go server.
# Each connection is TLS 1.3 to `server.test` on loopback with the default group, verified with the
# CA of `tests/tls`. The trust cells use a root and certificates that this run makes. Each cell
# prints `CELL <binding> <peer> <case> PASS|FAIL <detail>`, and the run exits with 1 after a failed
# cell. Run it from the repository, on the E1 host of peers.sh. Arguments name the bindings to run
# (caller tokio local movable, and acceptor: the local binding through one acceptor); no argument
# runs the first four. KEEP=1 keeps the logs.
set -uo pipefail
BINDINGS=${*:-caller tokio local movable}
PEERS=${PEERS:-$HOME/peers}
export PATH="$PEERS/bin:$PEERS/go/bin:$PATH"
ROOT=$(git rev-parse --show-toplevel)
TLS=$ROOT/tests/tls
EXAMPLES=$ROOT/target/debug/examples
OUT=$(mktemp -d)
if [ "${KEEP:-0}" = 1 ]; then
	trap 'kill $(jobs -p) 2> /dev/null; echo "logs: $OUT"' EXIT
else
	trap 'kill $(jobs -p) 2> /dev/null; rm -rf "$OUT"' EXIT
fi
failed=0

cell() {
	echo "CELL $1 $2 $3 $4 ${5:-}"
	[ "$4" = PASS ] || failed=1
}

# A cell of the binding $1, the peer $2, and the case $3 that passes when the text $5 has $4.
has() {
	if [[ "$5" == *"$4"* ]]; then
		cell "$1" "$2" "$3" PASS "$5"
	else
		cell "$1" "$2" "$3" FAIL "$5"
	fi
}

# The CA, the certificate, and the key of `server.test` in PEM, for the peers.
openssl x509 -inform der -in "$TLS/ca.der" -out "$OUT/ca.pem"
openssl x509 -inform der -in "$TLS/server.der" -out "$OUT/server.pem"
openssl pkey -inform der -in "$TLS/server.key.der" -out "$OUT/server.key.pem"
grep -q ' server.test$' /etc/hosts || echo '127.0.0.1 server.test' | sudo tee -a /etc/hosts > /dev/null

# The trust cells: `trust` is a root of this run, which signs a valid leaf for `server.test`
# (`good`), an expired one (`expired`), and a valid leaf for `other.test` (`wrong-name`).
# `stranger` is a root that no client trusts, which signs a valid leaf for `server.test`
# (`unknown-root`). Each key is ECDSA P-256.
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/$1.key.pem" 2> /dev/null; }
root() {
	key "$1"
	openssl req -x509 -new -key "$OUT/$1.key.pem" -subj "/CN=rsnetwork interop $1" \
		-not_before 20250101000000Z -not_after 20360101000000Z \
		-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out "$OUT/$1.pem"
}
# A leaf $1 for the name $2, which the root $3 signs, valid from $4 to $5.
leaf() {
	key "$1"
	openssl req -new -key "$OUT/$1.key.pem" -subj "/CN=$2" -out "$OUT/$1.csr"
	printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:%s\n' "$2" > "$OUT/$1.ext"
	openssl x509 -req -in "$OUT/$1.csr" -CA "$OUT/$3.pem" -CAkey "$OUT/$3.key.pem" -set_serial "0x$(openssl rand -hex 8)" \
		-not_before "$4" -not_after "$5" -extfile "$OUT/$1.ext" -out "$OUT/$1.pem" 2> /dev/null
}
root trust
root stranger
leaf good server.test trust 20250101000000Z 20360101000000Z
leaf expired server.test trust 20250101000000Z 20250102000000Z
leaf wrong-name other.test trust 20250101000000Z 20360101000000Z
leaf unknown-root server.test stranger 20250101000000Z 20360101000000Z
openssl x509 -in "$OUT/trust.pem" -outform der -out "$OUT/trust.der"

(cd "$ROOT" && cargo build --locked --quiet -p rsnetwork --features tcp --example h1_interop_caller &&
	cargo build --locked --quiet -p rsnetwork-tokio --example h1_interop_tokio &&
	cargo build --locked --quiet -p rsnetwork-rsasync --example h1_interop_rsasync) || exit 1
(cd "$ROOT/tests/h1" && GOTOOLCHAIN=local go build -o "$OUT/peer" peer.go) || exit 1

# Sets CMD to the endpoint of the binding $1 in the role $2.
endpoint() {
	case $1 in
	caller) CMD=("$EXAMPLES/h1_interop_caller" "$2") ;;
	tokio) CMD=("$EXAMPLES/h1_interop_tokio" "$2") ;;
	local | acceptor | movable) CMD=("$EXAMPLES/h1_interop_rsasync" "$2" "$1") ;;
	esac
}

# Waits until the file $1 has a line that matches $2, for at most $3 seconds.
expect() {
	for _ in $(seq $((${3:-10} * 10))); do
		grep -q -- "$2" "$1" && return 0
		sleep 0.1
	done
	return 1
}

# Starts the rsnetwork server of the binding $1 for the peer $2, and sets $PORT, $LOG, and $SERVER.
start() {
	LOG=$OUT/server-$1-$2.log
	endpoint "$1" server
	"${CMD[@]}" 127.0.0.1:0 "$TLS" > "$LOG" 2>&1 &
	SERVER=$!
	expect "$LOG" '^LISTEN ' 10 || {
		echo "the server of $1 did not start: $(cat "$LOG")" >&2
		exit 1
	}
	PORT=$(sed -n 's/^LISTEN 127\.0\.0\.1:\([0-9]*\).*/\1/p' "$LOG")
}

stop() {
	kill "$SERVER" 2> /dev/null
	wait "$SERVER" 2> /dev/null
	if grep -q '^ERROR\|^CONNECTION-ERROR' "$LOG"; then
		cell "$1" "$2" server-errors FAIL "$(grep -m3 '^ERROR\|^CONNECTION-ERROR' "$LOG" | tr '\n' ';')"
	fi
}

# Runs the rsnetwork client of the binding $1 against the peer $2 at the address $3 with the root
# $4, and turns each case into a cell.
client() {
	local binding=$1 peer=$2
	shift 2
	endpoint "$binding" client
	# A step that stalls fails its cells.
	timeout 300 "${CMD[@]}" "$@" > "$OUT/client-$binding-$peer.log" 2>&1
	while read -r _ case verdict detail; do
		cell "$binding" "$peer" "$case" "$verdict" "$detail"
	done < <(grep '^CASE ' "$OUT/client-$binding-$peer.log")
	# A case with no result, for example after a crash or the time limit, fails.
	for case in "${@:3}"; do
		grep -q "^CASE $case " "$OUT/client-$binding-$peer.log" ||
			cell "$binding" "$peer" "$case" FAIL "no result: $(tail -3 "$OUT/client-$binding-$peer.log" | tr '\n' ';')"
	done
}

URL() { echo "https://server.test:$PORT$1"; }
head -c $((1 << 20)) /dev/urandom > "$OUT/body"

# The independent servers. nginx is the origin of the files, of the uploads (WebDAV PUT), of the
# trailers (`add_trailer`), and of the slow body (`limit_rate`); each response names its connection
# in `x-connection`. h2o serves the files, and takes its uploads and its slow body from nginx over
# HTTP/1.1. Its HTTP/1.1 responses carry no trailer of an upstream (`lib/http1.c`): its one trailer
# is its own `server-timing`, which `server-timing: ENFORCE` adds to the chunked body that it takes
# from the Go server.
mkdir -p "$OUT/www/upload" "$OUT/nginx/logs"
printf 'nginx http/1.1\n' > "$OUT/www/index.html"
head -c $((48 << 10)) /dev/urandom > "$OUT/www/small"
head -c $((16 << 20)) /dev/urandom > "$OUT/www/big"
head -c $((64 << 10)) /dev/urandom > "$OUT/www/trailers"
trust_server() {
	cat << EOF
    server {
        listen 127.0.0.1:$1 ssl;
        server_name server.test;
        ssl_certificate $OUT/$2.pem;
        ssl_certificate_key $OUT/$2.key.pem;
        access_log $OUT/nginx/logs/$2.log;
    }
EOF
}
cat > "$OUT/nginx/nginx.conf" << EOF
daemon off;
pid $OUT/nginx/nginx.pid;
error_log $OUT/nginx/logs/error.log;
events { }
http {
    access_log off;
    client_body_temp_path $OUT/nginx/body;
    root $OUT/www;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519;
    add_header x-connection \$connection always;
    server {
        listen 127.0.0.1:8443 ssl;
        server_name server.test;
        ssl_certificate $OUT/server.pem;
        ssl_certificate_key $OUT/server.key.pem;
        location /trailers { add_trailer x-trailer done always; }
        location /upload/ { dav_methods PUT; client_max_body_size 64m; }
        location /slow { alias $OUT/www/big; limit_rate 1m; }
    }
    server {
        listen 127.0.0.1:8080;
        location /upload/ { dav_methods PUT; client_max_body_size 64m; }
        location /slow { alias $OUT/www/big; limit_rate 1m; }
    }
$(trust_server 8445 good)
$(trust_server 8446 expired)
$(trust_server 8447 wrong-name)
$(trust_server 8448 unknown-root)
}
EOF
nginx -p "$OUT/nginx" -c "$OUT/nginx/nginx.conf" &
NGINX=$!
# The log is in append mode, so its truncation between the bindings starts it again at its start.
"$OUT/peer" server 127.0.0.1:0 "$OUT/server.pem" "$OUT/server.key.pem" >> "$OUT/go-server.log" 2>&1 &
GO=$!
expect "$OUT/go-server.log" '^LISTEN ' 10 || {
	echo "the Go server did not start" >&2
	exit 1
}
GO_PORT=$(sed -n 's/^LISTEN 127\.0\.0\.1:\([0-9]*\)$/\1/p' "$OUT/go-server.log")
cat > "$OUT/h2o.conf" << EOF
listen:
  host: 127.0.0.1
  port: 9443
  ssl:
    certificate-file: $OUT/server.pem
    key-file: $OUT/server.key.pem
    minimum-version: TLSv1.3
hosts:
  "server.test:9443":
    paths:
      "/upload":
        proxy.reverse.url: http://127.0.0.1:8080/upload
      "/slow":
        proxy.reverse.url: http://127.0.0.1:8080/slow
      "/trailers":
        proxy.reverse.url: https://server.test:$GO_PORT/trailers
        proxy.ssl.cafile: $OUT/ca.pem
        proxy.ssl.verify-peer: ON
        server-timing: ENFORCE
      "/":
        file.dir: $OUT/www
EOF
h2o -c "$OUT/h2o.conf" > "$OUT/h2o.log" 2>&1 &
H2O=$!
sleep 1

for binding in $BINDINGS; do
	# The rsnetwork client: streaming uploads with and with no trailers, response trailers,
	# keep-alive, the deadline of a slow body, and the reuse after an unread body.
	common="get=/ trailers=/trailers keepalive=/:5 drain=/small close=/big"
	# shellcheck disable=SC2086
	client "$binding" nginx 127.0.0.1:8443 "$TLS/ca.der" $common upload=/upload/u-$binding stream=/upload/s-$binding deadline=/slow:1500
	# shellcheck disable=SC2086
	client "$binding" h2o 127.0.0.1:9443 "$TLS/ca.der" $common upload=/upload/hu-$binding stream=/upload/hs-$binding deadline=/slow:1500
	# shellcheck disable=SC2086
	client "$binding" go "127.0.0.1:$GO_PORT" "$TLS/ca.der" $common upload=/echo deadline=/slow:700
	if grep -q "^ECHO 1048576 x-trailer$" "$OUT/go-server.log"; then
		cell "$binding" go request-trailers PASS "$(grep -m1 '^ECHO 1048576 x-trailer$' "$OUT/go-server.log")"
	else
		cell "$binding" go request-trailers FAIL "$(tail -3 "$OUT/go-server.log" | tr '\n' ';')"
	fi
	: > "$OUT/go-server.log"
	# Trust: the root of the run verifies `good`, and each other certificate refuses before any
	# request goes, so nginx logs no request on its server.
	client "$binding" nginx-trust 127.0.0.1:8445 "$OUT/trust.der" get=/
	client "$binding" nginx-trust 127.0.0.1:8446 "$OUT/trust.der" refuse=expired
	client "$binding" nginx-trust 127.0.0.1:8447 "$OUT/trust.der" refuse=name
	client "$binding" nginx-trust 127.0.0.1:8448 "$OUT/trust.der" refuse=root
	requests=$(cat "$OUT/nginx/logs/expired.log" "$OUT/nginx/logs/wrong-name.log" "$OUT/nginx/logs/unknown-root.log" 2> /dev/null | wc -l)
	if [ "$requests" -eq 0 ] && [ -s "$OUT/nginx/logs/good.log" ]; then
		cell "$binding" nginx-trust no-request-after-refusal PASS "good=$(wc -l < "$OUT/nginx/logs/good.log") refused=0"
	else
		cell "$binding" nginx-trust no-request-after-refusal FAIL "requests after a refusal: $requests"
	fi

	# curl: a streamed upload in chunks that the server echoes as it arrives, with response
	# trailers; response trailers on a GET; three requests on one connection.
	start "$binding" curl
	C=(curl -sS --http1.1 --max-time 60 --cacert "$OUT/ca.pem")
	"${C[@]}" -T - "$(URL /echo)" -o "$OUT/echoed" -D "$OUT/curl-echo.head" --trace-ascii "$OUT/curl-echo.trace" < "$OUT/body"
	if cmp -s "$OUT/body" "$OUT/echoed" && grep -qi '^x-echo-bytes: 1048576' "$OUT/curl-echo.head" &&
		expect "$LOG" '^ECHO 1048576 $' 5; then
		cell "$binding" curl upload-trailers PASS "$(grep -a -m1 -o 'SSL connection using.*' "$OUT/curl-echo.trace")"
	else
		cell "$binding" curl upload-trailers FAIL "the echo or its trailers differ"
	fi
	"${C[@]}" "$(URL /trailers)" -o /dev/null -D "$OUT/curl-trailers.head"
	if grep -qi '^x-trailer: done' "$OUT/curl-trailers.head"; then
		cell "$binding" curl trailers PASS "x-trailer: done"
	else
		cell "$binding" curl trailers FAIL "$(tr '\r\n' '  ' < "$OUT/curl-trailers.head")"
	fi
	connects=$("${C[@]}" -o /dev/null -o /dev/null -o /dev/null -w '%{num_connects}\n' "$(URL /)" "$(URL /trailers)" "$(URL /)" |
		awk '{ total += $1 } END { print total }')
	if [ "$connects" = 1 ]; then
		cell "$binding" curl keepalive PASS "3 requests, 1 connection"
	else
		cell "$binding" curl keepalive FAIL "3 requests, $connects connections"
	fi
	stop "$binding" curl

	# h2load in its HTTP/1.1 mode: pipelined requests, chunked responses with trailers, and
	# uploads with a length, each on keep-alive connections.
	start "$binding" h2load
	H=(timeout 120 h2load --h1 --groups=X25519MLKEM768:X25519)
	summary() { grep -E '^requests: ' "$1"; }
	"${H[@]}" -n 4000 -c 4 -m 8 "$(URL /)" > "$OUT/h2load-pipelined.txt" 2>&1
	s=$(summary "$OUT/h2load-pipelined.txt")
	if [[ "$s" =~ '4000 succeeded, 0 failed, 0 errored' ]]; then
		cell "$binding" h2load pipelined PASS "$s $(grep -m1 'Server Temp Key' "$OUT/h2load-pipelined.txt")"
	else
		cell "$binding" h2load pipelined FAIL "$s"
	fi
	"${H[@]}" -n 2000 -c 4 -m 4 "$(URL /trailers)" > "$OUT/h2load-trailers.txt" 2>&1
	has "$binding" h2load trailers '2000 succeeded, 0 failed, 0 errored' "$(summary "$OUT/h2load-trailers.txt")"
	"${H[@]}" -n 200 -c 4 -d "$OUT/body" "$(URL /echo)" > "$OUT/h2load-upload.txt" 2>&1
	has "$binding" h2load upload '200 succeeded, 0 failed, 0 errored' "$(summary "$OUT/h2load-upload.txt")"
	stop "$binding" h2load

	# The Go client: a streamed upload in chunks with request trailers, and response trailers.
	start "$binding" go
	result=$("$OUT/peer" client "https://127.0.0.1:$PORT/echo" "$OUT/ca.pem" upload 2>&1)
	if [[ "$result" =~ 'status=200 bytes=1048576 trailers=x-echo-bytes,x-echo-trailers' ]] &&
		expect "$LOG" '^ECHO 1048576 X-Trailer$' 5; then
		cell "$binding" go upload-trailers PASS "$result; $(grep -m1 '^ECHO' "$LOG")"
	else
		cell "$binding" go upload-trailers FAIL "$result"
	fi
	has "$binding" go trailers 'status=200 bytes=65536 trailers=x-trailer ' \
		"$("$OUT/peer" client "https://127.0.0.1:$PORT/trailers" "$OUT/ca.pem" trailers 2>&1)"
	stop "$binding" go
done

kill "$H2O" "$GO" 2> /dev/null
kill -QUIT "$NGINX" 2> /dev/null
wait 2> /dev/null
curl --version | head -1
h2load --version
nginx -v 2>&1
h2o --version | head -1
go version
openssl version
exit $failed
