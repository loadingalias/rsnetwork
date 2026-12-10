#!/usr/bin/env bash
# Reads the files of the diagnostics example with independent tools (N511). tshark decrypts the
# QUIC datagrams of `capture.pcap`, and a tcpdump capture of the TLS stream over TCP, with
# `keys.log`, and checks the checksums of the capture. The JSON parser of Python reads each record
# of `client.sqlog`. Each decryption check has a control: with no key log, nothing decrypts. It
# needs tshark, Python 3, and tcpdump with the right to capture on the loopback interface (root on
# Linux). TCPDUMP gives its command, for example `sudo tcpdump`, and LOOPBACK names the
# interface, `lo` by default. Each check prints
# `CHECK <name> PASS|FAIL <detail>`, and the run exits with 1 after a failed check.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
OUT=$(mktemp -d)
trap 'kill $(jobs -p) 2> /dev/null; rm -rf "$OUT"' EXIT
(cd "$ROOT" && cargo build --locked --quiet -p rsnetwork-tokio --example diagnostics) || exit 1
tshark --version | head -1
# shellcheck disable=SC2086 # TCPDUMP is a command with its arguments.
# The shell of the user writes the file, so tshark can read it when tcpdump runs as root.
${TCPDUMP:-tcpdump} -i "${LOOPBACK:-lo}" -U -w - tcp > "$OUT/tcp.pcap" 2> "$OUT/tcpdump.log" &
for _ in $(seq 50); do
	grep -q 'listening on' "$OUT/tcpdump.log" && break
	sleep 0.1
done
mkdir "$OUT/files"
if ! "$ROOT/target/debug/examples/diagnostics" "$OUT/files" > "$OUT/log" 2>&1; then
	echo "CHECK example FAIL $(tr '\n' ';' < "$OUT/log")"
	exit 1
fi
# tcpdump writes each packet at once (-U): it ends after the last one.
sleep 1
kill %1
wait
QUIC=$(sed -n 's/^QUIC //p' "$OUT/log")
TCP=$(sed -n 's/^TCP //p' "$OUT/log")
KEYS="$OUT/files/keys.log"
FAILED=0
# Counts the packets of capture $1 that filter $2 shows, with the options that follow.
count() {
	local file=$1 filter=$2
	shift 2
	tshark -n -r "$file" "$@" -Y "$filter" 2> /dev/null | wc -l | tr -d ' '
}
# Passes when $2 is at least 1 and $3 is 0.
check() {
	if [ "$2" -ge 1 ] && [ "$3" -eq 0 ]; then
		echo "CHECK $1 PASS $2 with the key log, $3 without"
	else
		echo "CHECK $1 FAIL $2 with the key log, $3 without"
		FAILED=1
	fi
}
QUIC_AS=(-d "udp.port==$QUIC,quic")
TCP_AS=(-d "tcp.port==$TCP,tls")
check quic-stream \
	"$(count "$OUT/files/capture.pcap" quic.stream.stream_id "${QUIC_AS[@]}" -o "tls.keylog_file:$KEYS")" \
	"$(count "$OUT/files/capture.pcap" quic.stream.stream_id "${QUIC_AS[@]}")"
check http3-frame \
	"$(count "$OUT/files/capture.pcap" http3.frame_type "${QUIC_AS[@]}" -o "tls.keylog_file:$KEYS")" \
	"$(count "$OUT/files/capture.pcap" http3.frame_type "${QUIC_AS[@]}")"
# The control of the TCP capture: its ClientHello is plaintext, so it shows with no key log.
HELLOS=$(count "$OUT/tcp.pcap" 'tls.handshake.type == 1' "${TCP_AS[@]}")
if [ "$HELLOS" -ge 1 ]; then
	echo "CHECK tls-capture PASS $HELLOS ClientHello"
else
	echo "CHECK tls-capture FAIL no ClientHello in $(count "$OUT/tcp.pcap" frame) frames:" \
		"$(tr '\n' ';' < "$OUT/tcpdump.log") $(tshark -n -r "$OUT/tcp.pcap" 2>&1 > /dev/null | head -3 | tr '\n' ';')"
	FAILED=1
fi
check tls-certificate \
	"$(count "$OUT/tcp.pcap" 'tls.handshake.type == 11' "${TCP_AS[@]}" -o "tls.keylog_file:$KEYS")" \
	"$(count "$OUT/tcp.pcap" 'tls.handshake.type == 11' "${TCP_AS[@]}")"
check tls-http-request \
	"$(count "$OUT/tcp.pcap" 'http.request.method == "GET"' "${TCP_AS[@]}" -o "tls.keylog_file:$KEYS")" \
	"$(count "$OUT/tcp.pcap" 'http.request.method == "GET"' "${TCP_AS[@]}")"
if [ "$FAILED" -ne 0 ] && [ "$HELLOS" -ge 1 ]; then
	# The client random of each ClientHello, and the label and client random of each key log
	# line: no secret.
	tshark -n -r "$OUT/tcp.pcap" "${TCP_AS[@]}" -Y 'tls.handshake.type == 1' -T fields -e tls.handshake.random
	cut -d ' ' -f 1,2 "$KEYS"
	tshark -n -r "$OUT/tcp.pcap" "${TCP_AS[@]}" -o "tls.keylog_file:$KEYS" -Y tls -T fields -e frame.number \
		-e tls.record.content_type -e tls.handshake.type 2> /dev/null | head -20
fi
SUMS=(-o ip.check_checksum:TRUE -o udp.check_checksum:TRUE "${QUIC_AS[@]}")
check checksums \
	"$(count "$OUT/files/capture.pcap" 'udp.checksum.status == "Good" && ip.checksum.status == "Good"' "${SUMS[@]}")" \
	"$(count "$OUT/files/capture.pcap" 'udp.checksum.status == "Bad" || ip.checksum.status == "Bad" || _ws.malformed' "${SUMS[@]}")"
if python3 -I - "$OUT/files/client.sqlog" > "$OUT/qlog" 2>&1 << 'EOF'; then
import json, sys
data = open(sys.argv[1], 'rb').read()
assert data.startswith(b'\x1e'), 'a JSON text sequence starts with RS'
records = [json.loads(record) for record in data.split(b'\x1e')[1:]]
header = records[0]
assert header['file_schema'] == 'urn:ietf:params:qlog:file:sequential'
assert header['serialization_format'] == 'application/qlog+json-seq'
assert header['trace']['vantage_point'] == {'type': 'client'}
names = set()
for event in records[1:]:
    assert isinstance(event['time'], (int, float)) and isinstance(event['data'], dict), event
    names.add(event['name'])
assert len({event['group_id'] for event in records[1:]}) == 1, 'one connection'
wanted = {'quic:connection_started', 'quic:parameters_set', 'quic:packet_sent', 'quic:packet_received',
          'quic:recovery_metrics_updated', 'quic:connection_closed', 'http3:parameters_set',
          'http3:stream_type_set', 'http3:frame_created', 'http3:frame_parsed'}
assert wanted <= names, wanted - names
print(len(records) - 1, 'events')
EOF
	echo "CHECK qlog PASS $(cat "$OUT/qlog")"
else
	echo "CHECK qlog FAIL $(tr '\n' ';' < "$OUT/qlog")"
	FAILED=1
fi
exit $FAILED
