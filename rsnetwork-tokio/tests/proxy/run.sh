#!/usr/bin/env bash
# Runs the proxy interop of N520: Squid (HTTP forward and CONNECT) and Dante (SOCKS5) on loopback,
# each with the login n520/secret, and the ignored Tokio test of `tests/auto/environment.rs`.
# Run it only on an ephemeral Ubuntu 26.04 host: it installs packages, adds a system user, and
# maps server.test to 127.0.0.1 in /etc/hosts, so that each proxy resolves the origin.
set -uo pipefail
ROOT=$(git rev-parse --show-toplevel)
OUT=$(mktemp -d) || exit 1
cleanup() {
	sudo pkill -x squid 2>/dev/null
	sudo pkill -x danted 2>/dev/null
	sudo rm -rf -- "$OUT"
}
trap cleanup EXIT
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q squid dante-server > /dev/null || exit 1
# The packages start their own services on the same ports.
sudo systemctl disable --now squid danted 2> /dev/null
grep -q ' server.test$' /etc/hosts || echo '127.0.0.1 server.test' | sudo tee -a /etc/hosts > /dev/null
id n520 > /dev/null 2>&1 || sudo useradd -M -s /usr/sbin/nologin n520 || exit 1
echo 'n520:secret' | sudo chpasswd || exit 1
# Squid and Dante drop to their own users, which write their logs here.
chmod 777 "$OUT"
printf 'n520:%s\n' "$(openssl passwd -apr1 secret)" > "$OUT/passwd"
cat > "$OUT/squid.conf" << EOF
http_port 127.0.0.1:3128
auth_param basic program /usr/lib/squid/basic_ncsa_auth $OUT/passwd
auth_param basic realm n520
acl loopback src 127.0.0.1/32
acl login proxy_auth REQUIRED
http_access allow loopback login
http_access deny all
cache deny all
pid_filename none
access_log stdio:$OUT/squid-access.log
cache_log $OUT/squid-cache.log
coredump_dir $OUT
EOF
cat > "$OUT/danted.conf" << EOF
logoutput: $OUT/danted.log
internal: 127.0.0.1 port = 1080
external: 127.0.0.1
socksmethod: username
clientmethod: none
user.privileged: root
user.unprivileged: nobody
client pass {
	from: 127.0.0.0/8 to: 0.0.0.0/0
}
socks pass {
	from: 127.0.0.0/8 to: 0.0.0.0/0
	command: connect
	socksmethod: username
}
EOF
sudo squid -k parse -f "$OUT/squid.conf" > /dev/null 2>&1 || { sudo squid -k parse -f "$OUT/squid.conf"; exit 1; }
sudo squid -N -f "$OUT/squid.conf" &
sudo danted -f "$OUT/danted.conf" &
for port in 3128 1080; do
	for _ in $(seq 100); do
		(exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null && break
		sleep 0.1
	done
	(exec 3<> "/dev/tcp/127.0.0.1/$port") 2> /dev/null || { echo "No proxy on port $port"; exit 1; }
done
echo "PROXY $(squid -v | head -1)"
echo "PROXY $(danted -v 2>&1 | head -1)"
cd "$ROOT" || exit 1
cargo nextest run --locked -p rsnetwork-tokio --all-features --test auto --run-ignored only --no-capture \
	-E 'test(environment::independent_proxies)'
status=$?
# The proxies own their logs.
echo "Squid access log lines: $(sudo cat "$OUT/squid-access.log" | wc -l)"
echo "Squid CONNECT lines: $(sudo grep -c CONNECT "$OUT/squid-access.log")"
sudo tail -3 "$OUT/danted.log"
exit "$status"
