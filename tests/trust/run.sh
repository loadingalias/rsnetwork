#!/usr/bin/env bash
# Runs the trust tests of `tests/trust.rs` (N509) on a Debian or Ubuntu host with sudo, for example
# Ubuntu 26.04 on x86_64. Each step prints one `CASE <name> <expected> <result>` line:
#
#   1. Each test, in a process of its own, in a network namespace with no interface.
#   2. The no-fallback test against a scratch copy whose read of `SSL_CERT_FILE` falls back to the
#      bundle of the distribution: that test must fail.
#   3. The distrust test, after `update-ca-certificates` distrusts the recorded root.
#
# It changes the trust store of the host, so run it only on an ephemeral host.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
ROOT_FILE=mozilla/GlobalSign_Root_CA_-_R3.crt
STATUS=0

# The test binary of `tests/trust.rs` in the target directory $1.
binary() {
	CARGO_TARGET_DIR=$1 cargo test --locked --all-features --test trust --no-run 2>&1 |
		sed -n 's/.*Executable tests\/trust.rs (\(.*\))$/\1/p'
}

# Runs test $2 of binary $1 with no network, and compares its result with $3 (pass or fail).
case_() {
	local result=fail
	sudo unshare --net -- "$1" --exact "$2" ${4:-} > /dev/null 2>&1 && result=pass
	echo "CASE $2 $3 $result"
	[ "$result" = "$3" ] || STATUS=1
}

cd "$ROOT" || exit 1
uname -srm && grep PRETTY_NAME /etc/os-release
echo "namespace links: $(sudo unshare --net -- ip -o link | awk '{print $2}' | tr '\n' ' ')"
sudo unshare --net -- curl -sS -m 5 -o /dev/null https://crates.io 2>&1 | sed 's/^/namespace curl: /'

BIN=$(binary "$ROOT/target")
[ -x "$BIN" ] || { echo "no test binary"; exit 1; }
IGNORED=$("$BIN" --list --ignored 2>/dev/null | sed -n 's/: test$//p')
for name in $("$BIN" --list 2>/dev/null | sed -n 's/: test$//p'); do
	grep -qx "$name" <<< "$IGNORED" || case_ "$BIN" "$name" pass
done

WRONG=/tmp/trust-wrong
rm -rf "$WRONG" && mkdir -p "$WRONG/src"
tar --exclude=./target -cf - . | tar -xf - -C "$WRONG/src"
python3 -I - "$WRONG/src/src/tls/anchors.rs" <<'EOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); t = p.read_text()
old = "        Self::parse(&pem, Source::Environment { file, directories })\n"
assert t.count(old) == 1
p.write_text(t.replace(old, "        append(Path::new(BUNDLES[0]), &mut pem)?;\n" + old))
EOF
WRONG_BIN=$(cd "$WRONG/src" && binary "$WRONG/target")
[ -x "$WRONG_BIN" ] || { echo "no wrong test binary"; exit 1; }
case_ "$WRONG_BIN" ssl_cert_file_replaces_the_anchors_of_the_system_with_no_fallback fail
rm -rf "$WRONG"

grep -qx "$ROOT_FILE" /etc/ca-certificates.conf || { echo "no $ROOT_FILE in /etc/ca-certificates.conf"; exit 1; }
sudo sed -i "s|^$ROOT_FILE\$|!$ROOT_FILE|" /etc/ca-certificates.conf
sudo update-ca-certificates --fresh > /dev/null
echo "root in the bundle after the distrust: $(grep -c -F "$(sed -n 2p tests/trust/root.pem)" /etc/ssl/certs/ca-certificates.crt)"
case_ "$BIN" a_root_that_the_distribution_distrusts_verifies_no_chain pass --ignored
case_ "$BIN" the_bundle_of_the_distribution_verifies_a_recorded_public_chain fail
exit $STATUS
