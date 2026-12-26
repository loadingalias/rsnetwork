#!/usr/bin/env bash
# Runs the QUIC interop runner (N315) with the rsnetwork endpoint on an E1 host: Ubuntu 26.04 on
# x86_64, with sudo. It installs Docker, tshark, and the Python modules of the runner, builds
# `quic_runner` as a static binary and its image, and runs the QUIC and HTTP/3 cases in
# three steps: rsnetwork against itself, each peer as the client of the rsnetwork server, and the
# rsnetwork client against each peer as the server. It prints the digest of each image, one `CELL`
# line for each cell, and for each failed cell the end of the output of the runner and the endpoints.
#
#   PEERS  the peers, default "quinn,quic-go,ngtcp2"
#   CASES  the cases of the runner. Use CASES=http3 STEPS="server client" for N405.
#   STEPS  the steps, default "self server client"
#   WORK   the work directory, default ~/quic-interop
#   KEEP   a directory: each failed cell copies its logs, traces, keys, and qlogs to
#          KEEP/<step>/<server>_<client>/<case>
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
WORK=${WORK:-$HOME/quic-interop}
PEERS=${PEERS:-quinn,quic-go,ngtcp2}
STEPS=${STEPS:-self server client}
# The cases of TESTCASES_QUIC at the pin. The endpoint leaves v2 to the runner as unsupported.
CASES=${CASES:-handshake,transfer,longrtt,chacha20,multiplexing,retry,resumption,zerortt,http3,blackhole,keyupdate,ecn,amplificationlimit,handshakeloss,transferloss,handshakecorruption,transfercorruption,ipv6,v2,rebind-port,rebind-addr,connectionmigration}
# The runner has no release: this is its `master` of 2026-12-10.
RUNNER=75fb917a53bb0fd99b5989ac8b2971cad7c164f9
IMAGE=rsnetwork-quic-runner:local

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	docker.io docker-compose-v2 tshark python3-venv git ca-certificates > /dev/null
sudo modprobe ip6table_filter
# The hq server of ngtcp2 keeps each file that it serves open, and multiplexing serves 1,999.
echo '{"default-ulimits":{"nofile":{"Name":"nofile","Soft":65536,"Hard":65536}}}' | sudo tee /etc/docker/daemon.json > /dev/null
sudo systemctl restart docker
docker --version && docker compose version && tshark --version | head -1

mkdir -p "$WORK/image"
cd "$ROOT" || exit 1
cargo build --locked --release -p rsnetwork-tokio --example quic_runner --target x86_64-unknown-linux-musl || exit 1
cp target/x86_64-unknown-linux-musl/release/examples/quic_runner rsnetwork-tokio/tests/quic/run_endpoint.sh \
	rsnetwork-tokio/tests/quic/Dockerfile "$WORK/image/"
chmod 755 "$WORK/image/quic_runner" "$WORK/image/run_endpoint.sh"
sudo docker build -q -t "$IMAGE" "$WORK/image" || exit 1

cd "$WORK" || exit 1
if [ ! -d runner ]; then
	git clone -q https://github.com/quic-interop/quic-interop-runner runner
fi
git -C runner checkout -q "$RUNNER"
[ "$(git -C runner rev-parse HEAD)" = "$RUNNER" ] || exit 1
python3 -m venv venv
venv/bin/pip install -q -r runner/requirements.txt
# The runner reads its implementations from this file.
venv/bin/python - "$IMAGE" << 'PY'
import json, sys
path = "runner/implementations_quic.json"
table = json.load(open(path))
table["rsnetwork"] = {"image": sys.argv[1], "url": "https://github.com/loadingalias/rsnetwork", "role": "both"}
json.dump(table, open(path, "w"), indent=2)
PY

echo "IMAGE rsnetwork $(sudo docker image inspect --format '{{.Id}}' "$IMAGE")"
echo "NOFILE $(sudo docker run --rm --entrypoint sh "$IMAGE" -c 'ulimit -n')"
for peer in sim ${PEERS//,/ }; do
	image=$(venv/bin/python -c 'import json,sys; t=json.load(open("runner/implementations_quic.json")); print("martenseemann/quic-network-simulator" if sys.argv[1]=="sim" else t[sys.argv[1]]["image"])' "$peer")
	sudo docker pull -q "$image" > /dev/null || exit 1
	echo "IMAGE $peer $(sudo docker image inspect --format '{{index .RepoDigests 0}}' "$image")"
done

# One step of the matrix: $1 names it, $2 the servers, and $3 the clients. It prints one line for
# each cell, and the end of the output of the runner and of each endpoint for a failed cell.
failed=0
step() {
	echo "STEP $1: servers $2, clients $3"
	# The runner refuses the log directory of an earlier run on this host.
	sudo rm -rf "$WORK/logs-$1" "$WORK/$1.json"
	(cd runner && sudo ../venv/bin/python -u run.py -s "$2" -c "$3" -t "$CASES" -l "$WORK/logs-$1" -j "$WORK/$1.json" \
		--no-auto-unsupported rsnetwork) || failed=1
	sudo chown -R "$(id -u)" "$WORK/logs-$1" "$WORK/$1.json" 2> /dev/null
	venv/bin/python - "$WORK/$1.json" "$WORK/logs-$1" "${KEEP:-}" "$1" "$2" "$3" "$CASES" << 'PY' || failed=1
import json, pathlib, shutil, sys
out = json.load(open(sys.argv[1]))
pairs = [(server, client) for client in out["clients"] for server in out["servers"]]
expected = {(s, c) for s in sys.argv[5].split(",") for c in sys.argv[6].split(",")}
if set(pairs) != expected or not pairs:
    sys.exit("the runner omitted a requested pair")
failed = False
for (server, client), cells in zip(pairs, out["results"], strict=True):
    if "http3" in sys.argv[7].split(",") and [c["result"] for c in cells if c["name"] == "http3"] != ["succeeded"]:
        print("HTTP/3 did not pass for", server, client)
        failed = True
    for cell in cells:
        print("CELL", server, client, cell["name"], cell["result"])
        if cell["result"] != "failed":
            continue
        failed = True
        logs = pathlib.Path(sys.argv[2]) / f"{server}_{client}" / cell["name"]
        if sys.argv[3]:
            shutil.copytree(logs, pathlib.Path(sys.argv[3]) / sys.argv[4] / f"{server}_{client}" / cell["name"])
        for name, lines in (("output.txt", 30), ("server/log.txt", 12), ("client/log.txt", 12)):
            log = logs / name
            if log.is_file():
                print(f"--- {server}_{client}/{cell['name']}/{name}")
                print("\n".join(log.read_text(errors="replace").splitlines()[-lines:]))
sys.exit(int(failed))
PY
}
for name in $STEPS; do
	case $name in
		self) step self rsnetwork rsnetwork ;;
		server) step server rsnetwork "$PEERS" ;;
		client) step client "$PEERS" rsnetwork ;;
		*) echo "Unknown step: $name" >&2; exit 1 ;;
	esac
done
exit $failed
