#!/usr/bin/env bash
# Runs WebSockets against independent peers (N610): the core cases of the Autobahn suite against the
# client and the server over HTTP/1.1, Hypercorn as the server of each version, and the client of
# aioquic over HTTP/3. Chrome over HTTP/2 is a cell of `tests/h2/run.sh`. Run it from the repository,
# on Ubuntu 26.04 on x86_64. Each download has a digest, and each peer uses loopback only.
set -euo pipefail
ROOT=$(git rev-parse --show-toplevel)
OUT=$(mktemp -d)
IMAGE=crossbario/autobahn-testsuite@sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074
trap 'kill $(jobs -p) 2> /dev/null; sudo docker rm -f autobahn > /dev/null 2>&1; sudo rm -rf "$OUT"' EXIT

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends docker.io python3-venv > /dev/null
sudo docker pull -q "$IMAGE"
cd "$OUT"
python3 -m venv venv
venv/bin/pip install -q --only-binary :all: --require-hashes -r /dev/stdin << EOF
aioquic==1.9.3 --hash=sha256:c33f516ac387fef66e699a0e9583b2f03353d921abc7f011d4403148a3323da6
attrs==26.1.0 --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309
certifi==2026.11.20 --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f
cffi==2.1.1 --hash=sha256:b0431303acaea1089ad4b3e9ce4e6518193def1118d4073ca848635ee4ea2e96
cryptography==51.0.1 --hash=sha256:17805e0fa1d90997b0841d4091e7f96b333af9ad5807f6dfee3ea2e630f5ed54
h11==0.16.0 --hash=sha256:63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86
h2==4.4.1 --hash=sha256:0e25f1462b23c9cb82d9eb02e28bc706dac2a68cb457c6a0d74d63c8a2a5d0e6
hpack==4.2.0 --hash=sha256:858ac0b02280fa582b5080d68db0899c62a80375e0e5413a74970c5e518b6986
hypercorn==0.18.0 --hash=sha256:225e268f2c1c2f28f6d8f6db8f40cb8c992963610c5725e13ccfcddccb24b1cd
hyperframe==6.1.0 --hash=sha256:b03380493a519fce58ea5af42e4a42317bf9bd425596f7a0835ffce80f1a42e5
priority==2.0.0 --hash=sha256:6f8eefce5f3ad59baf2c080a664037bb4725cd0a790d53d59ab4059288faf6aa
pyasn1==0.6.5 --hash=sha256:4017b0fce125096b8573b39c989fdb1a4b19cf761e683398184550fea0e66587
pyasn1-modules==0.4.2 --hash=sha256:29253a9207ce32b64c3ac6600edc75368f98473906e8fd1043bd6b5b1de2c14a
pycparser==3.12 --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e
pylsqpack==1.1.3 --hash=sha256:4cac49c32d9f455bea012223b8e2bc64e79d4b94eb8a8a7f60a239947b09df97
pyopenssl==26.5.1 --hash=sha256:4bac4bdf7c4a8004318afbf6291b0a67da0ac5c83c70a277215cd7a846f5df1c
service-identity==26.1.0 --hash=sha256:68c32dadbb69135fb951077677e07cd7f6031020f3a8c8f47a28cda8a0742118
wsproto==1.3.2 --hash=sha256:61eea322cdf56e8cc904bd3ad7573359a242ba65688716b0710a5eb12beab584
EOF
curl -fsSL -o client.py https://raw.githubusercontent.com/aiortc/aioquic/1.9.3/examples/http3_client.py
echo "d89b27c072b0f80bcfccd33041a2010a1e9513f63daa154cc0bdedbcd578e69c  client.py" | sha256sum -c --quiet

# Hypercorn sends each message back.
export HYPERCORN=127.0.0.1:8440 AUTOBAHN=127.0.0.1:8441
openssl x509 -inform der -in "$ROOT/tests/tls/server.der" -out server.pem
openssl pkey -inform der -in "$ROOT/tests/tls/server.key.der" -out server.key.pem
cat > echo.py << EOF
async def app(scope, receive, send):
    assert scope["type"] == "websocket"
    await receive()
    await send({"type": "websocket.accept"})
    while (event := await receive())["type"] == "websocket.receive":
        await send({**event, "type": "websocket.send"})
EOF
venv/bin/hypercorn --certfile server.pem --keyfile server.key.pem --bind $HYPERCORN --quic-bind $HYPERCORN echo:app \
	> hypercorn.log 2>&1 &

# Runs Autobahn as $1 with its settings $2 and the Docker options after them. The cases of sections 12
# and 13 need a compression extension, which no end has.
autobahn() {
	echo "{\"outdir\": \"/out/$1\", \"cases\": [\"*\"], \"exclude-cases\": [\"12.*\", \"13.*\"], \"exclude-agent-cases\": {}, $2}" > "$1.json"
	sudo docker run --rm --name autobahn -v "$OUT:/out" "${@:3}" "$IMAGE" wstest -m "$1" -s "/out/$1.json" > "$1.log" 2>&1
}
autobahn fuzzingserver "\"url\": \"ws://$AUTOBAHN\"" -p $AUTOBAHN:8441 &

# The endpoint of the interop runs serves each version on one port.
(cd "$ROOT" && cargo build --locked --quiet -p rsnetwork-tokio --features websocket --example h2_interop)
"$ROOT/target/debug/examples/h2_interop" server 127.0.0.1:8442 "$ROOT/tests/tls" > endpoint.log 2>&1 &

for url in https://$HYPERCORN http://$AUTOBAHN https://127.0.0.1:8442; do
	curl -sk --retry 60 --retry-delay 1 --retry-all-errors -o /dev/null $url ||
		{ echo "no server at $url"; cat ./*.log; exit 1; }
done
(cd "$ROOT" && cargo xtask test --no-fail-fast --run-ignored only -E 'package(rsnetwork-tokio) & binary(websocket)')
sudo docker rm -f autobahn > /dev/null
autobahn fuzzingclient '"servers": [{"agent": "rsnetwork", "url": "wss://127.0.0.1:8442/socket"}]' --network host
venv/bin/python client.py --insecure wss://127.0.0.1:8442/socket | grep -xF '< Hello 1, WebSocket!'

python3 -I - fuzzingserver/index.json fuzzingclient/index.json << EOF
import collections, json, sys

failed = False
for path in sys.argv[1:]:
    cases = {name: (case["behavior"], case["behaviorClose"]) for name, case in json.load(open(path))["rsnetwork"].items()}
    print(path, len(cases), "cases", dict(collections.Counter(cases.values())))
    for name, verdict in cases.items():
        if not set(verdict) <= {"OK", "INFORMATIONAL"}:
            print("FAIL", name, *verdict)
            failed = True
sys.exit(failed)
EOF
