"""Records the answers of tests/dns_recorded.rs from a public resolver (N503).

For each question, it asks Cloudflare's DNS over HTTPS (RFC 8484) for the wire message and for its
JSON form, whose `data` fields are Cloudflare's presentation of each record. The test parses the
wire message with rsnetwork and compares the records with that presentation: the expected values do
not come from the code under test. The questions name public domains only. It uses the Python
standard library. Run it from the repository root: python3 -I tests/dns/record.py
"""

import base64
import json
import pathlib
import struct
import urllib.request

RESOLVER = "https://cloudflare-dns.com/dns-query"
OUT = pathlib.Path("tests/dns/recorded")
TYPES = {"A": 1, "AAAA": 28, "HTTPS": 65}
QUESTIONS = [
    ("crypto.cloudflare.com", "HTTPS"),
    ("cloudflare.com", "HTTPS"),
    ("example.com", "A"),
    ("example.com", "AAAA"),
    ("www.apple.com", "A"),
    ("nxdomain.invalid", "A"),
]


def query(name, kind):
    """A query with ID 0 (RFC 8484, section 4.1), recursion desired, and an EDNS(0) record."""
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    header = struct.pack(">HHHHHH", 0, 0x0100, 1, 0, 0, 1)
    edns = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"
    return header + labels + struct.pack(">HH", TYPES[kind], 1) + edns


def fetch(url, accept):
    request = urllib.request.Request(url, headers={"accept": accept, "user-agent": "rsnetwork-tests"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.read()


def agree(message, shown):
    """Whether the wire message holds each ECH configuration of the JSON form. The resolver rotates
    them, and its two forms can come from caches of two rotations."""
    for answer in shown.get("Answer", []):
        for field in answer["data"].split(" "):
            if field.startswith("ech=") and base64.b64decode(field[4:]) not in message:
                return False
    return True


lines = []
for name, kind in QUESTIONS:
    wire = query(name, kind)
    encoded = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
    for _ in range(5):
        message = fetch(f"{RESOLVER}?dns={encoded}", "application/dns-message")
        shown = json.loads(fetch(f"{RESOLVER}?name={name}&type={kind}", "application/dns-json"))
        if agree(message, shown):
            break
    else:
        raise SystemExit(f"the two forms of {name} {kind} disagree in 5 tries")
    stem = f"{name}-{kind}"
    (OUT / f"{stem}.bin").write_bytes(message)
    for answer in shown.get("Answer", []):
        lines.append(f"{stem}\t{answer['name']}\t{answer['type']}\t{answer['data']}")
    lines.append(f"{stem}\tstatus\t{shown['Status']}")
(OUT / "expected.tsv").write_text("\n".join(lines) + "\n")
print(f"recorded {len(QUESTIONS)} answers")
