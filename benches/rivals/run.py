"""Fetch, check, and measure the HPACK, QPACK, and Huffman rivals against rsnetwork on this host."""

import argparse
import hashlib
import io
import json
import math
import os
import statistics
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCES = HERE / "target" / "src"
# Each rival at a pinned commit. Git checks the content against the commit ID.
RIVALS = {
    "cursed-http": ("https://github.com/public/cursed-http.git", "5e10ca8a31c04868a4c74d8cd901dbad941e03eb"),
    "ls-hpack": ("https://github.com/litespeedtech/ls-hpack.git", "cf0f70dd10b352194c97448eb5d00b4aa484f531"),
    "ls-qpack": ("https://github.com/litespeedtech/ls-qpack.git", "a80aaa1a0292c1bc6c47259b29828a3cf1e67120"),
    "nghttp2": ("https://github.com/nghttp2/nghttp2.git", "80dcb8140af050fac91a7e6af4fc6dd013404bd1"),
    "nghttp3": ("https://github.com/ngtcp2/nghttp3.git", "dc83309ca5fd2beb91cc5c030a2d30525e9f2a00"),
    "nghttp3/lib/sfparse": ("https://github.com/ngtcp2/sfparse.git", "4b313cfd2e1b389ae632b36dcd50402307289af2"),
    "h2o": ("https://github.com/h2o/h2o.git", "d3e43fcf00c3e6b17826b95d2d362d646185918a"),
}
# h2 from crates.io: its version and the SHA-256 of its package.
H2 = ("0.4.21", "b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8")


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL)


def fetch():
    for name, (url, commit) in RIVALS.items():
        path = SOURCES / name
        head = path / ".git"
        if head.exists():
            have = subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True).stdout
            if have.strip() == commit:
                continue
        path.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=path)
        git("fetch", "-q", "--depth", "1", url, commit, cwd=path)
        git("checkout", "-q", "--force", commit, cwd=path)
        have = subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True).stdout
        if have.strip() != commit:
            raise SystemExit(f"{name}: fetched {have.strip()}, expected {commit}")
        print(name, commit[:12], flush=True)
    # h2 keeps its HPACK codec private, also with its `unstable` feature, so `h2/` compiles the
    # files of its release. The checksum is the one that crates.io publishes for the package.
    copy = SOURCES / f"h2-{H2[0]}"
    if not (copy / "ext.rs").exists():
        url = f"https://static.crates.io/crates/h2/h2-{H2[0]}.crate"
        package = urllib.request.urlopen(url).read()
        if hashlib.sha256(package).hexdigest() != H2[1]:
            raise SystemExit(f"h2 {H2[0]}: the checksum differs from crates.io")
        prefix = f"h2-{H2[0]}/src/"
        with tarfile.open(fileobj=io.BytesIO(package)) as archive:
            for member in archive.getmembers():
                name = member.name.removeprefix(prefix)
                if member.isfile() and (name == "ext.rs" or name.startswith("hpack/") and not name.startswith("hpack/test/")):
                    (copy / name).parent.mkdir(parents=True, exist_ok=True)
                    (copy / name).write_bytes(archive.extractfile(member).read())
        print("h2", H2[0], flush=True)


FAMILIES = ("hpack.h", "ls", "nghttp", "h2o", "h2")
PAIRS = 6
T_975 = 2.5706  # two-sided 95%, five degrees of freedom


def build(count=False):
    """The timed program, or the program that counts the bytes that each codec holds."""
    target = HERE / "target" / "count" if count else HERE / "target"
    env = dict(os.environ, RUSTUP_AUTO_INSTALL="0", RUSTFLAGS="-Ctarget-cpu=native", CARGO_TARGET_DIR=str(target))
    command = ["cargo", "build", "--locked", "--release", *(["--features", "count"] if count else [])]
    subprocess.run(command, cwd=HERE, env=env, check=True)
    return target / "release" / "rsnetwork-rivals"


def corpus():
    path = HERE / "target" / "corpus"
    if not path.exists():
        with tarfile.open(ROOT / "benches" / "kernels" / "corpus.tar.gz") as archive:
            archive.extractall(path, filter="data")
    return path


def busy(load):
    """Another compiler runs, or the load is too high for a timed process."""
    return subprocess.run(["pgrep", "-x", "rustc"], capture_output=True).returncode == 0 or os.getloadavg()[0] >= load


def medians(home):
    rows = {}
    for file in home.rglob("new/estimates.json"):
        case = json.loads(file.with_name("benchmark.json").read_text())
        rows[(case["group_id"], case["function_id"])] = (
            json.loads(file.read_text())["median"]["point_estimate"] / case["throughput"]["Elements"])
    return rows


def run(binary, data, home, first, families, filter_, cpu):
    """One process, on logical CPU `cpu` if it is set: the medians of its cases, and its SKIP, HELD, and
    OUTPUT lines."""
    env = dict(os.environ, RIVALS_CORPUS=str(data), RIVALS_FILTER=filter_, CRITERION_HOME=str(home))
    pin = [] if cpu is None else ["taskset", "-c", str(cpu)]
    out = subprocess.run([*pin, binary, first, *families], env=env, check=True, capture_output=True, text=True)
    notes = [line for line in out.stdout.splitlines() if line.startswith(("SKIP", "HELD", "OUTPUT"))]
    return medians(home), notes


def check(families, cpu):
    """Each field check and byte count, with no time."""
    _, notes = run(build(count=True), corpus(), HERE / "target" / "check", "rsnetwork", families, "^$", cpu)
    print(*notes, sep="\n", flush=True)
    return notes


def measure(families, filter_, cpu):
    notes = check(families, cpu)
    binary, data = build(), corpus()
    work = HERE / "target" / "runs" / time.strftime("%Y%m%dT%H%M%S")
    pairs, attempt = [], 0
    while len(pairs) < PAIRS:
        while busy(6):
            time.sleep(10)
        runs = []
        for first in (("rsnetwork", "rivals") if len(pairs) % 2 == 0 else ("rivals", "rsnetwork")):
            runs.append(run(binary, data, work / f"{attempt}-{first}", first, families, filter_, cpu)[0])
        attempt += 1
        if busy(8):
            print("pair", len(pairs) + 1, "discarded: load", round(os.getloadavg()[0], 2), flush=True)
            continue
        pairs.append(runs)
        print("pair", len(pairs), "done, load", round(os.getloadavg()[0], 2), flush=True)
    (work / "results.json").write_text(json.dumps(
        {"pairs": [[{f"{g}|{n}": v for (g, n), v in run.items()} for run in pair] for pair in pairs], "notes": notes},
        indent=1))
    report(pairs, notes)
    print("Results", work / "results.json")


def verdict(low):
    """The protocol-kernel rule: a win above 1.00, a loss of at most 3% at 0.97 or above."""
    return "win" if low > 1.0 else "within 3%" if low >= 0.97 else "loss"


def report(pairs, notes):
    gm = lambda xs: math.exp(statistics.mean(math.log(x) for x in xs))
    print(f"{'case':30} {'rival':8} {'rsnetwork ns':>13} {'rival ns':>11} {'rival/ours':>10} {'95% interval':>16} verdict")
    for case, rival in sorted({(g, n) for run in pairs[0] for (g, n) in run if n != "rsnetwork"}):
        logs = [statistics.mean(math.log(run[(case, rival)] / run[(case, "rsnetwork")]) for run in pair) for pair in pairs]
        mean, half = statistics.mean(logs), T_975 * statistics.stdev(logs) / math.sqrt(len(logs))
        ours = gm([run[(case, "rsnetwork")] for pair in pairs for run in pair])
        theirs = gm([run[(case, rival)] for pair in pairs for run in pair])
        low, high = math.exp(mean - half), math.exp(mean + half)
        print(f"{case:30} {rival:8} {ours:13.2f} {theirs:11.2f} {math.exp(mean):10.3f} [{low:.3f}, {high:.3f}] {verdict(low)}")
    metrics = {}
    for line in notes:
        if line.startswith("SKIP"):
            print(line)
        else:
            kind, case, name, value = line.split()
            metrics.setdefault((kind, case), {})[name] = int(value)
    names = ["rsnetwork", *FAMILIES]
    print(f"{'bytes':6} {'case':30}" + "".join(f"{n:>10}" for n in names))
    for (kind, case), row in sorted(metrics.items()):
        print(f"{kind:6} {case:30}" + "".join(f"{row.get(n, ''):>10}" for n in names))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("fetch", "check", "measure"))
    parser.add_argument("families", nargs="*", default=FAMILIES, help="rivals to measure")
    parser.add_argument("--filter", default="", help="Criterion case filter (regular expression)")
    parser.add_argument("--cpu", type=int, help="the logical CPU of each process, with taskset (Linux)")
    args = parser.parse_args()
    if args.mode == "fetch":
        fetch()
    elif args.mode == "check":
        check(args.families, args.cpu)
    else:
        measure(args.families, args.filter, args.cpu)


if __name__ == "__main__":
    main()
