"""Fetch, check, and measure the HPACK, QPACK, Huffman, and HTTP/1.1 rivals against rsnetwork on this host.

`quick` gives a direction in a few minutes: one pair of processes with short cases. `measure` gives
the six pairs of the protocol-kernel rule, for the lead claim of a kernel. `quick --cycles` times
each case in the CPU cycles of its process, which the load of other processes does not change, so
it gives a direction on a loaded macOS host.
"""

import argparse
import json
import math
import os
import shutil
import statistics
import subprocess
import tarfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCES = HERE / "target" / "src"
# Each rival at a pinned commit. Git checks the content against the commit ID. nghttp2 and nghttp3
# also decode the output of each encoder for its check.
RIVALS = {
    "cursed-http": ("https://github.com/public/cursed-http.git", "5e10ca8a31c04868a4c74d8cd901dbad941e03eb"),
    "ls-hpack": ("https://github.com/litespeedtech/ls-hpack.git", "cf0f70dd10b352194c97448eb5d00b4aa484f531"),
    "ls-qpack": ("https://github.com/litespeedtech/ls-qpack.git", "a80aaa1a0292c1bc6c47259b29828a3cf1e67120"),
    "nghttp2": ("https://github.com/nghttp2/nghttp2.git", "80dcb8140af050fac91a7e6af4fc6dd013404bd1"),
    "nghttp3": ("https://github.com/ngtcp2/nghttp3.git", "dc83309ca5fd2beb91cc5c030a2d30525e9f2a00"),
    "nghttp3/lib/sfparse": ("https://github.com/ngtcp2/sfparse.git", "4b313cfd2e1b389ae632b36dcd50402307289af2"),
    # The HTTP/1.1 parsers (N816). cursed-http above has the third one, `fbparse.h`.
    "picohttpparser": ("https://github.com/h2o/picohttpparser.git", "dd573d8fa9264c646a400e96ce9f07dea6f156e4"),
    "lightning": ("https://github.com/softwaredc/lightning.git", "7b3b0cb1cb59a1740b2a26e1bb3997d316c4f95a"),
    # Bun's HPACK codec in safe Rust, from its unmerged pull request #46670, with the two items of Bun
    # that it builds on. Only these paths of the large repository.
    "bun": ("https://github.com/oven-sh/bun.git", "1f2563274dedc550f632d31cda3b9e3df42e78f3",
            ["src/hpack/", "src/wyhash/lib.rs", "src/bun_core/comptime_string_map.rs",
             "src/bun_core_macros/comptime_string_map.rs"]),
}
NAMES = ("rsnetwork", "hpack.h", "ls", "nghttp", "bun")
PAIRS = 6
T_975 = 2.5706  # two-sided 95%, five degrees of freedom


def git(*args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True, stdout=subprocess.DEVNULL)


def head(path):
    """The commit that the checkout at `path` holds."""
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True).stdout.strip()


def fetch():
    for name, (url, commit, *paths) in RIVALS.items():
        path = SOURCES / name
        if (path / ".git").exists() and head(path) == commit:
            continue
        path.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=path)
        if paths:
            git("sparse-checkout", "set", "--no-cone", *paths[0], cwd=path)
        git("fetch", "-q", "--depth", "1", *(["--filter=blob:none"] if paths else []), url, commit, cwd=path)
        git("checkout", "-q", "--force", commit, cwd=path)
        if (have := head(path)) != commit:
            raise SystemExit(f"{name}: fetched {have}, expected {commit}")
        print(name, commit[:12], flush=True)


def build(feature=None, *, default_cpu=False):
    """The timed program; with the feature `count`, the program that counts the bytes that each codec
    holds; with the feature `cycles`, the program that times in cycles."""
    target = HERE / "target" / feature if feature else HERE / "target"
    flags = "" if default_cpu else "-Ctarget-cpu=native"
    env = dict(os.environ, RUSTUP_AUTO_INSTALL="0", RUSTFLAGS=flags, CARGO_TARGET_DIR=str(target))
    command = ["cargo", "build", "--locked", "--release", *(["--features", feature] if feature else [])]
    subprocess.run(command, cwd=HERE, env=env, check=True)
    return target / "release" / "rsnetwork-rivals"


def corpus():
    """The corpus of the kernel benches, extracted again after each change of its archive."""
    archive = ROOT / "benches" / "kernels" / "corpus.tar.gz"
    path = HERE / "target" / "corpus"
    if not path.exists() or path.stat().st_mtime < archive.stat().st_mtime:
        shutil.rmtree(path, ignore_errors=True)
        with tarfile.open(archive) as tar:
            tar.extractall(path, filter="data")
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


def run(binary, home, first, filter_, cpu, quick=False):
    """One process, on logical CPU `cpu` if it is set: the medians of its cases, and its SKIP, HELD,
    INUSE, and OUTPUT lines."""
    env = dict(os.environ, RIVALS_CORPUS=str(corpus()), RIVALS_FILTER=filter_, CRITERION_HOME=str(home))
    if quick:
        env["RIVALS_QUICK"] = "1"
    pin = [] if cpu is None else ["taskset", "-c", str(cpu)]
    out = subprocess.run([*pin, binary, first], env=env, check=True, capture_output=True, text=True)
    notes = [line for line in out.stdout.splitlines() if line.startswith(("SKIP", "HELD", "INUSE", "OUTPUT"))]
    return medians(home), notes


def check(cpu, default_cpu=False):
    """Each field check and byte count, with no time."""
    _, notes = run(build("count", default_cpu=default_cpu), HERE / "target" / "check", "rsnetwork", "^$", cpu)
    print(*notes, sep="\n", flush=True)
    return notes


def quick(filter_, cpu, cycles, default_cpu=False):
    """One pair with short cases, at once: a direction, not a claim."""
    binary = build("cycles" if cycles else None, default_cpu=default_cpu)
    work = HERE / "target" / "quick" / time.strftime("%Y%m%dT%H%M%S")
    pair = [run(binary, work / first, first, filter_, cpu, quick=True) for first in ("rsnetwork", "rivals")]
    report([[medians_ for medians_, _ in pair]], pair[0][1], "cycles" if cycles else "ns")


def measure(filter_, cpu, default_cpu=False):
    notes = check(cpu, default_cpu)
    binary = build(default_cpu=default_cpu)
    work = HERE / "target" / "runs" / time.strftime("%Y%m%dT%H%M%S")
    pairs, attempt = [], 0
    while len(pairs) < PAIRS:
        while busy(6):
            time.sleep(10)
        runs = []
        for first in (("rsnetwork", "rivals") if len(pairs) % 2 == 0 else ("rivals", "rsnetwork")):
            runs.append(run(binary, work / f"{attempt}-{first}", first, filter_, cpu)[0])
        attempt += 1
        if busy(8):
            print("pair", len(pairs) + 1, "discarded: load", round(os.getloadavg()[0], 2), flush=True)
            continue
        pairs.append(runs)
        print("pair", len(pairs), "done, load", round(os.getloadavg()[0], 2), flush=True)
    (work / "results.json").write_text(json.dumps(
        {"rust_cpu": "default" if default_cpu else "native",
         "pairs": [[{f"{g}|{n}": v for (g, n), v in run.items()} for run in pair] for pair in pairs], "notes": notes},
        indent=1))
    report(pairs, notes)
    print("Results", work / "results.json")


def verdict(low):
    """The protocol-kernel rule: a win above 1.00, a loss of at most 3% at 0.97 or above."""
    return "win" if low > 1.0 else "within 3%" if low >= 0.97 else "loss"


def report(pairs, notes, unit="ns"):
    """With six pairs, the ratio, its 95% interval, and the verdict of the rule. With one pair, the
    ratio and the ratios of its two processes. Each time is in `unit` for each element."""
    gm = lambda xs: math.exp(statistics.mean(math.log(x) for x in xs))
    print(f"{'case':30} {'rival':11} {'rsnetwork ' + unit:>17} {'rival ' + unit:>13} {'rival/ours':>10}")
    for case, rival in sorted({(g, n) for run in pairs[0] for (g, n) in run if n != "rsnetwork"}):
        logs = [statistics.mean(math.log(run[(case, rival)] / run[(case, "rsnetwork")]) for run in pair) for pair in pairs]
        ours = gm([run[(case, "rsnetwork")] for pair in pairs for run in pair])
        theirs = gm([run[(case, rival)] for pair in pairs for run in pair])
        mean = statistics.mean(logs)
        if len(pairs) > 1:
            half = T_975 * statistics.stdev(logs) / math.sqrt(len(logs))
            low, high = math.exp(mean - half), math.exp(mean + half)
            tail = f"[{low:.3f}, {high:.3f}] {verdict(low)}"
        else:
            each = sorted(run[(case, rival)] / run[(case, "rsnetwork")] for run in pairs[0])
            tail = f"({each[0]:.3f} to {each[1]:.3f})"
        print(f"{case:30} {rival:11} {ours:17.2f} {theirs:13.2f} {math.exp(mean):10.3f} {tail}")
    metrics = {}
    for line in notes:
        if line.startswith("SKIP"):
            print(line)
        else:
            kind, case, name, value = line.split()
            metrics.setdefault((kind, case), {})[name] = int(value)
    print(f"{'bytes':6} {'case':30}" + "".join(f"{n:>10}" for n in NAMES))
    for (kind, case), row in sorted(metrics.items()):
        print(f"{kind:6} {case:30}" + "".join(f"{row.get(n, ''):>10}" for n in NAMES))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("fetch", "check", "quick", "measure"))
    parser.add_argument("--filter", default="", help="Criterion case filter (regular expression)")
    parser.add_argument("--cpu", type=int, help="the logical CPU of each process, with taskset (Linux)")
    parser.add_argument("--cycles", action="store_true", help="quick only: time in CPU cycles of the process (macOS)")
    parser.add_argument("--default-cpu", action="store_true", help="use the default Rust target CPU and keep C rivals native")
    args = parser.parse_args()
    if args.cycles and args.mode != "quick":
        parser.error("--cycles is for quick only")
    if args.mode == "fetch":
        fetch()
    elif args.mode == "check":
        check(args.cpu, args.default_cpu)
    elif args.mode == "quick":
        quick(args.filter, args.cpu, args.cycles, args.default_cpu)
    else:
        measure(args.filter, args.cpu, args.default_cpu)


if __name__ == "__main__":
    main()
