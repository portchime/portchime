"""Compare end-to-end config check latency on equivalent service catalogs."""

import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter

SERVICES = 1_000
RUNS = 30


def measure(executable, directory):
    start = perf_counter()
    result = subprocess.run(
        [executable, "config", "check"],
        cwd=directory,
        timeout=10,
        check=True,
        capture_output=True,
        text=True,
    )
    elapsed_ms = (perf_counter() - start) * 1000
    if result.stdout != f"Valid configuration ({SERVICES} services)\n" or result.stderr:
        raise SystemExit(f"{executable} returned unexpected config check output")
    return elapsed_ms


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit("Usage: python3 ci/benchmark.py [BASELINE_EXE] CANDIDATE_EXE")
    executables = [Path(arg).resolve() for arg in sys.argv[1:]]
    samples = [[] for _ in executables]
    with tempfile.TemporaryDirectory() as temp:
        config = Path(temp) / "portchime.yaml"
        with config.open("w", encoding="utf-8") as output:
            print("services:", file=output)
            for i in range(SERVICES):
                print(f'  svc{i}: "127.0.0.1:{10000 + i}"', file=output)

        for _ in range(RUNS):
            for executable, times in zip(executables, samples):
                times.append(measure(executable, temp))

    labels = ["Baseline", "Candidate"] if len(samples) == 2 else ["Candidate"]
    for label, times in zip(labels, samples):
        print(
            f"{label} ({len(times)} runs) median {median(times):.3f} ms, "
            f"range {min(times):.3f} to {max(times):.3f} ms"
        )
    if len(samples) == 2:
        before, after = map(median, samples)
        limit = max(before * 1.25, before + 10)
        if after > limit:
            raise SystemExit(f"Candidate median exceeds the {limit:.3f} ms limit")


if __name__ == "__main__":
    main()
