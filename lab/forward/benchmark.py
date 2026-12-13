"""Measure useful throughput and small-message latency against the direct fixture."""

from statistics import median

from fixture import SIZE, latency, transfer, upload

ATTEMPTS = 30
TRANSFERS = 5
ACCEPTS = ATTEMPTS + 2 * TRANSFERS
NAMES = ("Direct TCP", "Portchime")


def _pairs(addresses, probe, count):
    samples = ([], [])
    for _ in range(count):
        for index, address in enumerate(addresses):
            samples[index].append(probe(address))
    return samples


def compare(direct, forwarded):
    addresses = (direct, forwarded)
    for name, times in zip(NAMES, _pairs(addresses, latency, ATTEMPTS)):
        ms = [t * 1000 for t in times]
        print(f"{name} latency ms " + " ".join(f"{t:.6f}" for t in ms))
        print(f"{name} median {median(ms):.3f} ms, slowest {max(ms):.3f} ms")

    passed = True
    for direction, probe in [("download", transfer), ("upload", upload)]:
        medians = []
        for name, times in zip(NAMES, _pairs(addresses, probe, TRANSFERS)):
            rates = [SIZE / (1 << 20) / t for t in times]
            medians.append(median(rates))
            print(f"{name} {direction} MiB/s " + " ".join(f"{r:.6f}" for r in rates))
        baseline, candidate = medians
        print(
            f"Median {direction} {baseline:.2f} and {candidate:.2f} MiB/s "
            f"({candidate / baseline:.1%}), all bytes equal"
        )
        if candidate < baseline / 2:
            passed = False
    return passed
