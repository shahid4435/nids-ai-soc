"""Standalone T11 benchmark. JSON to stdout, progress to stderr."""
import argparse
import gc
import json
import os
import platform
import statistics
import sys
import tracemalloc
from time import perf_counter_ns

from . import connection_rate, dos_like, host_sweep, port_scan
from .tests.benchmark_cases import MINIMUM, SEED, WINDOW, workload
from .tests.fixtures import require_synthetic

RULES = {
    "N03": (port_scan.evaluate, "min_ports"),
    "N04": (dos_like.evaluate, "min_packets"),
    "HOST_SWEEP": (host_sweep.evaluate, "min_hosts"),
    "CONNECTION_RATE": (connection_rate.evaluate, "min_connections"),
}


def environment():
    info = dict(os=platform.system(), release=platform.release(), build=platform.version(),
                python=platform.python_version(), logical_cpus=os.cpu_count())
    if sys.platform == "win32":
        import ctypes
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cpu:
                info["cpu"] = winreg.QueryValueEx(cpu, "ProcessorNameString")[0].strip()
        except OSError:
            pass
        kib = ctypes.c_ulonglong()
        if ctypes.windll.kernel32.GetPhysicallyInstalledSystemMemory(ctypes.byref(kib)):
            info["installed_kib"] = kib.value
    return info


def summary(size, times):
    median = statistics.median(times)
    return dict(min_ns=min(times), median_ns=median, max_ns=max(times),
                observations_per_second=round(size * 1_000_000_000 / median, 2))


def verify(rule, size, result, expected):
    blocks = size // 50
    if (result.status, result.evaluated_count, result.excluded_count,
            len(result.candidates)) != ("evaluated", 37*blocks, 13*blocks, 2*blocks):
        raise AssertionError("Unexpected coverage or candidate count")
    actual = {}
    for c in result.candidates:
        endpoint = c.destination if rule == "N04" else c.source
        if (c.rule_id != rule or c.severity is not None or c.observed_value != MINIMUM
                or c.protocol != "TCP" or c.status != "NEEDS_REVIEW"):
            raise AssertionError("Unexpected candidate metadata")
        actual[c.capture_id, endpoint.ip] = c.evidence_refs
    if actual != expected:
        raise AssertionError("Unexpected capture, group or original evidence")


def measure(rule, size, repetitions, shuffled):
    if type(repetitions) is not int or repetitions < 3:
        raise ValueError("at least three repetitions required")
    if tracemalloc.is_tracing():
        raise RuntimeError("run without external allocation tracing")
    detector, parameter = RULES[rule]
    config = {parameter: MINIMUM, "window_ns": WINDOW}
    t = perf_counter_ns()
    rows, expected = workload(rule, size, shuffled)
    build = perf_counter_ns() - t
    require_synthetic(rows)
    # Frozen records contain only immutable fields. Also fingerprint their values.
    original = tuple(rows)
    before = tuple(map(hash, rows))
    reference = detector(rows, **config)
    verify(rule, size, reference, expected)

    def check(result):
        if result != reference or tuple(rows) != original or tuple(map(hash, rows)) != before:
            raise AssertionError("Result order/content changed or input mutated")

    check(reference)
    times = []
    for _ in range(repetitions):
        gc.collect()
        t = perf_counter_ns()
        result = detector(rows, **config)
        times.append(perf_counter_ns() - t)
        check(result)
        del result
    gc.collect()
    tracemalloc.start()
    try:
        result = detector(rows, **config)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    check(result)
    fresh = detector([], **config)
    if fresh.status != "evaluated" or fresh.candidates or fresh.evaluated_count or fresh.excluded_count:
        raise AssertionError("State retained across calls")
    return dict(rule=rule, size=size, order="shuffled" if shuffled else "sorted",
                build_ns=build, samples_ns=times, peak_bytes=peak,
                candidates=len(reference.candidates), excluded=reference.excluded_count,
                references=sum(len(c.evidence_refs) for c in reference.candidates),
                **summary(size, times))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 1000, 10000])
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args()
    if args.repetitions < 3 or any(n < 50 or n % 50 for n in args.sizes):
        parser.error("use positive multiples of 50 and at least three repetitions")
    data = dict(environment=environment(), minimum=MINIMUM, window_ns=WINDOW,
                seed=SEED, warmups=1, repetitions=args.repetitions, traced_runs=1,
                runs=[], failures=[])
    for n in args.sizes:
        for rule in RULES:
            for shuffled in (False, True):
                print(rule, n, "shuffled" if shuffled else "sorted", file=sys.stderr, flush=True)
                try:
                    data["runs"].append(measure(rule, n, args.repetitions, shuffled))
                except (MemoryError, AssertionError, RuntimeError) as exc:
                    data["failures"].append(dict(rule=rule, size=n, shuffled=shuffled,
                                                 error=type(exc).__name__, detail=str(exc)))
    print(json.dumps(data, sort_keys=True, allow_nan=False))
    return int(bool(data["failures"]))


if __name__ == "__main__":
    sys.exit(main())
