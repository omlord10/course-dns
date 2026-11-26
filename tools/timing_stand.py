"""Measure local DNS latency and Linux process RSS in a fixed, bounded workload."""
import argparse
import concurrent.futures
import hashlib
import json
import math
from pathlib import Path
import platform
import statistics
import tempfile
import threading
import time

from local_stand import PanelClient, TLS_NAME, TestZone, certificates, check, query, running_process, stand_binary


ROUNDS = 4
BATCH = 16
WORKERS = 4
TTL = 120


def memory(pid):
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("VmRSS", "VmHWM"):
            amount, unit = value.split()
            check(unit == "kB", "Unexpected Linux memory unit")
            fields[key] = int(amount)
    check(len(fields) == 2, "Missing Linux process memory counters")
    return fields


def measure(port, phase, number, index, name, barrier=None):
    transport = "TCP" if index % 2 else "UDP"
    if barrier is not None:
        barrier.wait(timeout=5)
    start = time.perf_counter_ns()
    ttl = query(port, transport, number, name=name)
    elapsed = time.perf_counter_ns() - start
    check(0 < ttl <= TTL, f"Unexpected lifetime {ttl}")
    return {"phase": phase, "id": number, "transport": transport,
            "name": name, "ttl_s": ttl, "elapsed_us": round(elapsed / 1000, 3)}


def experiment(binary, cert, context, tcp_nodelay=None):
    samples, snapshots = [], []
    names = [f"sample-{i}.example.test." for i in range(ROUNDS * BATCH)]
    with TestZone(context, names=names, ttl=TTL, tcp_nodelay=tcp_nodelay) as zone, running_process([
        binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
        "-ca", cert, "-tls-name", TLS_NAME,
    ]) as (process, port), concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        snapshots.append({"stage": "startup", **memory(process.pid)})
        for run in range(ROUNDS):
            batch = names[run * BATCH:(run + 1) * BATCH]
            for phase in ("cold", "warm", "warm_parallel"):
                before = zone.count
                base = len(samples) + 1
                if phase == "warm_parallel":
                    for first in range(0, BATCH, WORKERS):
                        barrier = threading.Barrier(WORKERS)
                        tasks = [pool.submit(measure, port, phase, base + i, i, batch[i], barrier)
                                 for i in range(first, first + WORKERS)]
                        samples.extend(task.result() for task in tasks)
                else:
                    for i, name in enumerate(batch):
                        samples.append(measure(port, phase, base + i, i, name))
                upstream = zone.count - before
                check(upstream == (BATCH if phase == "cold" else 0),
                      f"Unexpected number of upstream queries in {phase}: {upstream}")
                snapshots.append({"round": run + 1, "stage": phase, "upstream_delta": upstream,
                                  **memory(process.pid)})
            if run + 1 < ROUNDS:
                time.sleep(1.1)  # Keep successive rounds in separate rate-limit windows.
        if zone.error:
            raise zone.error
    summary = []
    for phase in ("cold", "warm", "warm_parallel"):
        for transport in ("UDP", "TCP"):
            values = sorted(s["elapsed_us"] for s in samples if s["phase"] == phase and s["transport"] == transport)
            summary.append({"phase": phase, "transport": transport, "count": len(values),
                            "median_us": round(statistics.median(values), 3),
                            "p95_us": values[math.ceil(len(values)*0.95)-1]})
    return {"binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            "kernel": platform.release(), "architecture": platform.machine(), "python": platform.python_version(),
            "source_tcp_nodelay": tcp_nodelay, "rounds": ROUNDS, "batch": BATCH, "parallel_clients": WORKERS, "ttl_s": TTL,
            "memory_unit": "KiB", "memory": snapshots, "summary": summary, "samples": samples}


def endurance(binary, cert, context):
    seconds, per_round, new_per_round = 180, 12, 4
    hot = [f"hot-{i}.example.test." for i in range(per_round - new_per_round)]
    cold = [f"cold-{i}.example.test." for i in range(seconds * new_per_round)]
    snapshots = []
    with TestZone(context, names=cold, ttl=600, ttl_overrides={name: 15 for name in hot},
                  tcp_nodelay=True) as zone, running_process([
        binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
        "-ca", cert, "-tls-name", TLS_NAME, "-gui",
    ]) as (process, port), concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        panel = PanelClient(process.stdout)
        start = time.monotonic()

        def observe(sent):
            state = panel.state()
            stats = state["stats"]
            check(stats["Hits"] + stats["Misses"] == sent and stats["Misses"] == zone.count,
                  f"Request accounting mismatch: {stats}, upstream={zone.count}")
            check(stats["Entries"] <= 256 and stats["Errors"] == state["limited"] == state["denied"] == 0,
                  f"Unexpected cache or network counters: {state}")
            snapshots.append({"elapsed_s": round(time.monotonic()-start, 3), "requests": sent,
                              "upstream": zone.count, "stats": stats, **memory(process.pid)})
        observe(0)
        for second in range(seconds):
            offset = second * new_per_round
            names = hot + cold[offset:offset + new_per_round]
            futures = [pool.submit(query, port, "UDP" if i % 2 == 0 else "TCP",
                                   second*per_round + i + 1, name=name) for i, name in enumerate(names)]
            for future in futures:
                check(future.result() > 0, "Unexpected zero TTL during sustained run")
            # Maintain the offered pace. Record actual elapsed times in every snapshot.
            time.sleep(max(0, start + second + 1 - time.monotonic()))
            if (second+1) % 10 == 0:
                observe((second+1)*per_round)
        if zone.error:
            raise zone.error
        check(max(s["stats"]["Entries"] for s in snapshots) == 256, "Cache never reached capacity")
    return {"binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "kernel": platform.release(),
            "python": platform.python_version(), "seconds_planned": seconds, "requests_per_round": per_round,
            "workers": WORKERS, "hot_names": len(hot), "hot_ttl_s": 15, "new_names_per_round": new_per_round,
            "new_name_ttl_s": 600, "source_tcp_nodelay": True, "memory_unit": "KiB", "samples": snapshots}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="use an existing dnsserver binary")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--compare-nodelay", action="store_true",
                        help="repeat with TCP_NODELAY off/on/on/off on accepted test-source sockets")
    modes.add_argument("--endurance", action="store_true", help="observe a three-minute bounded mixed workload")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="dns-timing-") as directory:
        tmp = Path(directory)
        binary = stand_binary(tmp, options.binary)
        cert, context = certificates(tmp)
        if options.endurance:
            result = endurance(binary, cert, context)
        elif options.compare_nodelay:
            result = [experiment(binary, cert, context, setting) for setting in (False, True, True, False)]
        else:
            result = experiment(binary, cert, context)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
