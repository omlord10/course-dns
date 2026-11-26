"""Observe the 256-entry LRU boundary and zero-TTL answers through the DNS listener."""
import argparse
import json
from pathlib import Path
import tempfile
import time

from local_stand import TLS_NAME, TestZone, certificates, check, query, running_process, stand_binary, PanelClient


def experiment(binary, tmp):
    cert, tls = certificates(tmp)
    names = [f"entry-{number}.example.test." for number in range(257)]
    transient = "zero.example.test."
    samples = []
    with TestZone(tls, names=names, ttl=120, ttl_overrides={transient: 0}) as zone, running_process([
        binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
        "-ca", cert, "-tls-name", TLS_NAME, "-gui",
    ]) as (process, port):
        panel = PanelClient(process.stdout)

        def observe(label, entries, hits, misses):
            state = panel.state()
            expected = {"Entries": entries, "Hits": hits, "Misses": misses, "Errors": 0}
            check(state["stats"] == expected and state["limited"] == 0 and zone.count == misses,
                  f"{label}: source={zone.count}, stats={state['stats']}, limits={state['limited']}")
            samples.append({"step": label, "stats": state["stats"], "source_questions": zone.count})

        for i, name in enumerate(names[:256]):
            if i and i % 48 == 0:
                time.sleep(1.1)
            check(query(port, "UDP", i+1, name=name) == 120, f"Unexpected TTL for {name}")
        observe("fill", 256, 0, 256)
        # Access entry 0 immediately before inserting entry 256: entry 1 becomes the oldest.
        query(port, "TCP", 257, name=names[0])
        observe("touch_entry_0", 256, 1, 256)
        query(port, "UDP", 258, name=names[256])
        observe("insert_entry_256", 256, 1, 257)
        query(port, "UDP", 259, name=names[0])
        observe("entry_0_retained", 256, 2, 257)
        query(port, "TCP", 260, name=names[1])
        observe("entry_1_reloaded", 256, 2, 258)
        for ident, transport in ((261, "UDP"), (262, "TCP")):
            check(query(port, transport, ident, name=transient) == 0, "Zero TTL changed")
            observe(f"zero_ttl_{transport}", 256, 2, ident-2)
        if zone.error:
            raise zone.error
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="dns-capacity-") as directory:
        tmp = Path(directory)
        binary = stand_binary(tmp, options.binary)
        print(json.dumps(experiment(binary, tmp), indent=2))


if __name__ == "__main__":
    main()
