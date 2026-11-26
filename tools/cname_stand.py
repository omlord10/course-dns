"""Exercise CNAME and A expiration against a private TLS zone. Requires dig and OpenSSL."""
import argparse
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time

from local_stand import (
    HOST, TLS_NAME, TestZone, certificates, check, question, running, skip_name,
    stand_binary, PanelClient, running_process,
)


ALIAS = "alias.example.test."
TARGET = "node.example.test."
REPLACEMENT = "new-node.example.test."
FIRST_IP = "192.0.2.10"
NEXT_IP = "192.0.2.11"
A, CNAME = 1, 5


def wire_name(name):
    return question(name)[:-4]


def record(owner, kind, ttl, value):
    body = wire_name(value) if kind == CNAME else socket.inet_aton(value)
    return wire_name(owner) + struct.pack("!HHIH", kind, 1, ttl, len(body)) + body


class AliasZone(TestZone):
    def __init__(self, context, alias_ttl, target_ttl):
        super().__init__(context)
        self.alias_ttl = alias_ttl
        self.target_ttl = target_ttl
        self._changed = False
        self.history = []

    def change(self):
        with self._lock:
            self._changed = True

    def answer(self, packet):
        end = skip_name(packet, 12)
        q = packet[12:end + 4]
        typ, cls = struct.unpack_from("!HH", packet, end)
        names = [ALIAS, TARGET, REPLACEMENT, HOST]
        owner = next((name for name in names if wire_name(name) == packet[12:end].lower()), "")
        with self._lock:
            changed = self._changed
            self.history.append((owner, typ))
            self._count += 1
        target = REPLACEMENT if changed and self.alias_ttl < self.target_ttl else TARGET
        address = NEXT_IP if changed else FIRST_IP
        records = []
        if owner in (ALIAS, HOST) and typ in (A, CNAME):
            records.append(record(owner, CNAME, self.alias_ttl, target))
            if typ == A:
                records.append(record(target, A, self.target_ttl, address))
        elif owner in (TARGET, REPLACEMENT) and typ == A:
            records.append(record(owner, A, self.target_ttl, address))
        rcode = 3 if not owner else 0
        if cls != 1:
            records = []
            rcode = 4
        return packet[:2] + struct.pack("!5H", 0x8180 | rcode, 1, len(records), 0, 0) + q + b"".join(records)


def dig(port, name, kind):
    result = subprocess.run(["dig", "-r", "@127.0.0.1", "-p", str(port), name, kind,
                             "+noadflag", "+noedns", "+time=3", "+tries=1", "+noall",
                             "+comments", "+answer", "+authority"],
                            capture_output=True, text=True, check=True)
    status = re.search(r"status: (\w+),", result.stdout)
    check(status, f"Missing dig status: {result.stdout}")
    sections = {"answer": [], "authority": []}
    active = None
    for line in result.stdout.splitlines():
        if line.startswith(";; ") and line.endswith(" SECTION:"):
            active = sections.get(line.split()[1].lower())
        elif active is not None and line and not line.startswith(";"):
            owner, ttl, cls, rrtype, data = line.split(maxsplit=4)
            check(cls == "IN", f"Unexpected DNS class {cls}")
            active.append((owner, rrtype, data, int(ttl)))
    return status.group(1), sections["answer"], sections["authority"]


def verify(port, zone, name, kind, expected, source_count):
    status, records, _ = dig(port, name, kind)
    check(status == "NOERROR", f"Unexpected {status} for {name} {kind}")
    check([(owner, rrtype, data) for owner, rrtype, data, _ in records] == expected,
          f"{name} {kind}: expected {expected}, received {records}")
    check(zone.count == source_count, f"Expected {source_count} upstream queries; saw {zone.history}")
    return [ttl for _, _, _, ttl in records]


def experiment(binary, cert, context, short_alias):
    short, long = 3, 24
    alias_ttl, target_ttl = (short, long) if short_alias else (long, short)
    original = [(ALIAS, "CNAME", TARGET), (TARGET, "A", FIRST_IP)]
    with AliasZone(context, alias_ttl, target_ttl) as zone:
        with running([binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
                      "-tls-name", TLS_NAME, "-ca", cert]) as port:
            print(f"CNAME TTL {alias_ttl}, A TTL {target_ttl}", flush=True)
            initial = verify(port, zone, ALIAS, "A", original, 1)
            check(initial == [alias_ttl, target_ttl], f"Initial TTLs {initial}")
            zone.change()
            time.sleep(1.1)
            repeat = verify(port, zone, ALIAS, "A", original, 1)
            check(all(0 < new < old for old, new in zip(initial, repeat)), f"Cached TTLs {repeat}")
            time.sleep(short)
            if short_alias:
                remaining, = verify(port, zone, TARGET, "A", original[1:], 1)
                refreshed = [(ALIAS, "CNAME", REPLACEMENT), (REPLACEMENT, "A", NEXT_IP)]
            else:
                remaining, = verify(port, zone, ALIAS, "CNAME", original[:1], 1)
                refreshed = [(ALIAS, "CNAME", TARGET), (TARGET, "A", NEXT_IP)]
            check(0 < remaining < long, f"Surviving record TTL {remaining}")
            renewed = verify(port, zone, ALIAS, "A", refreshed, 2)
            verify(port, zone, ALIAS, "A", refreshed, 2)
            print(f"PASS TTLs {initial} → {repeat}, surviving TTL {remaining}; refreshed {renewed}")
            print(f"Source requests 1 → 1 → 1 → 2 → 2; actual DNS questions: {zone.history}")
        if zone.error:
            raise zone.error


class NegativeZone(TestZone):
    """Authoritative test data from a trusted recursive source over TLS."""

    def __init__(self, context, absent):
        super().__init__(context)
        self.absent = absent

    def answer(self, packet):
        end = skip_name(packet, 12)
        q = packet[12:end + 4]
        kind, cls = struct.unpack_from("!HH", packet, end)
        owner = packet[12:end].lower()
        check(cls == 1 and owner in (wire_name(ALIAS), wire_name(TARGET)), "Unexpected question")
        answers = []
        authority = []
        rcode = 0
        if owner == wire_name(ALIAS):
            answers.append(record(ALIAS, CNAME, 40, TARGET))
        if owner == wire_name(ALIAS) and kind == CNAME:
            pass
        elif not self.absent and kind == 28:
            data = socket.inet_pton(socket.AF_INET6, "2001:db8::10")
            answers.append(wire_name(TARGET) + struct.pack("!HHIH", 28, 1, 40, len(data)) + data)
        else:
            rcode = 3 if self.absent else 0
            soa = (wire_name("ns.example.test.") + wire_name("admin.example.test.")
                   + struct.pack("!5I", 1, 60, 30, 600, 10))
            authority.append(wire_name("example.test.") + struct.pack("!HHIH", 6, 1, 20, len(soa)) + soa)
        with self._lock:
            self._count += 1
        header = struct.pack("!5H", 0x8180 | rcode, 1, len(answers), len(authority), 0)
        return packet[:2] + header + q + b"".join(answers + authority)


def negative_experiment(binary, cert, context, absent):
    label = "NXDOMAIN" if absent else "NODATA"
    expected_status = "NXDOMAIN" if absent else "NOERROR"
    with NegativeZone(context, absent) as zone:
        with running([binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
                      "-tls-name", TLS_NAME, "-ca", cert]) as port:
            counts = []

            def verify_query(name, kind, status, expected, soa):
                actual, answers, authority = dig(port, name, kind)
                check(actual == status, f"{name} {kind} status {actual}, expected {status}")
                check([rr[:3] for rr in answers] == expected, f"Unexpected answer {answers}")
                if soa:
                    check(len(authority) == 1 and authority[0][:2] == ("example.test.", "SOA")
                          and 0 < authority[0][3] <= 10 and authority[0][2].split()[-1] == "10",
                          f"Unexpected authority {authority}")
                else:
                    check(not authority, f"Unexpected authority {authority}")
                counts.append(zone.count)

            alias = [(ALIAS, "CNAME", TARGET)]
            verify_query(ALIAS, "A", expected_status, alias, soa=True)
            verify_query(ALIAS, "A", expected_status, alias, soa=True)
            verify_query(ALIAS, "CNAME", "NOERROR", alias, soa=False)
            verify_query(TARGET, "A", expected_status, [], soa=True)
            ipv6 = [] if absent else [(TARGET, "AAAA", "2001:db8::10")]
            verify_query(TARGET, "AAAA", expected_status, ipv6, soa=absent)
            verify_query(ALIAS, "AAAA", expected_status, alias + ipv6, soa=absent)
            expected = [1, 1, 1, 1, 1, 1] if absent else [1, 1, 1, 1, 2, 2]
            check(counts == expected, f"{label} source queries: {counts}")
            print(f"PASS {label}, source queries {counts}; alias CNAME remains positive")
        if zone.error:
            raise zone.error


def check_gui(binary, cert, context):
    with AliasZone(context, alias_ttl=8, target_ttl=30) as zone, running_process([
        binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
        "-ca", cert, "-tls-name", TLS_NAME, "-gui",
    ]) as (process, _):
        panel = PanelClient(process.stdout)
        for _ in range(2):
            answer = panel.command("/api/query", HOST)
            check("CNAME" in answer and TARGET in answer and FIRST_IP in answer, answer)
            check(zone.count == 1, "Unexpected number of DoT lookups")
        filled = panel.state()
        check([e["Source"] for e in filled["recent"]] == ["DoT", "кэш"], str(filled))
        panel.command("/api/clear")
        cleared = panel.state()
        check(cleared["stats"] == {**filled["stats"], "Entries": 0} and filled["stats"]["Entries"] == 2,
              "Cache clear changed counters or retained entries")
        panel.command("/api/query", HOST)
        check(zone.count == 2 and panel.state()["stats"]["Misses"] == 2, "Missing lookup after clear")
        if zone.error:
            raise zone.error
    print("PASS panel API: CNAME and A, DoT then cache, clear, next upstream lookup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="use an existing dnsserver executable")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--negative", action="store_true", help="test NXDOMAIN and NODATA through an alias")
    modes.add_argument("--tui", action="store_true", help="open the panel with a local CNAME zone")
    modes.add_argument("--gui", action="store_true", help="serve the graphical dashboard in a local browser")
    modes.add_argument("--check-gui", action="store_true", help="check panel commands, history and counters")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="dns-cname-") as directory:
        tmp = Path(directory)
        binary = stand_binary(tmp, options.binary)
        cert, context = certificates(tmp)
        if options.check_gui:
            check_gui(binary, cert, context)
            return
        if options.negative:
            for absent in (True, False):
                negative_experiment(binary, cert, context, absent)
            return
        if options.tui or options.gui:
            with AliasZone(context, alias_ttl=8, target_ttl=30) as zone:
                print(f"Запросите {HOST} или {ALIAS} для цепочки CNAME (8 с) → {TARGET} A (30 с).", flush=True)
                print(f"Повторите запрос или введите {TARGET} для проверки конечной записи.", flush=True)
                subprocess.run([binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}",
                                "-tls-name", TLS_NAME, "-ca", cert, "-gui" if options.gui else "-tui"], check=True)
                if zone.error:
                    raise zone.error
            return
        experiment(binary, cert, context, short_alias=True)
        experiment(binary, cert, context, short_alias=False)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nСтенд остановлен.")
