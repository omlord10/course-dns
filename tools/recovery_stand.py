"""Exercise an outage and recovery of a loopback-only DoT source. Requires dig and OpenSSL."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import tempfile
import threading
import time

from cname_stand import A, dig, record
from local_stand import (
    PanelClient, TestZone, running_process,
    HOST, TLS_NAME, certificates, check, frame, query, question, read_frame,
    running, stand_binary,
)


COLD = "cold.example.test."
TTL = 4
OLD_IP = "192.0.2.10"
NEW_IP = "192.0.2.11"


class Zone(socketserver.TCPServer):
    allow_reuse_address = True


class AnswerOnce(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        self.request.settimeout(2)
        try:
            with server.context.wrap_socket(self.request, server_side=True) as stream:
                packet = read_frame(stream)
                name = next((name for name in [HOST, COLD] if packet[12:] == question(name)), None)
                check(name, "Unexpected question at the TLS source")
                server.received.append(name)
                if name == COLD and server.silent.is_set():
                    server.waiting.set()
                    stream.settimeout(7)
                    check(stream.recv(1) == b"", "Expected resolver to close its silent TLS exchange")
                    return
                reply = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + packet[12:]
                reply += record(name, A, TTL, server.address)
                stream.sendall(frame(reply))
        except (ssl.SSLError, EOFError, OSError) as exc:
            server.error = exc


@contextlib.contextmanager
def source(context, port, address):
    with Zone(("127.0.0.1", port), AnswerOnce) as zone:
        zone.context = context
        zone.address = address
        zone.received = []
        zone.error = None
        zone.silent = threading.Event()
        zone.waiting = threading.Event()
        worker = threading.Thread(target=zone.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            yield zone
        finally:
            zone.shutdown()
            worker.join()
        if zone.error:
            raise zone.error


def lookup(port, name, expected_ip=None):
    status, answers, _ = dig(port, name, "A")
    if expected_ip is None:
        check(status == "SERVFAIL" and not answers, f"{name}: {status}, {answers}")
        return None
    check(status == "NOERROR" and len(answers) == 1 and answers[0][:3] == (name, "A", expected_ip),
          f"{name}: {status}, {answers}")
    return answers[0][3]


def experiment(binary, cert, context):
    # ExitStack lets the DNS service stay alive across both source lifetimes.
    with contextlib.ExitStack() as services:
        with source(context, 0, OLD_IP) as first:
            endpoint = first.server_address[1]
            port = services.enter_context(running([binary, "-listen", "127.0.0.1:0",
                    "-upstream", f"127.0.0.1:{endpoint}", "-ca", cert, "-tls-name", TLS_NAME]))
            initial = lookup(port, HOST, OLD_IP)
            lookup(port, HOST, OLD_IP)
            check(initial == TTL and first.received == [HOST], "Warm cache check failed")
        time.sleep(1.1)
        hit = lookup(port, HOST, OLD_IP)
        check(0 < hit < initial, "No cached TTL decrease during outage")
        lookup(port, COLD)
        time.sleep(TTL)
        lookup(port, HOST)
        print(f"PASS source offline: warm hit {OLD_IP}, TTL {initial} → {hit}; cold and expired → SERVFAIL")
        with source(context, endpoint, NEW_IP) as restarted:
            renewed = lookup(port, HOST, NEW_IP)
            lookup(port, COLD, NEW_IP)
            lookup(port, HOST, NEW_IP)
            check(renewed == TTL and restarted.received == [HOST, COLD], "Unexpected recovery queries")
            print(f"PASS restored 127.0.0.1:{endpoint} ({TLS_NAME}): {NEW_IP} TTL {renewed}; "
                  f"source queries before/after outage: {first.received} / {restarted.received}")


def silent_experiment(binary, cert, context):
    def timed_failure(port, transport, ident):
        start = time.monotonic()
        query(port, transport, ident, expected_code=2, name=COLD)
        return time.monotonic() - start

    with source(context, 0, OLD_IP) as zone, running([
        binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.server_address[1]}",
        "-ca", cert, "-tls-name", TLS_NAME,
    ]) as port, ThreadPoolExecutor(1) as client:
        zone.silent.set()
        check(query(port, "UDP", 101) == TTL, "Failed to seed warm entry")
        pending = client.submit(timed_failure, port, "UDP", 102)
        check(zone.waiting.wait(2), "TLS source did not receive the cold question")
        warm_ttl = query(port, "TCP", 103)
        check(warm_ttl > 0 and not pending.done(), "Warm lookup did not finish during cold lookup")
        udp = pending.result()
        tcp = timed_failure(port, "TCP", 104)
        for seconds in (udp, tcp):
            check(2.5 <= seconds < 6, f"Unexpected time to SERVFAIL: {seconds:.3f} s")
        zone.silent.clear()
        ttl = query(port, "UDP", 105, name=COLD)
        check(ttl == TTL and query(port, "TCP", 106, name=COLD) > 0, "Recovery failed")
        check(zone.received == [HOST, COLD, COLD, COLD], f"Unexpected source log: {zone.received}")
        print(f"DNS port {port}, DoT port {zone.server_address[1]}")
        print(f"PASS silent TLS source: UDP SERVFAIL {udp:.3f} s, TCP SERVFAIL {tcp:.3f} s")
        print(f"PASS warm TCP hit during pending UDP miss, TTL {warm_ttl} s; recovered TTL {ttl} s")
        print(f"Source queries: {zone.received}")


def restart_resolver(binary, cert, context):
    with TestZone(context, ttl=60) as zone:
        args = [binary, "-upstream", f"127.0.0.1:{zone.port}",
                "-ca", cert, "-tls-name", TLS_NAME, "-gui"]
        with running_process([*args, "-listen", "127.0.0.1:0"]) as (first, port):
            panel = PanelClient(first.stdout)
            check(query(port, "UDP", 201) == 60 and query(port, "TCP", 202) > 0, "Initial cache fill failed")
            before = panel.state()["stats"]
            check(before == {"Hits": 1, "Misses": 1, "Errors": 0, "Entries": 1} and zone.count == 1, str(before))
        check(first.returncode == 0, f"DNS service did not terminate cleanly: {first.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                raise RuntimeError("DNS port still accepted TCP after the service exited")
        except ConnectionRefusedError:
            pass
        with running_process([*args, "-listen", f"127.0.0.1:{port}"]) as (second, restored_port):
            panel = PanelClient(second.stdout)
            empty = panel.state()
            check(restored_port == port and not empty["recent"] and not any(empty["stats"].values()),
                  "Restarted server retained process state")
            check(query(port, "TCP", 203) == 60 and query(port, "UDP", 204) > 0, "Lookup after restart failed")
            after = panel.state()["stats"]
            check(after == before and zone.count == 2, str(after))
        check(second.returncode == 0, "Restarted service did not terminate cleanly")
        if zone.error:
            raise zone.error
        print(f"PASS resolver restart on 127.0.0.1:{port}: TCP refused while stopped, empty cache on startup")
        print(f"PASS source stayed on 127.0.0.1:{zone.port}, questions 1 then 2; after restart {after}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="use an existing dnsserver executable")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--restart-resolver", action="store_true", help="stop and restart the forwarder on the same DNS port")
    modes.add_argument("--silent", action="store_true", help="withhold replies after receiving the TLS question")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="dns-recovery-") as directory:
        tmp = Path(directory)
        binary = stand_binary(tmp, options.binary)
        cert, context = certificates(tmp)
        if options.restart_resolver:
            restart_resolver(binary, cert, context)
        elif options.silent:
            silent_experiment(binary, cert, context)
        else:
            experiment(binary, cert, context)


if __name__ == "__main__":
    main()
