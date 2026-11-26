"""Local DNS integration stand. Run with --tui for a live demonstration."""
import argparse
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from urllib.request import ProxyHandler, Request, build_opener

PROJECT = Path(__file__).resolve().parents[1]
TLS_NAME = "upstream.test"
HOST = "www.example.test."
TTL = 4
ADDRESS = "192.0.2.10"


def read_bytes(stream, length):
    data = bytearray()
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise EOFError("DNS frame ended early")
        data.extend(chunk)
    return bytes(data)


def read_frame(stream):
    length, = struct.unpack("!H", read_bytes(stream, 2))
    return read_bytes(stream, length)


def frame(message):
    return struct.pack("!H", len(message)) + message


def question(name):
    labels = (label.encode("ascii") for label in name.rstrip(".").split("."))
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00\x00\x01\x00\x01"


class TestZone:
    """Static A records. The counter tracks DNS questions received via TLS."""

    def __init__(self, tls_context, *, names=(HOST,), ttl=TTL, ttl_overrides=None, tcp_nodelay=None):
        self.context = tls_context
        self.tcp_nodelay = tcp_nodelay
        self.lifetimes = {question(name).lower(): ttl for name in names}
        for name, override in (ttl_overrides or {}).items():
            self.lifetimes[question(name).lower()] = override
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen()
        self.socket.settimeout(0.2)
        self.port = self.socket.getsockname()[1]
        self._count = 0
        self._lock = threading.Lock()
        self._done = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.run)

    @property
    def count(self):
        with self._lock:
            return self._count

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self._done.set()
        self.thread.join()
        self.socket.close()

    def run(self):
        try:
            while not self._done.is_set():
                try:
                    client, _ = self.socket.accept()
                except TimeoutError:
                    continue
                with client:
                    if self.tcp_nodelay is not None:
                        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, self.tcp_nodelay)
                    client.settimeout(2)
                    try:
                        with self.context.wrap_socket(client, server_side=True) as stream:
                            while not self._done.is_set():
                                packet = read_frame(stream)
                                stream.sendall(frame(self.answer(packet)))
                    except (ConnectionError, EOFError, ssl.SSLError, TimeoutError):
                        continue
        except Exception as exc:
            self.error = exc

    def answer(self, packet):
        ident, flags, qd, _, _, _ = struct.unpack_from("!6H", packet)
        if qd != 1:
            raise ValueError("The stand expects one DNS question")
        end = skip_name(packet, 12) + 4
        q = packet[12:end]
        lifetime = self.lifetimes.get(q.lower())
        found = lifetime is not None
        answer = b""
        if found:
            answer = struct.pack("!HHHIH4s", 0xC00C, 1, 1, lifetime, 4, socket.inet_aton(ADDRESS))
        header = struct.pack("!6H", ident, 0x8080 | flags & 0x0100 | (0 if found else 3),
                             1, int(found), 0, 0)
        with self._lock:
            self._count += 1
        return header + q + answer


def skip_name(packet, offset):
    while offset < len(packet):
        size = packet[offset]
        if size == 0:
            return offset + 1
        if size & 0xC0 == 0xC0 and offset + 1 < len(packet):
            return offset + 2
        if size > 63:
            break
        offset += 1 + size
    raise ValueError("Invalid name in DNS test packet")


def check(condition, explanation):
    if not condition:
        raise RuntimeError(explanation)


def query(port, transport, ident, expected_code=0, *, name=HOST):
    packet = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + question(name)
    target = ("127.0.0.1", port)
    if transport == "TCP":
        with socket.create_connection(target, timeout=8) as client:
            client.sendall(frame(packet))
            reply = read_frame(client)
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(8)
            client.connect(target)
            client.send(packet)
            reply = client.recv(65535)
    rid, flags, questions, answers, _, _ = struct.unpack_from("!6H", reply)
    check((rid, flags >> 15, flags & 15, questions) == (ident, 1, expected_code, 1),
          f"{transport} unexpected header: id={rid}, flags={flags:#06x}, qd={questions}")
    check(reply[12:skip_name(reply, 12) + 4].lower() == question(name).lower(),
          f"{transport}: question does not match {name}")
    if expected_code:
        check(answers == 0, "Unexpected answer after TLS failure")
        return
    check(answers == 1, "Expected exactly one answer")
    rr = skip_name(reply, skip_name(reply, 12) + 4)
    typ, cls, ttl, size = struct.unpack_from("!HHIH", reply, rr)
    addr = ipaddress.IPv4Address(reply[rr + 10:rr + 10 + size])
    check((typ, cls, str(addr)) == (1, 1, ADDRESS), "Unexpected A record")
    return ttl


def certificates(tmp):
    key, cert = tmp / "tls.key", tmp / "tls.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", f"/CN={TLS_NAME}", "-addext",
                    f"subjectAltName=DNS:{TLS_NAME}", "-keyout", key, "-out", cert],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return cert, context


def stand_binary(tmp, existing):
    if existing:
        binary = existing.resolve()
        check(binary.is_file() and os.access(binary, os.X_OK), f"Expected an executable file: {binary}")
    else:
        binary = tmp / "dnsserver"
        subprocess.run(["go", "build", "-mod=vendor", "-o", binary, "./cmd/dnsserver"], cwd=PROJECT,
                       env=dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local"), check=True)
    return binary


class PanelClient:
    def __init__(self, output):
        line = output.readline()
        ready = re.fullmatch(r"Панель DNS: (http://127\.0\.0\.1:\d+)/\n", line)
        check(ready, f"Missing observer endpoint: {line!r}")
        self.origin = ready[1]
        self.opener = build_opener(ProxyHandler({}))

    def state(self):
        with self.opener.open(self.origin + "/api/state", timeout=2) as response:
            return json.load(response)

    def command(self, path, body=""):
        req = Request(self.origin + path, data=body.encode(), headers={"Origin": self.origin})
        with self.opener.open(req, timeout=8) as response:
            return response.read().decode()


@contextlib.contextmanager
def running_process(args):
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                check(selector.select(10), "DNS service startup timed out")
                line = process.stdout.readline().strip()
            match = re.fullmatch(r"DNS listening on 127\.0\.0\.1:(\d+) \(UDP/TCP\)", line)
            check(match, f"DNS service failed to announce its local port: {line!r}")
            yield process, int(match.group(1))
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


@contextlib.contextmanager
def running(args):
    with running_process(args) as (_, port):
        yield port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--tui", action="store_true", help="open the interactive terminal panel")
    parser.add_argument("--binary", type=Path, metavar="PATH",
                        help="use an existing dnsserver executable instead of building it")
    modes.add_argument("--gui", action="store_true", help="serve the graphical dashboard in a local browser")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="dns-stand-") as tmp_name:
        tmp = Path(tmp_name)
        binary = stand_binary(tmp, options.binary)
        cert, tls_context = certificates(tmp)
        with TestZone(tls_context) as zone:
            args = [binary, "-listen", "127.0.0.1:0", "-upstream", f"127.0.0.1:{zone.port}"]
            if options.tui or options.gui:
                print(f"Локальная тестовая запись: {HOST} → {ADDRESS}, TTL {TTL} с.", flush=True)
                subprocess.run([*args, "-ca", cert, "-tls-name", TLS_NAME, "-gui" if options.gui else "-tui"], check=True)
            else:
                with running([*args, "-ca", cert, "-tls-name", TLS_NAME]) as port:
                    print(f"cache test: DNS port {port}, DoT port {zone.port}")
                    first = query(port, "UDP", 11)
                    check(0 < first <= TTL and zone.count == 1, "First lookup missed the test zone")
                    time.sleep(1.1)
                    cached = query(port, "TCP", 12)
                    check(cached < first and zone.count == 1, "TCP response did not reuse UDP cache")
                    time.sleep(TTL)
                    renewed = query(port, "UDP", 13)
                    check(renewed > cached and zone.count == 2, "Expired record was not refreshed")
                    print(f"PASS UDP/TCP, TTL {first} → {cached} → {renewed}, upstream requests 1 → 1 → 2")
                with running([*args, "-ca", cert, "-tls-name", "wrong.test"]) as port:
                    print(f"name mismatch: DNS port {port}")
                    query(port, "UDP", 14, expected_code=2)
                    check(zone.count == 2, "Query was sent after TLS identity mismatch")
                    print("PASS неверное имя сертификата → SERVFAIL, DNS-запрос до источника не дошёл")
                other = tmp / "unrelated-ca"
                other.mkdir()
                other_cert, _ = certificates(other)
                with running([*args, "-ca", other_cert, "-tls-name", TLS_NAME]) as port:
                    print(f"untrusted cert: DNS port {port}")
                    query(port, "TCP", 15, expected_code=2)
                    check(zone.count == 2, "Query was sent to an untrusted TLS source")
                    print("PASS недоверенный сертификат → SERVFAIL при совпадающем имени")
            if zone.error:
                raise zone.error


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nСтенд остановлен.")
