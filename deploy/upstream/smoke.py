#!/usr/bin/env python3
"""Exercise the staged Unbound service through the project's real DNS server."""
import argparse
from contextlib import ExitStack
from pathlib import Path
import re
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def start(stack, *args, **kwargs):
    process = subprocess.Popen(args, **kwargs)
    def stop():
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    stack.callback(stop)
    return process


TXT_PARTS = ["a" * 220, "b" * 220, "c" * 220]


def add_test_records(conf):
    # This is an ephemeral staged configuration. Keep the installed example zone small.
    chunks = " ".join(f'"{chunk}"' for chunk in TXT_PARTS)
    with conf.open("a") as stream:
        stream.write(f"""
server:
    local-zone: "2.0.192.in-addr.arpa." static
    local-data: "10.2.0.192.in-addr.arpa. 30 IN PTR www.example.test."
    local-data: "example.test. 30 IN MX 10 mx.example.test."
    local-data: "mx.example.test. 30 IN A 192.0.2.25"
    local-data: 'text.example.test. 30 IN TXT {chunks}'
""")
    subprocess.run(["unbound-checkconf", conf], check=True)


def check_answer(dig, transport, owner, rrtype, expected, truncated=False):
    # +ignore prevents dig from automatically switching to TCP before we inspect TC.
    output = subprocess.check_output(
        [*dig, transport, "+ignore", "+bufsize=512", "+noall", "+comments", "+answer", owner, rrtype],
        text=True,
    )
    flags = re.search(r"^;; flags: ([^;]+);", output, re.MULTILINE)
    if "status: NOERROR," not in output or not flags or ("tc" in flags[1].split()) != truncated:
        raise ValueError(f"unexpected status/flags ({owner} {rrtype}): {output}")
    records = [shlex.split(line) for line in output.splitlines() if line and not line.startswith(";")]
    if truncated:
        if records:
            raise ValueError(f"unexpected partial answer: {records}")
        return
    if len(records) != 1:
        raise ValueError(f"expected one {owner} {rrtype}, received {records}")
    name, ttl, cls, kind, *rdata = records[0]
    if (name, cls, kind, rdata) != (owner, "IN", rrtype, expected) or not 0 < int(ttl) <= 30:
        raise ValueError(f"unexpected {owner} {rrtype}: {records}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipv6", action="store_true", help="use IPv6 on both client and DoT transports")
    parser.add_argument("--binary", type=Path, help="use an existing forwarder binary")
    options = parser.parse_args()
    host = "::1" if options.ipv6 else "127.0.0.1"
    endpoint = "[::1]" if options.ipv6 else host
    allowed = "::1/128" if options.ipv6 else "127.0.0.1/32"
    folder = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        root = Path(temp)
        with socket.socket(socket.AF_INET6 if options.ipv6 else socket.AF_INET) as sock:
            sock.bind((host, 0))
            port = sock.getsockname()[1]
        install = [sys.executable, folder / "install.py", "--stage", temp, "--address", host, "--port", str(port)]
        subprocess.run(install, check=True)
        config = root / "etc/course-dns-upstream"
        cert = config / "identity/public.pem"
        first_cert = cert.read_bytes()
        subprocess.run(install, check=True)
        if cert.read_bytes() != first_cert:
            raise ValueError("reinstall replaced the certificate")
        add_test_records(config / "unbound.conf")
        server = options.binary.resolve() if options.binary else root / "dnsserver"
        if not options.binary:
            subprocess.run(["go", "build", "-mod=vendor", "-o", server, "./cmd/dnsserver"],
                           check=True, cwd=folder.parents[1])
        origin = start(stack, "unbound", "-d", "-c", config / "unbound.conf")
        for _ in range(60):
            if origin.poll() is not None:
                raise RuntimeError("Unbound exited at startup")
            try:
                with socket.create_connection((host, port), timeout=.5) as sock:
                    with ssl.create_default_context(cafile=str(cert)).wrap_socket(sock, server_hostname="dot.course.test"):
                        break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("Unbound did not open its listener")
        forwarder = start(stack, server, "-listen", f"{endpoint}:0", "-allow", allowed, "-upstream",
                          f"{endpoint}:{port}", "-tls-name", "dot.course.test", "-ca", cert,
                          stdout=subprocess.PIPE, text=True)
        ready = forwarder.stdout.readline()
        target = re.fullmatch(rf"DNS listening on {re.escape(endpoint)}:(\d+) \(UDP/TCP\)\n", ready)
        if not target:
            raise RuntimeError(f"unexpected readiness line: {ready!r}")
        dig = ["dig", "-r", "@"+host, "-p", target[1], "+tries=1", "+time=4"]
        for owner, rrtype, expected, transport in [
            ("www.example.test.", "A", ["192.0.2.10"], "+notcp"),
            ("www.example.test.", "AAAA", ["2001:db8::10"], "+tcp"),
            ("10.2.0.192.in-addr.arpa.", "PTR", ["www.example.test."], "+notcp"),
            ("example.test.", "MX", ["10", "mx.example.test."], "+tcp"),
            ("example.test.", "NS", ["ns.example.test."], "+notcp"),
            ("example.test.", "SOA", ["ns.example.test.", "admin.example.test.", "1", "60", "60", "3600", "30"], "+tcp"),
        ]:
            check_answer(dig, transport, owner, rrtype, expected)
        check_answer(dig, "+notcp", "text.example.test.", "TXT", [], truncated=True)
        check_answer(dig, "+tcp", "text.example.test.", "TXT", TXT_PARTS)
        for name in ("missing.example.test.", "unserved.example."):
            result = subprocess.check_output([*dig, name], text=True)
            if "status: NXDOMAIN" not in result:
                raise ValueError(f"expected NXDOMAIN for {name}: {result}")
        print(f"DNS listener {endpoint}:{target[1]}, DoT {endpoint}:{port}, ACL {allowed}")
        print("OK: stable identity, verified DoT, A/AAAA/PTR/MX/NS/SOA, 660-byte TXT with UDP TC and complete TCP reply, NXDOMAIN")


if __name__ == "__main__":
    main()
