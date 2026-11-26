"""Capture the integration test in a fresh Linux network namespace."""
import argparse
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
SCENARIOS = {
    "basic": ("local_stand.py",), "cname": ("cname_stand.py",),
    "recovery": ("recovery_stand.py",), "silent": ("recovery_stand.py", "--silent"),
    "restart": ("recovery_stand.py", "--restart-resolver"),
    "ipv6": ("../deploy/upstream/smoke.py", "--ipv6"),
}


@contextmanager
def packet_capture(interface, output):
    """Record the stand's IPv4 and IPv6 UDP/TCP on one interface inside the stand's isolated namespace."""
    protocol = 0x0003  # ETH_P_ALL includes outgoing veth frames.
    done = threading.Event()
    failures = []
    count = 0
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(protocol)) as link, open(output, "xb") as pcap:
        link.bind((interface, protocol))
        link.settimeout(0.1)
        raw_ip = link.getsockname()[3] == 65534
        link_type = 101 if raw_ip else 1  # DLT_RAW on tun, DLT_EN10MB on veth or loopback.
        pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link_type))

        def drain():
            nonlocal count
            # Drain queued packets before stopping so the final answer is captured.
            try:
                while True:
                    try:
                        packet, address = link.recvfrom(65535)
                    except TimeoutError:
                        if done.is_set():
                            return
                        continue
                    except OSError as exc:
                        if exc.errno != errno.ENETDOWN:
                            raise
                        if done.wait(0.01):
                            return
                        continue
                    if interface == "lo" and address[2] == socket.PACKET_OUTGOING:
                        continue
                    ip_offset = 0 if raw_ip else 14
                    if not raw_ip and packet[12:14] not in (b"\x08\x00", b"\x86\xdd"):
                        continue
                    if len(packet) < ip_offset + 20:
                        continue
                    version = packet[ip_offset] >> 4
                    if version == 4:
                        next_header = packet[ip_offset + 9]
                    elif version == 6 and len(packet) >= ip_offset + 40:
                        next_header = packet[ip_offset + 6]
                    else:
                        continue
                    if next_header not in (6, 17):
                        continue
                    seconds, nanos = divmod(time.time_ns(), 1_000_000_000)
                    pcap.write(struct.pack("<IIII", seconds, nanos // 1000, len(packet), len(packet)))
                    pcap.write(packet)
                    count += 1
            except Exception as exc:
                failures.append(exc)

        reader = threading.Thread(target=drain)
        reader.start()
        try:
            yield
        finally:
            done.set()
            reader.join()
        if failures:
            raise failures[0]
        _, drops = struct.unpack("II", link.getsockopt(263, 6, 8))
        if drops or not count:
            raise RuntimeError(f"Capture incomplete: {count} saved, {drops} dropped")
        print(f"{interface}: {count} packets captured, {drops} dropped")


def isolated_capture(binary, output, parent_namespace, scenario):
    if os.stat("/proc/self/ns/net").st_ino == parent_namespace or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("Expected an isolated loopback-only namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    script, *options = SCENARIOS[scenario]
    with packet_capture("lo", output):
        subprocess.run([sys.executable, "-B", HERE / script, *options, "--binary", binary], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("capture", type=Path, help="new .pcap file")
    parser.add_argument("--scenario", choices=SCENARIOS, default="basic")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.capture.parent) as tmp:
        captured = Path(tmp).resolve() / "stand.pcap"
        parent = os.stat("/proc/self/ns/net").st_ino
        command = ["unshare", "--user", "--map-root-user", "--net", sys.executable,
                   "-B", "-c", "import sys,capture_stand as c; c.isolated_capture(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4])",
                   args.binary.resolve(), captured, str(parent), args.scenario]
        subprocess.run(command, cwd=HERE, check=True)
        subprocess.run(["tcpdump", "-nn", "-r", captured, "-c", "1"],
                       check=True, stdout=subprocess.DEVNULL)
        os.link(captured, args.capture)
        print(f"Saved {args.capture}")


if __name__ == "__main__":
    main()
