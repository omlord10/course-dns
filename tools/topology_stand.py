"""Run a client, DNS forwarder and Unbound in three disposable Linux network namespaces."""
import argparse
import hashlib
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from capture_stand import packet_capture
from local_stand import PROJECT, check, question, stand_binary, PanelClient
from topology_vpn import start_tunnel


DNS = "10.71.1.1"
CLIENT = "10.71.1.2"
SECONDARY = "10.71.1.3"
UPLINK = "10.71.2.1"
SOURCE = "10.71.2.2"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def spawn(stack, *args, **kwargs):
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


def peer_link(stack, local_if, local_address, peer_address):
    # The readiness line is emitted after unshare enters the peer namespace.
    holder = spawn(stack, "unshare", "--net", "sh", "-ec", "echo ready; exec sleep infinity",
                   stdout=subprocess.PIPE, text=True)
    check(holder.stdout.readline().strip() == "ready", "Could not create peer namespace")
    peer = ["nsenter", "--target", str(holder.pid), "--net"]
    run("ip", "link", "add", local_if, "type", "veth", "peer", "name", "peer0", "netns", str(holder.pid))
    run("ip", "addr", "add", local_address + "/24", "dev", local_if)
    run("ip", "link", "set", local_if, "up")
    run(*peer, "ip", "link", "set", "lo", "up")
    run(*peer, "ip", "addr", "add", peer_address + "/24", "dev", "peer0")
    run(*peer, "ip", "link", "set", "peer0", "up")
    return peer


def lookup(peer, dns, client, name, *, tcp=False, expected="192.0.2.10"):
    cmd = [*peer, "dig", "-r", "-b", client, "@" + dns, "-p", "5300", name, "A",
           "+tcp" if tcp else "+notcp", "+tries=1", "+time=5", "+noedns", "+noall", "+answer", "+comments"]
    result = run(*cmd, capture_output=True).stdout
    code = re.search(r"status: (\w+)", result)
    check(code, f"Missing status: {result}")
    answers = [line.split() for line in result.splitlines() if line and not line.startswith(";")]
    if expected == "SERVFAIL":
        check(code[1] == expected and not answers, result)
    else:
        check(code[1] == "NOERROR" and len(answers) == 1, result)
        owner, ttl, cls, kind, addr = answers[0]
        check((owner, cls, kind, addr) == (name, "IN", "A", expected) and int(ttl) > 0, result)
    return {"name": name, "transport": "TCP" if tcp else "UDP", "code": code[1], "answers": answers}


def client_link_outage(client, dns, allowed, panel, cached_name):
    before = panel.state()
    run("ip", "link", "set", "client0", "down")
    try:
        probe = subprocess.run([*client, "dig", "-r", "-b", allowed, "@" + dns, "-p", "5300",
                                cached_name, "A", "+notcp", "+tries=1", "+time=1"],
                               capture_output=True, text=True)
        check(probe.returncode == 9, f"Unexpected DNS result with client link down: {probe.stdout}")
        during = panel.state()
        check(before["recent"] == during["recent"] and before["stats"] == during["stats"] and
              before["denied"] == during["denied"], "DNS request reached the server during the link outage")
    finally:
        run("ip", "link", "set", "client0", "up")
    restored = lookup(client, dns, allowed, cached_name, tcp=True, expected="192.0.2.53")
    after = panel.state()
    check(after["stats"]["Hits"] == before["stats"]["Hits"] + 1 and
          after["stats"]["Misses"] == before["stats"]["Misses"] and after["recent"][-1]["Source"] == "кэш",
          "Tunnel recovery did not reuse the live cached record")
    return {"interface": "client0", "dig_exit": probe.returncode, "dig_output": probe.stdout.strip(),
            "before": before["stats"], "during": during["stats"], "restored": restored,
            "after": after["stats"]}


def inside(binary, tmp, parent_namespace, mode):
    vpn = mode in ("vpn", "vpn-outage")
    check(os.stat("/proc/self/ns/net").st_ino != parent_namespace and socket.if_nameindex() == [(1, "lo")],
          "Expected a new empty network namespace")
    run("ip", "link", "set", "lo", "up")
    with ExitStack() as stack:
        client = peer_link(stack, "client0", DNS, CLIENT)
        source = peer_link(stack, "source0", UPLINK, SOURCE)
        dns, allowed, denied_ip = DNS, CLIENT, SECONDARY
        interfaces = ["client0", "source0"]
        tunnel = None
        if vpn:
            dns, allowed, denied_ip = "10.72.0.1", "10.72.0.2", "10.72.0.3"
            tunnel = start_tunnel(stack, spawn, client, tmp, DNS, dns, allowed)
            interfaces.append("tun0")
            run(*client, "ip", "addr", "add", denied_ip + "/32", "dev", "tun0")
            run("ip", "route", "add", denied_ip + "/32", "dev", "tun0")
        else:
            run(*client, "ip", "addr", "add", denied_ip + "/24", "dev", "peer0")
        run(*source, sys.executable, PROJECT / "deploy/upstream/install.py", "--stage", tmp,
            "--address", SOURCE, "--allow", UPLINK + "/32", capture_output=True)
        conf = tmp / "etc/course-dns-upstream"
        origin = spawn(stack, *source, "unbound", "-d", "-c", conf / "unbound.conf",
                       stderr=subprocess.DEVNULL)
        for _ in range(50):
            check(origin.poll() is None, "Unbound exited")
            try:
                with socket.create_connection((SOURCE, 8853), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)
        else:
            raise TimeoutError("Unbound did not open the private interface")
        service = spawn(stack, binary, "-listen", dns + ":5300", "-allow", allowed + "/32",
                        "-upstream", SOURCE + ":8853", "-tls-name", "dot.course.test",
                        "-ca", conf / "identity/public.pem", "-gui", stdout=subprocess.PIPE, text=True)
        check(service.stdout.readline().strip() == f"DNS listening on {dns}:5300 (UDP/TCP)", "DNS startup failed")
        panel = PanelClient(service.stdout)

        for interface in interfaces:
            stack.enter_context(packet_capture(interface, tmp / (interface + ".pcap")))
        events = []
        name, other = "www.example.test.", "ns.example.test."
        events.append(lookup(client, dns, allowed, name))
        events.append(lookup(client, dns, allowed, name, tcp=True))
        # A second address shares the same path. Only the source IP differs.
        denied = subprocess.run([*client, "dig", "-r", "-b", denied_ip, "@"+dns, "-p", "5300", name,
                                 "A", "+notcp", "+tries=1", "+time=1"], capture_output=True, text=True)
        observed = panel.state()
        check(denied.returncode == 9 and observed["denied"] == 1, f"Missing ACL denial: dig={denied.returncode}, denied={observed['denied']}")
        run("ip", "link", "set", "source0", "down")
        events.append(lookup(client, dns, allowed, name))
        events.append(lookup(client, dns, allowed, other, tcp=True, expected="SERVFAIL"))
        run("ip", "link", "set", "source0", "up")
        events.append(lookup(client, dns, allowed, other, expected="192.0.2.53"))
        events.append(lookup(client, dns, allowed, other, tcp=True, expected="192.0.2.53"))
        final = panel.state()
        sources = [entry["Source"] for entry in final["recent"]]
        check(sources == ["DoT", "кэш", "кэш", "ошибка", "DoT", "кэш"], str(sources))
        check(final["stats"]["Hits"] == 3 and final["stats"]["Misses"] == 3 and
              final["stats"]["Errors"] == 1 and final["limited"] == 0, str(final))
        result = {"binary_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                  "client": allowed, "denied_client": denied_ip, "dns": dns+":5300", "vpn": vpn,
                  "uplink": UPLINK, "source": SOURCE+":8853", "lookups": events, "final": final}
        if tunnel:
            result["vpn_channel"] = tunnel
        if mode == "vpn-outage":
            result["client_link_outage"] = client_link_outage(client, dns, allowed, panel, other)
            result["final"] = panel.state()
        (tmp / "topology.json").write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--evidence", type=Path, help="new directory for both pcap files and the JSON result")
    parser.add_argument("--vpn", action="store_true", help="use an authenticated local OpenVPN tunnel for client DNS")
    parser.add_argument("--vpn-outage", action="store_true", help="also interrupt and restore the VPN underlay")
    args = parser.parse_args()
    mode = "vpn-outage" if args.vpn_outage else ("vpn" if args.vpn else "plain")
    with tempfile.TemporaryDirectory(prefix="dns-topology-") as directory:
        tmp = Path(directory)
        binary = stand_binary(tmp, args.binary)
        run("unshare", "--user", "--map-root-user", "--net", "--pid", "--fork", "--kill-child",
            "--mount-proc", sys.executable, "-B", "-c",
            "import sys,topology_stand as t; t.inside(sys.argv[1], t.Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4])",
            binary, tmp, str(os.stat("/proc/self/ns/net").st_ino), mode, cwd=PROJECT / "tools",
            env=dict(os.environ, LC_ALL="C"))
        # Independently check the upstream link: one TCP connection per successful miss.
        syns = run("tcpdump", "-nn", "-r", tmp / "source0.pcap", "tcp dst port 8853 and tcp[tcpflags] == tcp-syn",
                   capture_output=True).stdout.splitlines()
        check(len(syns) == 2, f"Expected two upstream connections; got {len(syns)} SYN packets")
        outputs = ["client0.pcap", "source0.pcap", "topology.json"]
        if mode != "plain":
            outputs.append("tun0.pcap")
            external = tmp / "client0.pcap"
            def packets(file, expr):
                return run("tcpdump", "-nn", "-r", file, expr, capture_output=True).stdout.splitlines()
            check(packets(external, "udp port 11940") and not packets(external, "port 5300"),
                  "Expected only tunneled DNS on outer segment")
            check(packets(tmp / "tun0.pcap", "udp port 5300") and packets(tmp / "tun0.pcap", "tcp port 5300"),
                  "Missing inner DNS transport")
            wire_name = question("www.example.test.")[:-4]
            check(wire_name in (tmp / "tun0.pcap").read_bytes() and wire_name not in external.read_bytes(),
                  "Unexpected DNS question visibility across tunnel")
            print("PASS OpenVPN: DNS over UDP/TCP inside tun0, encrypted UDP/11940 on client0")
        if args.evidence:
            args.evidence.mkdir()
            for file in outputs:
                shutil.copyfile(tmp / file, args.evidence / file)
        print("PASS private interfaces, UDP/TCP shared cache, ACL denial, uplink outage and recovery")
        if mode == "vpn-outage":
            print("PASS client link down: no DNS response, unchanged server counters; restored tunnel served a cache hit")
        else:
            print("6 DNS replies, 1 ACL denial, 2 upstream TCP connections, 3 hits, 3 misses, 1 error")


if __name__ == "__main__":
    main()
