#!/usr/bin/env python3
"""Install or stage the course's private DoT test origin."""
import argparse
from ipaddress import ip_address, ip_network
import os
from pathlib import Path
import shutil
import socket
import ssl
import time
import subprocess
import sys
import tempfile

NAME = "dot.course.test"
SERVICE = "course-dns-upstream.service"
PRIVATE = [ip_network(p) for p in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "127.0.0.0/8", "::1/128",
)]


def run(*args):
    subprocess.run(args, check=True)


def binary(name):
    path = shutil.which(name)
    if not path:
        raise ValueError(f"{name} is required")
    return path


def quoted(path):
    value = str(path)
    if any(c in value for c in '"\\\n\r%'):
        raise ValueError(f"unsupported path: {path!r}")
    return f'"{value}"'


def replace(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(text.encode())
            f.flush()
            os.fchmod(f.fileno(), 0o644)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def identity(config):
    # Publish the key and certificate as a pair by renaming their directory.
    dest = config / "identity"
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=config) as temp:
            pair = Path(temp) / "pair"
            pair.mkdir()
            run(binary("openssl"), "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "365",
                "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}",
                "-addext", "basicConstraints=critical,CA:FALSE",
                "-addext", "extendedKeyUsage=serverAuth",
                "-keyout", pair / "tls.key", "-out", pair / "public.pem")
            (pair / "tls.key").chmod(0o600)
            (pair / "public.pem").chmod(0o644)
            pair.chmod(0o755)
            pair.rename(dest)
    run(binary("openssl"), "x509", "-checkend", "0", "-noout", "-in", dest / "public.pem")
    cert, key = dest / "public.pem", dest / "tls.key"
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    return cert, key


def configuration(addr, port, allow, cert, key):
    return f"""server:
    interface: {addr}@{port}
    port: {port}
    tls-port: {port}
    tls-service-key: {quoted(key)}
    tls-service-pem: {quoted(cert)}
    do-ip4: {'yes' if addr.version == 4 else 'no'}
    do-ip6: {'yes' if addr.version == 6 else 'no'}
    do-udp: no
    do-tcp: yes
    username: ""
    chroot: ""
    directory: "/"
    pidfile: ""
    use-syslog: no
    do-daemonize: no
    module-config: "iterator"
    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse
    access-control: {allow} allow
    do-not-query-address: 0.0.0.0/0
    do-not-query-address: ::/0
    local-zone: "." static
    local-zone: "example.test." static
    local-data: "example.test. 30 IN SOA ns.example.test. admin.example.test. 1 60 60 3600 30"
    local-data: "example.test. 30 IN NS ns.example.test."
    local-data: "ns.example.test. 30 IN A 192.0.2.53"
    local-data: "www.example.test. 10 IN A 192.0.2.10"
    local-data: "www.example.test. 10 IN AAAA 2001:db8::10"
remote-control:
    control-enable: no
"""


def wait_tls(addr, port, cert):
    context = ssl.create_default_context(cafile=str(cert))
    for _ in range(30):
        try:
            with socket.create_connection((str(addr), port), timeout=.5) as sock:
                with context.wrap_socket(sock, server_hostname=NAME):
                    return
        except ConnectionRefusedError:
            time.sleep(.1)
    raise RuntimeError("upstream TLS socket did not open")


def install(args):
    addr = ip_address(args.address)
    if not any(addr in r for r in PRIVATE) or getattr(addr, "scope_id", None):
        raise ValueError("bind to a loopback or private IP")
    if not addr.is_loopback and not args.allow:
        raise ValueError("a private interface needs an explicit --allow client CIDR")
    prefix = ip_network(args.allow or f"{addr}/{addr.max_prefixlen}")
    if not any(prefix.subnet_of(r) for r in PRIVATE if r.version == prefix.version) or prefix.version != addr.version:
        raise ValueError("allow a private or loopback CIDR of the same address family")
    if not 1 <= args.port <= 65535:
        raise ValueError("invalid port")
    root = args.stage.resolve() if args.stage else Path("/")
    if args.stage and root == Path("/"):
        raise ValueError("--stage must be a separate directory")
    if not args.stage and (os.geteuid() or not Path("/run/systemd/system").is_dir()):
        raise ValueError("live installation needs root and running systemd")
    unbound = binary("unbound")
    check = binary("unbound-checkconf")
    config = root / "etc/course-dns-upstream"
    config.mkdir(parents=True, exist_ok=True)
    config.chmod(0o755)
    cert, key = identity(config)
    conf = configuration(addr, args.port, prefix, cert, key)
    with tempfile.TemporaryDirectory() as temp:
        trial = Path(temp) / "test.conf"
        trial.write_text(conf)
        run(check, trial)
    conf_file = config / "unbound.conf"
    unit_file = root / "etc/systemd/system" / SERVICE
    # systemd supplies the root-owned key to the dynamic service user.
    cred = Path("/run/credentials") / SERVICE / "tls.key"
    unit = f"""[Unit]
Description=Course DNS private DoT origin
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
DynamicUser=yes
LoadCredential=tls.key:/etc/course-dns-upstream/identity/tls.key
ExecStart={quoted(unbound)} -d -c /etc/course-dns-upstream/unbound.conf
Restart=on-failure
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
"""
    if not args.stage:
        conf = configuration(addr, args.port, prefix, cert, cred)
    old_files = {path: path.read_text() if path.exists() else None for path in (conf_file, unit_file)}
    was_active = not args.stage and subprocess.run(["systemctl", "is-active", "--quiet", SERVICE]).returncode == 0
    try:
        replace(conf_file, conf)
        replace(unit_file, unit)
        if not args.stage:
            run("systemctl", "daemon-reload")
            run("systemctl", "restart", SERVICE)
            wait_tls(addr, args.port, cert)
            run("systemctl", "is-active", SERVICE)
            run("systemctl", "enable", SERVICE)
    except (OSError, RuntimeError, subprocess.CalledProcessError):
        if not args.stage:
            subprocess.run(["systemctl", "stop", SERVICE])
        for path, old in old_files.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                replace(path, old)
        if not args.stage:
            run("systemctl", "daemon-reload")
            if was_active:
                run("systemctl", "start", SERVICE)
        raise
    print(f"TLS name: {NAME}\nPublic certificate: {cert}\nConfiguration: {conf_file}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, help="create local files without running systemd")
    parser.add_argument("--address", default="127.0.0.1")
    parser.add_argument("--allow", help="client CIDR (required for a private interface)")
    parser.add_argument("--port", type=int, default=8853)
    try:
        install(parser.parse_args())
    except (ValueError, OSError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
