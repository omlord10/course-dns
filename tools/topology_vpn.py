"""Point-to-point OpenVPN fixture for the isolated topology stand."""
from hashlib import sha256
import ssl
import subprocess
import time


def identity(tmp, role, usage):
    cert, key = (tmp / f"{role}.{ext}" for ext in ("pem", "key"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-noenc", "-days", "1", "-subj", f"/CN={role}.vpn.test",
                    "-addext", f"extendedKeyUsage={usage}", "-addext", "keyUsage=digitalSignature",
                    "-keyout", key, "-out", cert], check=True, capture_output=True)
    fingerprint = sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    return cert, key, ":".join(fingerprint[i:i+2] for i in range(0, len(fingerprint), 2))


def start_tunnel(stack, spawn, client_namespace, tmp, server_outer, server_inner, client_inner):
    server_cert, server_key, server_pin = identity(tmp, "resolver", "serverAuth")
    client_cert, client_key, client_pin = identity(tmp, "client", "clientAuth")
    common = ["openvpn", "--dev", "tun0", "--dev-type", "tun", "--disable-dco", "--proto", "udp4",
              "--tls-version-min", "1.2", "--data-ciphers", "AES-256-GCM", "--verb", "3"]
    server_log, client_log = (tmp / f"{role}-vpn.log" for role in ("server", "client"))
    server = spawn(stack, *common, "--tls-server", "--dh", "none", "--local", server_outer, "--port", "11940",
                   "--ifconfig", server_inner, client_inner, "--cert", server_cert, "--key", server_key,
                   "--peer-fingerprint", client_pin, "--remote-cert-tls", "client", "--log", server_log)
    client = spawn(stack, *client_namespace, *common, "--tls-client", "--remote", server_outer, "11940",
                   "--ifconfig", client_inner, server_inner, "--nobind", "--cert", client_cert, "--key", client_key,
                   "--peer-fingerprint", server_pin, "--remote-cert-tls", "server", "--log", client_log)
    for _ in range(150):
        logs = [p.read_text() if p.exists() else "" for p in (server_log, client_log)]
        if any(p.poll() is not None for p in (server, client)):
            break
        if all("Initialization Sequence Completed" in log for log in logs):
            summaries = {}
            for role, log in zip(("resolver", "client"), logs):
                lines = [line.split(" Data Channel: ", 1)[1] for line in log.splitlines() if " Data Channel: " in line]
                if not lines or "cipher 'AES-256-GCM'" not in lines[-1]:
                    raise RuntimeError(f"Could not confirm negotiated data cipher for {role}")
                summaries[role] = lines[-1]
            return summaries
        time.sleep(0.1)
    raise RuntimeError("OpenVPN tunnel startup failed:\n" + "\n".join(logs))
