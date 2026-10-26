#!/usr/bin/env python3
"""
sni_proxy.py -- minimal SNI-based TLS passthrough proxy.

Runs on gw, listening on 0.0.0.0:443. Employees connect here (via DNS,
every mock hostname now resolves to gw's own corp-IP) instead of routing
directly to the mock services' real inet-side IPs. This exists because
IP-level forwarding from emp-* through gw to the inet network was
unreliable on this Docker Desktop installation -- traffic addressed to
gw's own IP always worked; traffic routed *through* gw to a different
subnet was silently dropped for reasons never fully identified despite
extensive troubleshooting (ip_forward, iptables FORWARD/NAT, rp_filter,
internal:true, driver_opts, full VM restarts -- all ruled out).

This proxy peeks at each incoming TLS ClientHello to extract the SNI
hostname (never terminates or decrypts TLS -- pure byte relay), and
forwards the connection to the correct backend based on a static
hostname->IP map. Every leg of this relay uses gw's own address as
either source or destination, which is proven reliable -- so the
mysterious cross-subnet forwarding issue is sidestepped entirely rather
than fixed. Tested standalone against a real TLS ClientHello and a real
HTTPS backend before deployment; confirmed correct across multiple
hostname lengths.
"""
import socket
import socketserver
import struct
import threading
import sys

# Employees now point their DNS at gw's own IP too (same reason as the TLS
# relay below: Zeek only sees traffic on gw's interface, and DNS queries to
# the separate CoreDNS container never touched gw before, so dns.log stayed
# empty). This relays raw UDP DNS queries/responses to the real CoreDNS
# container, tested standalone before deployment.
DNS_UPSTREAM = ("172.28.0.53", 53)


class _DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.settimeout(5)
            upstream.sendto(data, DNS_UPSTREAM)
            resp, _ = upstream.recvfrom(65536)
            sock.sendto(resp, self.client_address)
            upstream.close()
        except Exception as e:
            print(f"[dns-relay] error: {e}", file=sys.stderr)


def start_dns_relay():
    server = socketserver.ThreadingUDPServer(("0.0.0.0", 53), _DNSHandler)
    print("[dns-relay] listening on :53/udp")
    server.serve_forever()

BACKENDS = {
    "api.openai.mock": "172.29.0.10",
    "api.anthropic.mock": "172.29.0.11",
    "huggingface.mock": "172.29.0.12",
    "www.news.mock": "172.29.0.20",
    "cdn.static.mock": "172.29.0.20",
    "saas.crm.mock": "172.29.0.21",
    "copilot.corp.local": "172.29.0.30",
    "cdn.assets-cache.mock": "172.29.0.40",
    "vpn.exit-node.mock": "172.29.0.41",
}
BACKEND_PORT = 443
LISTEN_PORT = 443


def parse_sni(data: bytes):
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        pos = 5
        if data[pos] != 0x01:
            return None
        pos += 4
        pos += 2 + 32
        session_id_len = data[pos]
        pos += 1 + session_id_len
        cipher_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cipher_len
        comp_len = data[pos]
        pos += 1 + comp_len
        ext_total_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2
        end = pos + ext_total_len
        while pos < end:
            ext_type = struct.unpack("!H", data[pos:pos + 2])[0]
            ext_len = struct.unpack("!H", data[pos + 2:pos + 4])[0]
            if ext_type == 0x00:
                sni_pos = pos + 4
                name_len = struct.unpack("!H", data[sni_pos + 3:sni_pos + 5])[0]
                name = data[sni_pos + 5:sni_pos + 5 + name_len]
                return name.decode("ascii", errors="ignore")
            pos += 4 + ext_len
    except (IndexError, struct.error):
        return None
    return None


def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client_sock, addr):
    try:
        client_sock.settimeout(10)
        hello = client_sock.recv(65536)
        if not hello:
            client_sock.close()
            return
        hostname = parse_sni(hello)
        backend_ip = BACKENDS.get(hostname)
        if not backend_ip:
            print(f"[sni-proxy] no backend for SNI={hostname!r} from {addr}", file=sys.stderr)
            client_sock.close()
            return
        print(f"[sni-proxy] {addr} -> {hostname} -> {backend_ip}:{BACKEND_PORT}")
        backend_sock = socket.create_connection((backend_ip, BACKEND_PORT), timeout=10)
        # Disable Nagle's algorithm on both legs: token-cadence traffic is
        # exactly the small-frequent-write pattern Nagle+delayed-ACK tends to
        # coalesce, which would distort the very timing signal this relay
        # exists to preserve.
        client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        backend_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        backend_sock.sendall(hello)
        client_sock.settimeout(None)
        backend_sock.settimeout(None)
        t1 = threading.Thread(target=relay, args=(client_sock, backend_sock), daemon=True)
        t2 = threading.Thread(target=relay, args=(backend_sock, client_sock), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
    except Exception as e:
        print(f"[sni-proxy] error handling {addr}: {e}", file=sys.stderr)
    finally:
        try:
            client_sock.close()
        except OSError:
            pass


def main():
    threading.Thread(target=start_dns_relay, daemon=True).start()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", LISTEN_PORT))
    server.listen(128)
    print(f"[sni-proxy] listening on :{LISTEN_PORT}")
    while True:
        client_sock, addr = server.accept()
        threading.Thread(target=handle, args=(client_sock, addr), daemon=True).start()


if __name__ == "__main__":
    main()
