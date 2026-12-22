#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the echo_server sample: echo_test.py [--tls CA.der] [--bytes N] [--host IP]"""

import argparse
import os
import socket
import ssl
import sys
import threading
import time

PORT = 4242


def echo(sock, data):
    """Send data while receiving it back, return what arrived."""
    received = bytearray()
    if isinstance(sock, ssl.SSLSocket):
        # An SSLSocket cannot be used from two threads
        for i in range(0, len(data), 1000):
            chunk = data[i : i + 1000]
            sock.sendall(chunk)
            while len(received) < i + len(chunk):
                part = sock.recv(4096)
                if not part:
                    return received
                received += part
        return received

    threading.Thread(target=sock.sendall, args=(data,), daemon=True).start()
    while len(received) < len(data):
        part = sock.recv(65536)
        if not part:
            break
        received += part
    return received


def run(host, size, context, label):
    data = os.urandom(size)
    start = time.time()
    with socket.create_connection((host, PORT), timeout=10) as sock:
        if context:
            sock = context.wrap_socket(sock, server_hostname="localhost")
            label += f" {sock.version()} {sock.cipher()[0]}"
            label += f", handshake {(time.time() - start) * 1000:.0f} ms"
        start = time.time()
        received = echo(sock, data)
        rate = len(received) * 8 / (time.time() - start) / 1e6
        if context:
            sock.close()
    ok = received == data
    print(f"{'PASS' if ok else 'FAIL'} {label}: {len(received)}/{size} bytes, {rate:.1f} Mbit/s")
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tls", metavar="CA.der", help="use TLS and verify the server with this CA")
    parser.add_argument("--bytes", type=int, default=1000000)
    parser.add_argument("--host", default="192.168.0.50")
    args = parser.parse_args()

    if not args.tls:
        return 0 if run(args.host, args.bytes, None, "TCP") else 1

    with open(args.tls, "rb") as file:
        ca = ssl.DER_cert_to_PEM_cert(file.read())
    ok = True
    for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
        context = ssl.create_default_context(cadata=ca)
        # The CA of the sample has no key usage extension
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        context.minimum_version = context.maximum_version = version
        ok &= run(args.host, args.bytes, context, "TLS")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
