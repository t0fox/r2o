#!/usr/bin/env python3
"""Send fixed-rate HTTPS requests from the LAN namespace and record phase times."""

import argparse
import csv
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor


PAYLOADS = {"small": b"verified LAN/WAN response\n", "bulk": b"x" * 65536}


def request(context, address, host, due, path, payload):
    start = time.monotonic_ns()
    connected = handshake = first_byte = finished = start
    transferred = 0
    error = ""
    try:
        with socket.create_connection((address, 443), timeout=3) as raw:
            connected = time.monotonic_ns()
            with context.wrap_socket(raw, server_hostname=host) as tls:
                handshake = time.monotonic_ns()
                tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                first = tls.recv(8192)
                first_byte = time.monotonic_ns()
                body = bytearray(first)
                while b"\r\n\r\n" not in body and len(body) < 8192:
                    block = tls.recv(8192)
                    if not block:
                        break
                    body.extend(block)
                headers, separator, remainder = body.partition(b"\r\n\r\n")
                if not separator or not headers.startswith(b"HTTP/1.1 200 OK\r\n"):
                    raise ValueError("invalid HTTP status")
                expected_length = f"Content-Length: {len(payload)}".encode()
                if expected_length not in headers.split(b"\r\n"):
                    raise ValueError("invalid Content-Length")
                while len(remainder) < len(payload):
                    block = tls.recv(min(8192, len(payload) - len(remainder)))
                    if not block:
                        break
                    remainder.extend(block)
                finished = time.monotonic_ns()
                transferred = len(remainder)
                if remainder != payload:
                    raise ValueError("incomplete or invalid response body")
    except (OSError, ValueError) as failure:
        error = type(failure).__name__
        finished = time.monotonic_ns()
    return due, start, connected, handshake, first_byte, finished, transferred, error


def bounded_int(minimum, maximum):
    """Return an argparse converter for a bounded positive integer."""
    def convert(text):
        value = int(text)
        if not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(f"expected {minimum} to {maximum}")
        return value
    return convert


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address")
    parser.add_argument("host")
    parser.add_argument("ca")
    parser.add_argument("rate", type=bounded_int(1, 200))
    parser.add_argument("seconds", type=bounded_int(1, 120))
    parser.add_argument("--body", choices=PAYLOADS, default="bulk")
    args = parser.parse_args()
    payload = PAYLOADS[args.body]
    path = "/load" if args.body == "bulk" else "/"

    context = ssl.create_default_context(cafile=args.ca)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
    context.options |= ssl.OP_NO_TICKET
    writer = csv.writer(sys.stdout, dialect="excel-tab", lineterminator="\n")
    writer.writerow(("due_ns", "start_ns", "connected_ns", "tls_ns", "first_byte_ns",
                     "end_ns", "body_bytes", "error"))
    with ThreadPoolExecutor(max_workers=args.rate) as pool:
        origin = time.monotonic_ns()
        results = []
        for number in range(args.rate * args.seconds):
            due = origin + number * 1_000_000_000 // args.rate
            remaining = due - time.monotonic_ns()
            if remaining > 0:
                time.sleep(remaining / 1_000_000_000)
            results.append(pool.submit(request, context, args.address, args.host, due, path, payload))
        failed = False
        for future in results:
            row = future.result()
            writer.writerow(row)
            failed |= bool(row[-1])
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
