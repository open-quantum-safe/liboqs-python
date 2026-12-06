"""Benchmark hybrid key exchange and encrypted TCP echo on loopback."""

import argparse
import json
import math
import socket
from concurrent.futures import ThreadPoolExecutor
from secrets import token_bytes
from statistics import median
from time import perf_counter_ns

from hybrid_kem import (
    HybridKEM,
    HybridMessage,
    MLKEM768_CIPHERTEXT_SIZE,
    MLKEM768_PUBLIC_KEY_SIZE,
)
from transport import (
    MAX_PAYLOAD_SIZE,
    OFFER_SIZE,
    REPLY_SIZE,
    echo_once,
    exchange,
    recv_frame,
    send_frame,
)

WARMUP_RUNS = 5


def measure_tcp(pool, serve, request):
    """Time the client operation after establishing the TCP connection."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)

        def run_server():
            peer, _ = listener.accept()
            with peer:
                peer.settimeout(5)
                serve(peer)

        server = pool.submit(run_server)
        with socket.create_connection(listener.getsockname(), timeout=5) as client:
            start = perf_counter_ns()
            result = request(client)
            elapsed = perf_counter_ns() - start

        # Surface failures on either side before recording the measurement.
        server.result()
        return elapsed, result


def summarize(samples):
    """Report latency in microseconds using the nearest-rank p95."""
    ordered = sorted(samples)
    p95_index = math.ceil(0.95 * len(ordered)) - 1
    return {
        "median_us": median(ordered) / 1_000,
        "p95_us": ordered[p95_index] / 1_000,
    }


def run_benchmark(iterations, payload):
    psk = token_bytes(32)
    client_kem = HybridKEM(psk)
    server_kem = HybridKEM(psk)

    # Prepare real messages once so the serialization timer excludes key generation.
    with client_kem.offer() as (offer_wire, _):
        reply_wire, _ = server_kem.respond(offer_wire)
    offer = HybridMessage.parse(offer_wire, MLKEM768_PUBLIC_KEY_SIZE)
    reply = HybridMessage.parse(reply_wire, MLKEM768_CIPHERTEXT_SIZE)

    def plain_server(sock):
        send_frame(sock, recv_frame(sock))

    def plain_client(sock):
        send_frame(sock, payload)
        return recv_frame(sock)

    def handshake_server(sock):
        response, _ = server_kem.respond(recv_frame(sock, OFFER_SIZE))
        send_frame(sock, response)

    def handshake_client(sock):
        with client_kem.offer() as (wire, finish):
            finish(recv_reply_after_offer(sock, wire))

    def recv_reply_after_offer(sock, wire):
        send_frame(sock, wire)
        return recv_frame(sock, REPLY_SIZE)

    serialization = []
    plain_echo = []
    handshake = []
    encrypted_echo = []

    with ThreadPoolExecutor(max_workers=1) as pool:
        for index in range(WARMUP_RUNS + iterations):
            start = perf_counter_ns()
            HybridMessage.parse(
                offer.serialize(MLKEM768_PUBLIC_KEY_SIZE),
                MLKEM768_PUBLIC_KEY_SIZE,
            )
            HybridMessage.parse(
                reply.serialize(MLKEM768_CIPHERTEXT_SIZE),
                MLKEM768_CIPHERTEXT_SIZE,
            )
            serialization_ns = perf_counter_ns() - start

            plain_ns, plain_reply = measure_tcp(pool, plain_server, plain_client)
            handshake_ns, _ = measure_tcp(pool, handshake_server, handshake_client)
            encrypted_ns, encrypted_reply = measure_tcp(
                pool,
                lambda sock: echo_once(sock, server_kem),
                lambda sock: exchange(sock, client_kem, payload),
            )
            if plain_reply != payload or encrypted_reply != payload:
                raise RuntimeError("A benchmark echo returned the wrong payload")

            # Keep only the measured runs after warming up all four operations.
            if index >= WARMUP_RUNS:
                serialization.append(serialization_ns)
                plain_echo.append(plain_ns)
                handshake.append(handshake_ns)
                encrypted_echo.append(encrypted_ns)

    # Count application bytes sent and echoed, excluding framing and tags.
    encrypted_seconds = sum(encrypted_echo) / 1_000_000_000
    return {
        "iterations": iterations,
        "payload_bytes": len(payload),
        "serialize_and_parse_offer_and_reply": summarize(serialization),
        "plain_tcp_echo_rtt": summarize(plain_echo),
        "hybrid_handshake_rtt": summarize(handshake),
        "encrypted_echo_rtt_including_handshake": summarize(encrypted_echo),
        "encrypted_echo_payload_mib_per_second": (
            2 * iterations * len(payload) / encrypted_seconds / (1024 ** 2)
        ),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--payload-bytes", type=int, default=4096)
    args = parser.parse_args()

    if args.iterations < 1:
        parser.error("--iterations must be positive")
    if not 1 <= args.payload_bytes <= MAX_PAYLOAD_SIZE:
        parser.error(f"--payload-bytes must be between 1 and {MAX_PAYLOAD_SIZE}")

    results = run_benchmark(args.iterations, token_bytes(args.payload_bytes))
    print(json.dumps(results, indent=2))