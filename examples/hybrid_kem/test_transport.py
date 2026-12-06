"""Exercise the hybrid handshake and encrypted echo over loopback TCP."""

import socket
import unittest
from concurrent.futures import ThreadPoolExecutor
from secrets import token_bytes

from hybrid_kem import HybridKEM
from transport import echo_once, exchange


class TransportTests(unittest.TestCase):
    def test_encrypted_tcp_round_trip(self):
        psk = token_bytes(32)
        payload = b"Hybrid KEM encrypted TCP test"

        with socket.socket() as listener:
            # Let the OS choose an available port so the test needs no setup.
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)

            def serve():
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(5)
                    echo_once(peer, HybridKEM(psk))

            with ThreadPoolExecutor(max_workers=1) as pool:
                server = pool.submit(serve)
                with socket.create_connection(
                    listener.getsockname(), timeout=5
                ) as client:
                    echoed = exchange(client, HybridKEM(psk), payload)

                # Surface any exception raised by the server thread.
                server.result()

        self.assertEqual(echoed, payload)