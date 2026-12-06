"""Run one encrypted request and reply over a TCP connection."""

import struct
from socket import socket

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from hybrid_kem import (
    HybridKEM,
    MLKEM768_CIPHERTEXT_SIZE,
    MLKEM768_PUBLIC_KEY_SIZE,
    X25519_PUBLIC_KEY_SIZE,
)

OFFER_SIZE = X25519_PUBLIC_KEY_SIZE + MLKEM768_PUBLIC_KEY_SIZE
REPLY_SIZE = X25519_PUBLIC_KEY_SIZE + MLKEM768_CIPHERTEXT_SIZE
MAX_PAYLOAD_SIZE = 1024 * 1024
TAG_SIZE = 16
MAX_FRAME_SIZE = MAX_PAYLOAD_SIZE + TAG_SIZE

# Each fresh handshake derives two write keys. This demo encrypts exactly
# one message with each key, so the nonce is used only once per key.
NONCE = bytes(12)


def _recv_exact(sock: socket, size: int) -> bytes:
    """Read exactly size bytes, even if TCP delivers them in pieces."""
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("Connection closed before the frame was complete")
        data.extend(chunk)
    return bytes(data)


def send_frame(sock: socket, data: bytes) -> None:
    """Send a four-byte length prefix followed by the frame contents."""
    if len(data) > MAX_FRAME_SIZE:
        raise ValueError("Frame exceeds the size limit")
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_frame(sock: socket, limit: int = MAX_FRAME_SIZE) -> bytes:
    """Read a frame and check its size before reading the contents."""
    (size,) = struct.unpack("!I", _recv_exact(sock, 4))
    if size > limit:
        raise ValueError("Frame exceeds the size limit")
    return _recv_exact(sock, size)


def exchange(sock: socket, kem: HybridKEM, payload: bytes) -> bytes:
    """Complete the client handshake and return the decrypted echo."""
    if len(payload) > MAX_PAYLOAD_SIZE:
        raise ValueError("Payload exceeds the size limit")

    with kem.offer() as (offer, finish):
        send_frame(sock, offer)
        keys = finish(recv_frame(sock, REPLY_SIZE))

    # Bind the encrypted request and reply to this handshake.
    request = ChaCha20Poly1305(keys.client_write).encrypt(
        NONCE, payload, keys.transcript_hash
    )
    send_frame(sock, request)
    return ChaCha20Poly1305(keys.server_write).decrypt(
        NONCE, recv_frame(sock), keys.transcript_hash
    )


def echo_once(sock: socket, kem: HybridKEM) -> None:
    """Complete the server handshake and echo one authenticated payload."""
    offer = recv_frame(sock, OFFER_SIZE)
    reply, keys = kem.respond(offer)
    send_frame(sock, reply)

    # Decryption verifies the authentication tag before returning plaintext.
    payload = ChaCha20Poly1305(keys.client_write).decrypt(
        NONCE, recv_frame(sock), keys.transcript_hash
    )
    response = ChaCha20Poly1305(keys.server_write).encrypt(
        NONCE, payload, keys.transcript_hash
    )
    send_frame(sock, response)