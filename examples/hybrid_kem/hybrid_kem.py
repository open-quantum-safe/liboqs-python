"""Encode hybrid handshake messages and derive directional session keys."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256

X25519_PUBLIC_KEY_SIZE = 32

# The client offer carries an ML-KEM public key.
# The server reply carries an ML-KEM ciphertext.
MLKEM768_PUBLIC_KEY_SIZE = 1184
MLKEM768_CIPHERTEXT_SIZE = 1088

# Give this handshake format its own identifier for key derivation.
SUITE = b"oqs-hybrid-kem-example-v1/X25519+ML-KEM-768+HKDF-SHA256"


@dataclass(frozen=True)
class HybridMessage:
    """An X25519 public key paired with an ML-KEM public key or ciphertext."""

    x25519: bytes
    mlkem: bytes

    def serialize(self, expected_mlkem_size: int) -> bytes:
        """Encode the two fields as one byte string for transmission."""
        if len(self.x25519) != X25519_PUBLIC_KEY_SIZE:
            raise ValueError("Invalid X25519 public key length")
        if len(self.mlkem) != expected_mlkem_size:
            raise ValueError("Invalid ML-KEM field length")

        # The receiver knows the size of each field, so no delimiter is needed.
        return self.x25519 + self.mlkem

    @classmethod
    def parse(cls, wire: bytes, expected_mlkem_size: int) -> "HybridMessage":
        """Recover the fields from a client offer or server reply."""
        split = X25519_PUBLIC_KEY_SIZE

        # Reject truncated messages and messages with extra bytes before slicing.
        if len(wire) != split + expected_mlkem_size:
            raise ValueError("Invalid hybrid message length")

        return cls(x25519=wire[:split], mlkem=wire[split:])


@dataclass(frozen=True)
class SessionKeys:
    """One write key per direction, plus the hash of the handshake messages."""

    client_write: bytes = field(repr=False)
    server_write: bytes = field(repr=False)
    transcript_hash: bytes


@contextmanager
def _client_offer():
    """Generate the client offer and retain the keys needed for the reply."""
    # Load the crypto libraries when generating keys. The serialization tests
    # can run before these dependencies are installed.
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    import oqs

    # Generate a fresh X25519 key pair for this handshake.
    x25519_private = X25519PrivateKey.generate()
    x25519_public = x25519_private.public_key().public_bytes_raw()

    # Keep the ML-KEM context open until the caller processes the server reply.
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        mlkem_public = kem.generate_keypair()
        offer = HybridMessage(x25519=x25519_public, mlkem=mlkem_public)
        wire = offer.serialize(MLKEM768_PUBLIC_KEY_SIZE)

        # Send only the wire bytes. The private key and KEM context stay local.
        yield wire, x25519_private, kem


def _server_reply(offer_wire: bytes) -> tuple[bytes, bytes, bytes]:
    """Build the public reply and return the server's two local shared secrets."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )

    import oqs

    # Decode the client offer before passing either public key to a library.
    offer = HybridMessage.parse(offer_wire, MLKEM768_PUBLIC_KEY_SIZE)

    # Generate a fresh server X25519 key and agree on the classical secret.
    server_private = X25519PrivateKey.generate()
    client_public = X25519PublicKey.from_public_bytes(offer.x25519)
    classical_secret = server_private.exchange(client_public)

    # Encapsulate to the client's ML-KEM public key. The ciphertext goes
    # in the reply, and the shared secret stays on the server.
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        ciphertext, quantum_secret = kem.encap_secret(offer.mlkem)

    reply = HybridMessage(
        x25519=server_private.public_key().public_bytes_raw(),
        mlkem=ciphertext,
    )
    reply_wire = reply.serialize(MLKEM768_CIPHERTEXT_SIZE)
    return reply_wire, classical_secret, quantum_secret


def _client_shared_secrets(
    reply_wire: bytes, client_private, client_kem
) -> tuple[bytes, bytes]:
    """Process the server's reply while the client's ML-KEM context is open."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    reply = HybridMessage.parse(reply_wire, MLKEM768_CIPHERTEXT_SIZE)
    server_public = X25519PublicKey.from_public_bytes(reply.x25519)

    classical_secret = client_private.exchange(server_public)
    quantum_secret = client_kem.decap_secret(reply.mlkem)
    return classical_secret, quantum_secret


def _derive_session_keys(
    classical_secret: bytes,
    quantum_secret: bytes,
    offer_wire: bytes,
    reply_wire: bytes,
    psk: bytes,
) -> SessionKeys:
    """Combine both shared secrets and a pre-shared key using HKDF-SHA256."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    if len(psk) != 32:
        raise ValueError("Expected a 32-byte random pre-shared key")

    # Bind the keys to this exact offer and reply, in that order.
    transcript_hash = sha256(SUITE + offer_wire + reply_wire).digest()

    # Derive 32 bytes for each direction from the same handshake inputs.
    key_material = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=transcript_hash,
        info=SUITE,
    ).derive(classical_secret + quantum_secret + psk)

    return SessionKeys(
        client_write=key_material[:32],
        server_write=key_material[32:],
        transcript_hash=transcript_hash,
    )


class HybridKEM:
    """Coordinate one hybrid handshake between peers that share a PSK."""

    def __init__(self, psk: bytes):
        if len(psk) != 32:
            raise ValueError("Expected a 32-byte random pre-shared key")
        self._psk = psk

    @contextmanager
    def offer(self):
        """Yield the public client offer and a one-use reply handler."""
        with _client_offer() as (offer_wire, client_private, client_kem):
            used = False

            def finish(reply_wire: bytes) -> SessionKeys:
                nonlocal used
                if used:
                    raise RuntimeError("This client exchange is no longer active")

                # Consume this handshake even if the reply turns out to be invalid.
                used = True
                classical, quantum = _client_shared_secrets(
                    reply_wire, client_private, client_kem
                )
                return _derive_session_keys(
                    classical, quantum, offer_wire, reply_wire, self._psk
                )

            try:
                yield offer_wire, finish
            finally:
                # Prevent the caller from using finish after liboqs closes.
                used = True

    def respond(self, offer_wire: bytes) -> tuple[bytes, SessionKeys]:
        """Return the public server reply and the server's local session keys."""
        reply_wire, classical, quantum = _server_reply(offer_wire)
        keys = _derive_session_keys(
            classical, quantum, offer_wire, reply_wire, self._psk
        )
        return reply_wire, keys