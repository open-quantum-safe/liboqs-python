"""Test the byte format for the hybrid handshake messages."""

import unittest

from hybrid_kem import (
    HybridMessage,
    MLKEM768_CIPHERTEXT_SIZE,
    MLKEM768_PUBLIC_KEY_SIZE,
    X25519_PUBLIC_KEY_SIZE,
)


class HybridMessageTests(unittest.TestCase):
    def test_client_offer_and_server_reply_round_trip(self):
        x25519 = b"\x01" * X25519_PUBLIC_KEY_SIZE

        # Use distinct placeholder bytes to verify where each field starts.
        # These tests only exercise serialization, so no keys are generated.
        for mlkem_size in (MLKEM768_PUBLIC_KEY_SIZE, MLKEM768_CIPHERTEXT_SIZE):
            with self.subTest(mlkem_size=mlkem_size):
                mlkem = b"\x02" * mlkem_size
                original = HybridMessage(x25519=x25519, mlkem=mlkem)

                wire = original.serialize(mlkem_size)

                self.assertEqual(wire, x25519 + mlkem)
                self.assertEqual(HybridMessage.parse(wire, mlkem_size), original)

    def test_truncated_client_offer_is_rejected(self):
        offer_size = X25519_PUBLIC_KEY_SIZE + MLKEM768_PUBLIC_KEY_SIZE
        truncated_offer = bytes(offer_size - 1)

        with self.assertRaisesRegex(ValueError, "Invalid hybrid message length"):
            HybridMessage.parse(truncated_offer, MLKEM768_PUBLIC_KEY_SIZE)