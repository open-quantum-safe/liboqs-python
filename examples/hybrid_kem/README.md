# X25519 and ML-KEM-768 hybrid key exchange example

This standalone example uses `liboqs-python` for ML-KEM-768 and
`cryptography` for X25519, HKDF-SHA256, and ChaCha20-Poly1305. It derives
separate write keys and demonstrates an encrypted TCP echo on loopback.
A randomly generated pre-shared key is supplied to both peers for the demo.

This example is intended for local testing and benchmarking.

## Run the example

Install native liboqs and the Python binding following the
[repository setup instructions](../../README.md). From the repository root,
install the example's additional dependency and run the tests:

```bash
python -m pip install cryptography==50.0.0
python -m unittest discover -s examples/hybrid_kem -v
python examples/hybrid_kem/benchmark.py --iterations 100 --payload-bytes 4096
```

The benchmark reports median and p95 latency for serialization and parsing,
plain TCP echo, hybrid key exchange, and encrypted echo. The encrypted echo
measurement includes a fresh handshake. Throughput counts application bytes
sent and echoed, and TCP connection setup is outside the timing.