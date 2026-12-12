# liboqs-python version 0.17.0

---

This release of liboqs-python is built for liboqs 0.17.0. If liboqs is not
found at runtime, liboqs-python now installs liboqs 0.17.0 automatically.

# Added in version 0.17.0

- Updated to liboqs 0.17.0.
- `KeyEncapsulation.encap_secret_seed(public_key, seed)` encapsulates
  deterministically from a seed, using `OQS_KEM_encaps_derand`. In liboqs
  0.17.0 only ML-KEM supports this, with a 32-byte seed. The new
  `length_encaps_seed` attribute, also in `details`, gives the seed length, or
  0 if the algorithm or the loaded liboqs does not support it.
- `oqs.destroy()` frees the OpenSSL objects that liboqs caches for the life of
  the process, and `oqs.thread_stop()` releases the calling thread's OpenSSL
  resources. Neither is called automatically. Call `destroy()` only once the
  process is completely finished with liboqs; see
  [README.md](https://github.com/open-quantum-safe/liboqs-python/blob/main/README.md).

# Fixes in version 0.17.0

- **`StatefulSignature` is safe to share between threads.** Its methods now
  hold a per-instance lock. Previously two threads signing with the same
  instance ran concurrently inside liboqs and could use the same one-time key,
  which breaks the security of XMSS and LMS. The lock does not help if the
  same secret key is loaded into two instances or two processes.
- `Signature.suf_cma` and `details["is_suf_cma"]` now report whether the
  algorithm is SUF-CMA. They were always `False`.
- The `KeyEncapsulation` and `Signature` constructors free the native struct
  when they raise, for example on a secret key of the wrong length. It
  previously leaked.
- After installing liboqs automatically, liboqs-python also looks for it in
  `lib64`, where CMake installs it on some distributions (Fedora, RHEL,
  openSUSE). Previously the first import failed there with "Could not load
  liboqs shared library", although the installation had succeeded.

# Behavior changes in version 0.17.0

- `KeyEncapsulation` and `Signature` raise `RuntimeError` naming the algorithm
  when liboqs cannot create the native object. Previously this surfaced as a
  `ValueError` that could be mistaken for an invalid key length.
- `str()` of `MechanismNotSupportedError` and `MechanismNotEnabledError` is now
  the full message, such as "ML-KEM-513 is not supported by OQS", which also
  appears in tracebacks. It used to be only the algorithm name, which is still
  available as the `alg_name` attribute. For an unknown LMS, XMSS or XMSSMT
  name, the message lists the supported algorithms of that family.

# Changes in liboqs 0.17.0 that liboqs-python users may notice

See the
[liboqs 0.17.0 release notes](https://github.com/open-quantum-safe/liboqs/blob/0.17.0/RELEASE.md)
for the full list. In particular:

- **Classic McEliece is disabled by default.** A liboqs built with default
  options, including the one liboqs-python installs automatically, does not
  include it. Configure liboqs with `-DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON` to
  use it. liboqs 0.18.0 will remove Classic McEliece.
- **UOV, MAYO and SNOVA were updated to NIST round 3.** The algorithm names are
  unchanged, but most parameter sets have new key and signature sizes, and
  keys and signatures from liboqs 0.16.0 do not work with 0.17.0.
- **MQOM v2 was replaced by MQOM v3.** The `mqom2_*` algorithms are removed and
  `mqom3_*` algorithms are added.
- **New signature algorithms**: SQIsign, SDitH, QR-UOV and FAEST, all enabled
  by default.
- The ML-DSA external-μ variants (`ML-DSA-44-extmu`, `ML-DSA-65-extmu`,
  `ML-DSA-87-extmu`), which liboqs-python supports since 0.16.0.1, are now
  available in a liboqs release.
- Building liboqs with OpenSSL, which is the default and is also what the
  automatic installer does, requires OpenSSL 3.0 or newer.

## About

The **Open Quantum Safe (OQS) project** has the goal of developing and
prototyping quantum-resistant cryptography. More information on OQS can be
found on our website https://openquantumsafe.org/ and on GitHub at
https://github.com/open-quantum-safe/.

**liboqs** is an open source C library for quantum-resistant cryptographic
algorithms. See more about liboqs at
[https://github.com/open-quantum-safe/liboqs/](https://github.com/open-quantum-safe/liboqs/),
including a list of supported algorithms.

**liboqs-python** is an open source Python 3 wrapper for the liboqs C library
for quantum-resistant cryptographic algorithms. Details about liboqs-python can
be found in
[README.md](https://github.com/open-quantum-safe/liboqs-python/blob/main/README.md).
See in particular limitations on intended use.

---

## Release notes

This release of liboqs-python was released on TODO release date. Its release
page on GitHub is
https://github.com/open-quantum-safe/liboqs-python/releases/tag/0.17.0.

---

## What's New

For a list of changes see
[CHANGES.md](https://github.com/open-quantum-safe/liboqs-python/blob/main/CHANGES.md).
