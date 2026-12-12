# Version 0.17.0 - December 12, 2026

- Updated to liboqs 0.17.0
- Added `KeyEncapsulation.encap_secret_seed()`, which encapsulates
  deterministically from a seed (only ML-KEM supports this in liboqs 0.17.0),
  and the `length_encaps_seed` attribute; `KeyEncapsulation` now matches the
  `OQS_KEM` layout of liboqs 0.17.0,
  https://github.com/open-quantum-safe/liboqs-python/pull/167
- Added `oqs.destroy()` and `oqs.thread_stop()`, which free the OpenSSL
  objects that liboqs caches for the process and for the calling thread,
  https://github.com/open-quantum-safe/liboqs-python/pull/169
- `StatefulSignature` methods now hold a per-instance lock, so threads sharing
  an instance cannot sign with the same one-time key, and `free()` waits for a
  call in progress,
  https://github.com/open-quantum-safe/liboqs-python/pull/168
- Fixed `Signature.suf_cma` and `details["is_suf_cma"]`, which were always
  `False`; `KeyEncapsulation` and `Signature` now raise `RuntimeError` naming
  the algorithm when liboqs cannot create the native object,
  https://github.com/open-quantum-safe/liboqs-python/pull/166
- Fixed the `KeyEncapsulation` and `Signature` constructors leaking the native
  struct when they raise, for example on a secret key of the wrong length,
  https://github.com/open-quantum-safe/liboqs-python/pull/165
- `MechanismNotSupportedError` and `MechanismNotEnabledError` now show their
  full message in `str()` and tracebacks, including the list of supported or
  enabled algorithms, instead of only the algorithm name; the lists for XMSS
  and XMSSMT no longer include each other's algorithms,
  https://github.com/open-quantum-safe/liboqs-python/pull/175
- Fixed the first import failing with "Could not load liboqs shared library"
  when the automatic installation put liboqs in `lib64`, as on Fedora, RHEL
  and openSUSE,
  https://github.com/open-quantum-safe/liboqs-python/pull/171
- Fixed the documented Docker command for running the unit tests,
  https://github.com/open-quantum-safe/liboqs-python/pull/173
- Added a GOVERNANCE file,
  https://github.com/open-quantum-safe/liboqs-python/pull/164

# Version 0.16.0.2 - October 28, 2026

- Security fix: public keys, ciphertexts and secret keys of the wrong length
  now raise `ValueError`. Previously a short value was zero-padded, which
  allowed ML-DSA signature forgery and ML-KEM shared-secret recovery when an
  application passed an empty or very short public key, and
  `StatefulSignature.verify` read past the end of a short public key,
  https://github.com/open-quantum-safe/liboqs-python/security/advisories/GHSA-w696-4vrr-x6x3
- Fixed `StatefulSignature` leaking its native `OQS_SIG_STFL` struct and secret
  key; `free()` now securely erases and frees both, is safe to call more than
  once on every class, and makes later `StatefulSignature` method calls raise
  `RuntimeError`,
  https://github.com/open-quantum-safe/liboqs-python/pull/160
- Fixed publishing to PyPI, which rejected packages built with hatchling 1.32,
  https://github.com/open-quantum-safe/liboqs-python/pull/158

# Version 0.16.0.1 - September 23, 2026

- Security fix: the automatic liboqs installation no longer runs commands
  through a shell, which allowed command injection via `PYOQS_VERSION` and
  the install paths,
  https://github.com/open-quantum-safe/liboqs-python/security/advisories/GHSA-pw23-r5gj-42g8
- Added support for the ML-DSA external-mu variants when liboqs provides
  them, https://github.com/open-quantum-safe/liboqs-python/pull/154
- Added installation instructions for Windows and Raspberry Pi,
  https://github.com/open-quantum-safe/liboqs-python/pull/135
- Releases are now published to PyPI automatically,
  https://github.com/open-quantum-safe/liboqs-python/pull/150

# Version 0.16.0 - July 23, 2026

- Updated to liboqs 0.16.0
- Added the `PYOQS_VERSION` environment variable to override the liboqs
  release installed automatically at runtime,
  https://github.com/open-quantum-safe/liboqs-python/pull/140
- Fixed the Windows shared library lookup to search for both `oqs.dll` and
  `liboqs.dll`,
  https://github.com/open-quantum-safe/liboqs-python/pull/117
- Fixed a `faulthandler` import error under Robot Framework,
  https://github.com/open-quantum-safe/liboqs-python/pull/129
- Fixed `StatefulSignature.export_secret_key` `TypeError`s on Windows,
  https://github.com/open-quantum-safe/liboqs-python/pull/141
- Fixed a `StatefulSignature` segfault when liboqs is built without stateful
  signature key generation support,
  https://github.com/open-quantum-safe/liboqs-python/pull/144
- Updated the Python versions used in CI,
  https://github.com/open-quantum-safe/liboqs-python/pull/143
- Removed the `docker/` directory,
  https://github.com/open-quantum-safe/liboqs-python/pull/145

# Version 0.14.0 - August 9, 2025

- Added type checking and automatic linting/formatting, https://github.com/open-quantum-safe/liboqs-python/pull/97
- Added a utility function for de-structuring version strings in `oqs.py`
  - `version(version_str: str) -> tuple[str, str, str]:` - Returns a tuple
    containing the (major, minor, patch) versions
- A warning is issued only if the liboqs-python version's major and minor
  numbers differ from those of liboqs, ignoring the patch version
- Added stateful signature support via the `StatefulSignature` class
- New enumeration helpers `get_enabled_stateful_sig_mechanisms()` and
  `get_supported_stateful_sig_mechanisms()`
- ML-KEM keys can be generated from a seed via
  `KeyEncapsulation.generate_keypair_seed()`.
- Minimum required Python 3 version bumped to 3.11

# Version 0.12.0 - January 15, 2025

- Fixes https://github.com/open-quantum-safe/liboqs-python/issues/98. The API
  that NIST has introduced in
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
  for ML-DSA includes a context string of length >= 0. Added new API for
  signing with a context string
  - `Signature.sign_with_ctx_str(self, message, context)`
  - `Signature.verify_with_ctx_str(self, message, signature, context,
public_key)`
- When operations fail (i.e., `OQS_SUCCESS != 0`) in functions returning
  non-boolean objects, a `RuntimeError` is now raised, instead of returning 0
- Bugfix on Linux platforms, `c_int` -> `c_size_t` for buffer sizes
- Pyright type checking fixes
- Updated examples to use `ML-KEM` and `ML-DSA` as the defaults

# Version 0.10.0 - April 1, 2024

- Replaced CHANGES by
  [CHANGES.md](https://github.com/open-quantum-safe/liboqs-python/blob/main/CHANGES.md),
  as we now use Markdown format to keep track of changes in new releases
- Removed the NIST PRNG as the latter is no longer exposed by liboqs' public
  API
- liboqs is installed automatically if it is not detected at runtime

# Version 0.9.0 - October 30, 2023

- This is a maintenance release, minor deprecation fixes
- Python minimum required version is enforced to Python 3.8 in `pyproject.toml`
- To follow Python conventions, renamed in `oqs/oqs.py`:
  - `is_KEM_enabled()` -> `is_kem_enabled()`
  - `get_enabled_KEM_mechanisms()` -> `get_enabled_kem_mechanisms()`
  - `get_supported_KEM_mechanisms()` -> `get_supported_kem_mechanisms()`

# Version 0.8.0 - July 5, 2023

- This is a maintenance release, minor fixes
- Minimalistic Docker support
- Migrated installation method to `pyproject.toml`
- Removed AppVeyor and CircleCI, all continuous integration is now done via
  GitHub actions

# Version 0.7.2 - August 27, 2022

- Added library version retrieval functions:
  - `oqs_version()`
  - `oqs_python_version()`

# Version 0.7.1 - January 5, 2022

- Release numbering updated to match liboqs
- Added macOS support on CircleCI, we now support macOS & Linux (CircleCI) and
  Windows (AppVeyor)

# Version 0.4.0 - November 28, 2020

- Renamed 'master' branch to 'main'

# Version 0.3.0 - June 10, 2020

- The liboqs handle has now module-private visibility in `oqs.py` so clients
  can not access it directly; can be accessed via the new `oqs.native()`
  function
- Closing
  #7 [link](https://github.com/open-quantum-safe/liboqs-python/issues/7), all
  issues addressed
- Added AppVeyor continuous integration

# Version 0.2.1 - January 22, 2020

- Added a signature example
- Added partial support for RNGs from `<oqs/rand.h>`
- Added an RNG example

# Version 0.2.0 - October 8, 2019

- This release updates for compatibility with liboqs 0.2.0, which contains
  new/updated algorithms based on NIST Round 2 submissions.

# Version 0.1.0 - April 23, 2019

- Initial release
