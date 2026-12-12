import contextlib
import ctypes as ct
import logging
import platform  # to learn the OS we're on
import random
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

from typing import Tuple

from oqs.serialize import gen_or_load_stateful_signature_key

import oqs

_skip_names = ["LMS_SHA256_H20_W8_H10_W8", "LMS_SHA256_H20_W8_H15_W8", "LMS_SHA256_H20_W8_H20_W8"]

_KEY_DIR = Path(__file__).resolve().parent.parent / "data" / "xmss_xmssmt_keys"

# Sigs for which unit testing is disabled
disabled_sig_patterns = []

if platform.system() == "Windows":
    disabled_sig_patterns = [""]


def _load_or_generate_key(alg_name: str) -> Tuple[oqs.StatefulSignature, bytes]:
    private_key, public_key = gen_or_load_stateful_signature_key(alg_name, dir_name=_KEY_DIR)

    if private_key is not None:
        sig = oqs.StatefulSignature(alg_name, secret_key=private_key)
        return sig, public_key
    sig = oqs.StatefulSignature(alg_name)
    public_key = sig.generate_keypair()
    return sig, public_key


def test_correctness() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        if alg_name.startswith("LMS"):
            continue

        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_correctness, alg_name


def check_correctness(alg_name: str) -> None:
    sig, public_key = _load_or_generate_key(alg_name)
    message = bytes(random.getrandbits(8) for _ in range(100))
    signature = sig.sign(message)
    assert sig.verify(message, signature, public_key)  # noqa: S101


def test_wrong_message() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        if alg_name.startswith("LMS"):
            continue

        if any(item in alg_name for item in disabled_sig_patterns):
            continue

        yield check_wrong_message, alg_name


def check_wrong_message(alg_name: str) -> None:
    sig, public_key = _load_or_generate_key(alg_name)
    message = bytes(random.getrandbits(8) for _ in range(100))
    signature = sig.sign(message)
    wrong_message = bytes(random.getrandbits(8) for _ in range(len(message)))
    assert not (sig.verify(wrong_message, signature, public_key))  # noqa: S101


def test_wrong_signature() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        if alg_name.startswith("LMS"):
            continue

        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_signature, alg_name


def check_wrong_signature(alg_name: str) -> None:
    sig, public_key = _load_or_generate_key(alg_name)
    message = bytes(random.getrandbits(8) for _ in range(100))
    signature = sig.sign(message)
    wrong_signature = bytes(random.getrandbits(8) for _ in range(len(signature)))
    assert not (sig.verify(message, wrong_signature, public_key))  # noqa: S101


def test_wrong_public_key() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        if alg_name.startswith("LMS"):
            continue

        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_public_key, alg_name


def check_wrong_public_key(alg_name: str) -> None:
    sig, public_key = _load_or_generate_key(alg_name)
    message = bytes(random.getrandbits(8) for _ in range(100))
    signature = sig.sign(message)
    wrong_public_key = bytes(random.getrandbits(8) for _ in range(len(public_key)))
    assert not (sig.verify(message, signature, wrong_public_key))  # noqa: S101


def test_not_supported() -> None:
    try:
        with oqs.StatefulSignature("unsupported_sig"):
            pass
    except oqs.MechanismNotSupportedError:
        pass
    except Exception as ex:
        msg = f"An unexpected exception was raised: {ex}"
        raise AssertionError(msg) from ex
    else:
        msg = "oqs.MechanismNotSupportedError was not raised."
        raise AssertionError(msg)


def test_not_supported_message() -> None:
    # An unknown name lists the supported algorithms of its own family in the message.
    # Every XMSSMT name also starts with "XMSS", so XMSS and XMSSMT must not be mixed.
    for alg_name, prefix in (
        ("LMS_unknown", "LMS_"),
        ("XMSS-unknown", "XMSS-"),
        ("XMSSMT-unknown", "XMSSMT-"),
    ):
        family = [
            name for name in oqs.get_supported_stateful_sig_mechanisms() if name.startswith(prefix)
        ]
        try:
            with oqs.StatefulSignature(alg_name):
                pass
        except oqs.MechanismNotSupportedError as ex:
            expected = f"{alg_name} is not supported by OQS. Supported algorithms: " + ", ".join(
                family
            )
            if str(ex) != expected:
                msg = f"str(MechanismNotSupportedError) is {str(ex)!r}, expected {expected!r}"
                raise AssertionError(msg) from ex
        else:
            msg = f"oqs.MechanismNotSupportedError was not raised for {alg_name}."
            raise AssertionError(msg)


def test_not_enabled() -> None:
    for alg_name in oqs.get_supported_stateful_sig_mechanisms():
        if alg_name not in oqs.get_enabled_stateful_sig_mechanisms():
            # Found a non-enabled but supported alg
            try:
                with oqs.StatefulSignature(alg_name):
                    pass
            except oqs.MechanismNotEnabledError:
                pass
            except Exception as ex:
                msg = f"An unexpected exception was raised: {ex}"
                raise AssertionError(msg) from ex
            else:
                msg = "oqs.MechanismNotEnabledError was not raised."
                raise AssertionError(msg)


def test_python_attributes() -> None:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        if alg_name in _skip_names:
            logging.info("Skipping %s as it is in the skip list.", alg_name)
            continue

        with oqs.StatefulSignature(alg_name) as sig:
            if sig.method_name.decode() != alg_name:
                msg = "Incorrect oqs.StatefulSignature.method_name"
                raise AssertionError(msg)
            if sig.alg_version is None:
                msg = "Undefined oqs.StatefulSignature.alg_version"
                raise AssertionError(msg)
            if sig.length_public_key == 0:
                msg = "Incorrect oqs.StatefulSignature.length_public_key"
                raise AssertionError(msg)
            if sig.length_secret_key == 0:
                msg = "Incorrect oqs.StatefulSignature.length_secret_key"
                raise AssertionError(msg)
            if sig.length_signature == 0:
                msg = "Incorrect oqs.StatefulSignature.length_signature"
                raise AssertionError(msg)


# Fastest XMSS parameter set, used where a test needs a real secret key.
_KEYGEN_ALG = "XMSS-SHA2_10_256"

# Each native allocator paired with the function that releases what it returns.
_NATIVE_ALLOCATORS = {
    "OQS_SIG_STFL_new": "OQS_SIG_STFL_free",
    "OQS_SIG_STFL_SECRET_KEY_new": "OQS_SIG_STFL_SECRET_KEY_free",
}


@contextlib.contextmanager
def _track_native_allocations() -> Iterator[dict[str, list[int]]]:
    """Record the address of every native struct and secret key allocated or freed."""
    lib = oqs.native()
    log: dict[str, list[int]] = {name: [] for pair in _NATIVE_ALLOCATORS.items() for name in pair}

    def wrap(name: str, *, record_result: bool) -> object:
        real = getattr(lib, name)

        def wrapper(*args: object) -> object:
            result = real(*args)
            ptr = result if record_result else args[0]
            address = ct.cast(ptr, ct.c_void_p).value
            if address:
                log[name].append(address)
            return result

        return wrapper

    with contextlib.ExitStack() as stack:
        for new, free in _NATIVE_ALLOCATORS.items():
            stack.enter_context(mock.patch.object(lib, new, wrap(new, record_result=True)))
            stack.enter_context(mock.patch.object(lib, free, wrap(free, record_result=False)))
        yield log


def _assert_each_allocation_freed_once(log: dict[str, list[int]]) -> None:
    for new, free in _NATIVE_ALLOCATORS.items():
        if sorted(log[new]) != sorted(log[free]):
            msg = f"{new} returned {log[new]} but {free} received {log[free]}"
            raise AssertionError(msg)


def test_free() -> None:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        with _track_native_allocations() as log:
            sig = oqs.StatefulSignature(alg_name)
            sig.free()
            sig.free()  # A second call must not free anything again.
        if not log["OQS_SIG_STFL_new"]:
            msg = f"No OQS_SIG_STFL struct was allocated for {alg_name}"
            raise AssertionError(msg)
        _assert_each_allocation_freed_once(log)


def test_free_with_keypair() -> None:
    if _KEYGEN_ALG not in oqs.get_enabled_stateful_sig_mechanisms():
        return
    if any(item in _KEYGEN_ALG for item in disabled_sig_patterns):
        return
    with _track_native_allocations() as log:
        with oqs.StatefulSignature(_KEYGEN_ALG) as sig:
            sig.generate_keypair()
        sig.free()  # Explicit free after the context manager must be a no-op.
    if not log["OQS_SIG_STFL_SECRET_KEY_new"]:
        msg = "No secret key was allocated"
        raise AssertionError(msg)
    _assert_each_allocation_freed_once(log)


def test_constructor_failure_frees() -> None:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        with _track_native_allocations() as log:
            try:
                oqs.StatefulSignature(alg_name, secret_key=b"not a secret key")
            except ValueError:
                pass
            else:
                msg = f"An invalid secret key was accepted for {alg_name}"
                raise AssertionError(msg)
        if not log["OQS_SIG_STFL_SECRET_KEY_new"]:
            msg = f"No secret key was allocated for {alg_name}"
            raise AssertionError(msg)
        _assert_each_allocation_freed_once(log)


def _assert_raises_freed(label: str, call: Callable[[], object]) -> None:
    try:
        call()
    except RuntimeError as ex:
        if "freed" not in str(ex):
            msg = f"{label}() raised an unexpected error: {ex}"
            raise AssertionError(msg) from ex
    else:
        msg = f"{label}() did not raise after free()"
        raise AssertionError(msg)


def test_use_after_free() -> None:
    message, signature, public_key = b"message", b"signature", b"public key"
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        sig = oqs.StatefulSignature(alg_name)
        sig.free()
        calls: dict[str, Callable[[], object]] = {
            "generate_keypair": sig.generate_keypair,
            "sign": lambda s=sig: s.sign(message),
            "verify": lambda s=sig: s.verify(message, signature, public_key),
            "export_secret_key": sig.export_secret_key,
            "sigs_total": sig.sigs_total,
            "sigs_remaining": sig.sigs_remaining,
        }
        for name, call in calls.items():
            _assert_raises_freed(f"{alg_name}.{name}", call)


def _assert_raises_value_error(
    label: str, call: Callable[..., object], *args: object, **kwargs: object
) -> None:
    try:
        call(*args, **kwargs)
    except ValueError:
        pass
    else:
        msg = f"{label} did not raise ValueError"
        raise AssertionError(msg)


_LOCK_TEST_ALG = "XMSS-SHA2_10_256"


def _slow_native(name: str, events: list[str]) -> tuple[Callable[..., int], dict[str, int]]:
    """
    Wrap a native liboqs function so that each call sleeps while in progress.

    ctypes releases the GIL during native calls, so without a lock in the
    wrapper, concurrent callers overlap inside liboqs. The sleep makes any
    overlap certain to be observed rather than depending on timing.
    """
    real = getattr(oqs.native(), name)
    state = {"active": 0, "max_active": 0}
    counter_lock = threading.Lock()

    def slow(*args: object) -> int:
        with counter_lock:
            state["active"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
            events.append(f"{name} start")
        time.sleep(0.05)
        try:
            return real(*args)
        finally:
            with counter_lock:
                state["active"] -= 1
                events.append(f"{name} end")

    return slow, state


def test_concurrent_sign_is_serialized() -> None:
    # Two threads signing with the same stateful key at once could both use the
    # same one-time key index, which breaks XMSS/LMS security.
    if _LOCK_TEST_ALG not in oqs.get_enabled_stateful_sig_mechanisms():
        return
    events: list[str] = []
    slow_sign, state = _slow_native("OQS_SIG_STFL_sign", events)
    messages = [f"message {i}".encode() for i in range(4)]
    signatures: dict[bytes, bytes] = {}
    with oqs.StatefulSignature(_LOCK_TEST_ALG) as sig:
        public_key = sig.generate_keypair()
        with mock.patch.object(oqs.native(), "OQS_SIG_STFL_sign", slow_sign):

            def sign(message: bytes) -> None:
                signatures[message] = sig.sign(message)

            threads = [threading.Thread(target=sign, args=(m,)) for m in messages]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        if state["max_active"] != 1:
            msg = f"{state['max_active']} OQS_SIG_STFL_sign calls overlapped"
            raise AssertionError(msg)
        if sorted(signatures) != sorted(messages):
            msg = "Not every thread produced a signature"
            raise AssertionError(msg)
        for message, signature in signatures.items():
            if not sig.verify(message, signature, public_key):
                msg = "A concurrently produced signature does not verify"
                raise AssertionError(msg)
        # An XMSS signature starts with its 4-byte one-time key index (RFC 8391)
        indices = {signature[:4] for signature in signatures.values()}
        if len(indices) != len(messages):
            msg = "Concurrent signatures reused a one-time key index"
            raise AssertionError(msg)
        if sig.sigs_remaining() != sig.sigs_total() - len(messages):
            msg = "sigs_remaining() does not reflect every signature"
            raise AssertionError(msg)


def test_free_waits_for_sign() -> None:
    # free() racing with sign() would free the secret key while liboqs uses it.
    if _LOCK_TEST_ALG not in oqs.get_enabled_stateful_sig_mechanisms():
        return
    events: list[str] = []
    slow_sign, _ = _slow_native("OQS_SIG_STFL_sign", events)
    sig = oqs.StatefulSignature(_LOCK_TEST_ALG)
    try:
        sig.generate_keypair()
        with mock.patch.object(oqs.native(), "OQS_SIG_STFL_sign", slow_sign):
            signer = threading.Thread(target=sig.sign, args=(b"message",))
            signer.start()
            while "OQS_SIG_STFL_sign start" not in events:
                time.sleep(0.001)
            sig.free()
            events.append("free returned")
            signer.join()
    finally:
        sig.free()
    if events != ["OQS_SIG_STFL_sign start", "OQS_SIG_STFL_sign end", "free returned"]:
        msg = f"free() did not wait for sign(): {events}"
        raise AssertionError(msg)


def test_wrong_length_public_key() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_stateful_sig_mechanisms():
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_length_public_key, alg_name


def check_wrong_length_public_key(alg_name: str) -> None:
    # A short key must not reach OQS_SIG_STFL_verify, which reads length_public_key bytes.
    with oqs.StatefulSignature(alg_name) as sig:
        length = sig.length_public_key
        signature = bytes(sig.length_signature)
        for n in {0, min(32, length - 1), length - 1, length + 1}:
            _assert_raises_value_error(
                f"{alg_name}: verify() with a {n}-byte public key",
                sig.verify,
                b"message",
                signature,
                bytes(n),
            )


if __name__ == "__main__":
    try:
        import nose2

        nose2.main()
    except ImportError:
        msg_ = "nose2 module not found. Please install it with 'pip install nose2'."
        raise RuntimeError(msg_) from None
