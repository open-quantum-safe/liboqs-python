import ctypes as ct
import platform  # to learn the OS we're on
import random
from collections.abc import Callable
from unittest import mock

import oqs
from oqs.oqs import Signature, native

# Sigs for which unit testing is disabled
disabled_sig_patterns = []

if platform.system() == "Windows":
    disabled_sig_patterns = [""]

# External-mu (extmu) variants interpret the signed input as the externally
# computed mu rather than a raw message. For ML-DSA that mu is 64 bytes (FIPS
# 204); liboqs's own test suite likewise hardcodes this length for extmu.
EXTMU_MESSAGE_LEN = 64


def _message_len(alg_name: str) -> int:
    return EXTMU_MESSAGE_LEN if "-extmu" in alg_name else 100


def test_correctness() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_correctness, alg_name


def test_correctness_with_ctx_str() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        if not Signature(alg_name).details["sig_with_ctx_support"]:
            continue
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_correctness_with_ctx_str, alg_name


def check_correctness(alg_name: str) -> None:
    with oqs.Signature(alg_name) as sig:
        message = bytes(random.getrandbits(8) for _ in range(_message_len(alg_name)))
        public_key = sig.generate_keypair()
        signature = sig.sign(message)
        assert sig.verify(message, signature, public_key)  # noqa: S101


def check_correctness_with_ctx_str(alg_name: str) -> None:
    with oqs.Signature(alg_name) as sig:
        message = bytes(random.getrandbits(8) for _ in range(100))
        context = b"some context"
        public_key = sig.generate_keypair()
        signature = sig.sign_with_ctx_str(message, context)
        assert sig.verify_with_ctx_str(message, signature, context, public_key)  # noqa: S101


def test_is_extmu_flag() -> None:
    """The is_extmu flag is exposed consistently and set for external-mu variants."""
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg_name) as sig:
            expected = "-extmu" in alg_name
            assert sig.is_extmu == expected  # noqa: S101
            assert sig.details["is_extmu"] == expected  # noqa: S101


def test_sig_with_ctx_support_detection() -> None:
    """
    Test that sig_with_ctx_support matches the C API and that sign_with_ctx_str
    raises on unsupported algorithms.
    """
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with Signature(alg_name) as sig:
            # Check Python attribute matches C API
            c_api_result = native().OQS_SIG_supports_ctx_str(sig.method_name)
            assert bool(sig.sig_with_ctx_support) == bool(c_api_result), (  # noqa: S101
                f"sig_with_ctx_support mismatch for {alg_name}"
            )
            # If not supported, sign_with_ctx_str should raise
            if not sig.sig_with_ctx_support:
                try:
                    sig.sign_with_ctx_str(b"msg", b"context")
                except RuntimeError as e:
                    if "not supported" not in str(e):
                        msg = f"Unexpected exception message: {e}"
                        raise AssertionError(msg) from e
                else:
                    msg = f"sign_with_ctx_str did not raise for {alg_name} without context support"
                    raise AssertionError(msg)


def test_wrong_message() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_message, alg_name


def check_wrong_message(alg_name: str) -> None:
    with oqs.Signature(alg_name) as sig:
        message = bytes(random.getrandbits(8) for _ in range(_message_len(alg_name)))
        public_key = sig.generate_keypair()
        signature = sig.sign(message)
        wrong_message = bytes(random.getrandbits(8) for _ in range(len(message)))
        assert not (sig.verify(wrong_message, signature, public_key))  # noqa: S101


def test_wrong_signature() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_signature, alg_name


def check_wrong_signature(alg_name: str) -> None:
    with oqs.Signature(alg_name) as sig:
        message = bytes(random.getrandbits(8) for _ in range(_message_len(alg_name)))
        public_key = sig.generate_keypair()
        signature = sig.sign(message)
        wrong_signature = bytes(random.getrandbits(8) for _ in range(len(signature)))
        assert not (sig.verify(message, wrong_signature, public_key))  # noqa: S101


def test_wrong_public_key() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_public_key, alg_name


def check_wrong_public_key(alg_name: str) -> None:
    with oqs.Signature(alg_name) as sig:
        message = bytes(random.getrandbits(8) for _ in range(_message_len(alg_name)))
        public_key = sig.generate_keypair()
        signature = sig.sign(message)
        wrong_public_key = bytes(random.getrandbits(8) for _ in range(len(public_key)))
        assert not (sig.verify(message, signature, wrong_public_key))  # noqa: S101


def test_not_supported() -> None:
    try:
        with oqs.Signature("unsupported_sig"):
            pass
    except oqs.MechanismNotSupportedError:
        pass
    except Exception as ex:
        msg = f"An unexpected exception was raised: {ex}"
        raise AssertionError(msg) from ex
    else:
        msg = "oqs.MechanismNotSupportedError was not raised."
        raise AssertionError(msg)


def test_not_enabled() -> None:
    for alg_name in oqs.get_supported_sig_mechanisms():
        if alg_name not in oqs.get_enabled_sig_mechanisms():
            # Found a non-enabled but supported alg
            try:
                with oqs.Signature(alg_name):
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
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg_name) as sig:
            if sig.method_name.decode() != alg_name:
                msg = "Incorrect oqs.Signature.method_name"
                raise AssertionError(msg)
            if sig.alg_version is None:
                msg = "Undefined oqs.Signature.alg_version"
                raise AssertionError(msg)
            if not 1 <= sig.claimed_nist_level <= 5:
                msg = "Invalid oqs.Signature.claimed_nist_level"
                raise AssertionError(msg)
            if sig.length_public_key == 0:
                msg = "Incorrect oqs.Signature.length_public_key"
                raise AssertionError(msg)
            if sig.length_secret_key == 0:
                msg = "Incorrect oqs.Signature.length_secret_key"
                raise AssertionError(msg)
            if sig.length_signature == 0:
                msg = "Incorrect oqs.Signature.length_signature"
                raise AssertionError(msg)


def test_free_twice() -> None:
    lib = oqs.native()
    real_free = lib.OQS_SIG_free
    freed: list[object] = []

    def recording_free(ptr: object) -> None:
        freed.append(ptr)
        real_free(ptr)

    for alg_name in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg_name) as sig:
            secret_key = b"\x01" * sig.length_secret_key
        freed.clear()
        with mock.patch.object(lib, "OQS_SIG_free", recording_free):
            # Passing a secret key exercises the cleanse path in free().
            with oqs.Signature(alg_name, secret_key=secret_key) as obj:
                pass
            obj.free()  # Explicit free after the context manager must be a no-op.
        if len(freed) != 1:
            msg = f"{alg_name}: OQS_SIG_free called {len(freed)} times"
            raise AssertionError(msg)


def test_generate_keypair_cleanses_old_secret_key() -> None:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg_name) as sig:
            sig.generate_keypair()
            old_secret_key = sig.secret_key
            sig.generate_keypair()
            if any(old_secret_key.raw):
                msg = f"{alg_name}: generate_keypair() left the old secret key in memory"
                raise AssertionError(msg)


def test_constructor_failure_frees() -> None:
    lib = oqs.native()
    real_free = lib.OQS_SIG_free
    freed: list[object] = []

    def recording_free(ptr: object) -> None:
        freed.append(ptr)
        real_free(ptr)

    for alg_name in oqs.get_enabled_sig_mechanisms():
        freed.clear()
        with mock.patch.object(lib, "OQS_SIG_free", recording_free):
            try:
                oqs.Signature(alg_name, secret_key=b"")
            except ValueError:
                pass
            else:
                msg = f"An invalid secret key was accepted for {alg_name}"
                raise AssertionError(msg)
        if len(freed) != 1:
            msg = f"{alg_name}: OQS_SIG_free called {len(freed)} times"
            raise AssertionError(msg)


def test_new_returning_null_raises_runtime_error() -> None:
    alg_name = oqs.get_enabled_sig_mechanisms()[0]
    null = ct.POINTER(Signature)()
    with mock.patch.object(native(), "OQS_SIG_new", return_value=null):
        try:
            Signature(alg_name)
        except RuntimeError as e:
            if alg_name not in str(e):
                msg = f"RuntimeError does not name {alg_name}: {e}"
                raise AssertionError(msg) from e
        else:
            msg = "A NULL OQS_SIG_new result was not reported"
            raise AssertionError(msg)


def test_suf_cma_matches_native() -> None:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with Signature(alg_name) as sig:
            expected = bool(sig._sig.contents.suf_cma)  # noqa: SLF001
            if bool(sig.suf_cma) != expected or sig.details["is_suf_cma"] != expected:
                msg = f"{alg_name}: suf_cma does not match liboqs ({expected})"
                raise AssertionError(msg)


def _wrong_lengths(length: int) -> set[int]:
    # Empty, a bare 32-byte seed (e.g. ML-DSA rho with t1 = 0), off by one either way
    return {0, min(32, length - 1), length - 1, length + 1}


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


def test_wrong_length_public_key() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        if any(item in alg_name for item in disabled_sig_patterns):
            continue
        yield check_wrong_length_public_key, alg_name


def check_wrong_length_public_key(alg_name: str) -> None:
    with oqs.Signature(alg_name) as sig:
        message = bytes(_message_len(alg_name))
        signature = bytes(sig.length_signature)
        for n in _wrong_lengths(sig.length_public_key):
            public_key = bytes(n)
            _assert_raises_value_error(
                f"{alg_name}: verify() with a {n}-byte public key",
                sig.verify,
                message,
                signature,
                public_key,
            )
            if sig.sig_with_ctx_support:
                _assert_raises_value_error(
                    f"{alg_name}: verify_with_ctx_str() with a {n}-byte public key",
                    sig.verify_with_ctx_str,
                    message,
                    signature,
                    b"",
                    public_key,
                )


def test_wrong_length_secret_key() -> None:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg_name) as sig:
            length = sig.length_secret_key
        for n in _wrong_lengths(length):
            _assert_raises_value_error(
                f"{alg_name}: Signature() with a {n}-byte secret key",
                oqs.Signature,
                alg_name,
                secret_key=bytes(n),
            )


def test_export_secret_key_after_free() -> None:
    for alg_name in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg_name) as sig:
            sig.generate_keypair()
        try:
            sig.export_secret_key()
        except RuntimeError as ex:
            if "freed" not in str(ex):
                msg = f"{alg_name}: export_secret_key() raised an unexpected error: {ex}"
                raise AssertionError(msg) from ex
        else:
            msg = f"{alg_name}: export_secret_key() did not raise after free()"
            raise AssertionError(msg)


if __name__ == "__main__":
    try:
        import nose2

        nose2.main()
    except ImportError:
        msg_ = "nose2 module not found. Please install it with 'pip install nose2'."
        raise RuntimeError(msg_) from None
