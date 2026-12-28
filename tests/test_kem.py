import ctypes as ct
import os
import pickle
import platform  # to learn the OS we're on
import random
from collections.abc import Callable
from unittest import mock

import oqs

# KEMs for which unit testing is disabled
disabled_KEM_patterns = []  # noqa: N816

if platform.system() == "Windows":
    disabled_KEM_patterns = [""]  # noqa: N816


def test_seed_generation() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        if any(item in alg_name for item in disabled_KEM_patterns):
            continue

        if oqs.KeyEncapsulation(alg_name).length_keypair_seed == 0:
            # Skip KEMs that do not support seed generation
            continue

        yield check_seed_generation, alg_name


def check_seed_generation(alg_name: str) -> None:
    with oqs.KeyEncapsulation(alg_name) as kem:
        length = kem.length_keypair_seed
        seed = os.urandom(length)  # Ensure the seed can be generated
        public_key = kem.generate_keypair_seed(seed)
        ciphertext, shared_secret_server = kem.encap_secret(public_key)
        shared_secret_client = kem.decap_secret(ciphertext)
        assert shared_secret_client == shared_secret_server  # noqa: S101


def test_encaps_seed() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        if any(item in alg_name for item in disabled_KEM_patterns):
            continue
        with oqs.KeyEncapsulation(alg_name) as kem:
            if kem.length_encaps_seed == 0:
                # Skip KEMs that do not support derandomized encapsulation
                continue
        yield check_encaps_seed, alg_name


def check_encaps_seed(alg_name: str) -> None:
    with oqs.KeyEncapsulation(alg_name) as kem:
        public_key = kem.generate_keypair()
        seed = os.urandom(kem.length_encaps_seed)
        ciphertext, shared_secret = kem.encap_secret_seed(public_key, seed)
        if kem.encap_secret_seed(public_key, seed) != (ciphertext, shared_secret):
            msg = f"{alg_name}: encap_secret_seed() is not deterministic"
            raise AssertionError(msg)
        if kem.decap_secret(ciphertext) != shared_secret:
            msg = f"{alg_name}: decapsulated secret does not match"
            raise AssertionError(msg)
        other_seed = bytes(b ^ 0xFF for b in seed)
        if kem.encap_secret_seed(public_key, other_seed)[0] == ciphertext:
            msg = f"{alg_name}: different seeds gave the same ciphertext"
            raise AssertionError(msg)
        for n in _wrong_lengths(kem.length_encaps_seed):
            _assert_raises_value_error(
                f"{alg_name}: encap_secret_seed() with a {n}-byte seed",
                kem.encap_secret_seed,
                public_key,
                bytes(n),
            )
        for n in _wrong_lengths(kem.length_public_key):
            _assert_raises_value_error(
                f"{alg_name}: encap_secret_seed() with a {n}-byte public key",
                kem.encap_secret_seed,
                bytes(n),
                seed,
            )


def test_encaps_seed_lengths() -> None:
    # FIPS 203: ML-KEM key generation takes d || z (64 bytes), encapsulation takes m (32 bytes)
    for alg_name in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        if not oqs.is_kem_enabled(alg_name):
            continue
        with oqs.KeyEncapsulation(alg_name) as kem:
            if (kem.length_keypair_seed, kem.length_encaps_seed) != (64, 32):
                msg = (
                    f"{alg_name}: seed lengths {kem.length_keypair_seed}, "
                    f"{kem.length_encaps_seed}; expected 64, 32"
                )
                raise AssertionError(msg)
            if kem.details["length_encaps_seed"] != 32:
                msg = f"{alg_name}: details['length_encaps_seed'] is not 32"
                raise AssertionError(msg)


def test_struct_layout_matches_liboqs() -> None:
    # liboqs sets all five callbacks for every KEM (schemes without derandomized
    # support get stubs that return OQS_ERROR). If the ctypes fields drift from
    # liboqs's OQS_KEM, some of these read a length field (often 0) or the same
    # function twice.
    if not oqs.oqs._KEM_ENCAPS_DERAND_SUPPORTED:  # noqa: SLF001
        return
    callbacks = ("keypair_derand_cb", "keypair_cb", "encaps_derand_cb", "encaps_cb", "decaps_cb")
    for alg_name in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg_name) as kem:
            native_kem = kem._kem.contents  # noqa: SLF001
            pointers = [getattr(native_kem, name) for name in callbacks]
            if not all(pointers) or len(set(pointers)) != len(pointers):
                found = dict(zip(callbacks, pointers, strict=True))
                msg = f"{alg_name}: KEM callbacks look misaligned: {found}"
                raise AssertionError(msg)


def test_encaps_seed_unsupported() -> None:
    # A liboqs without OQS_KEM_encaps_derand must report no encaps seed and
    # raise rather than read a field it does not have or call into liboqs.
    alg_name = "ML-KEM-768"
    if not oqs.is_kem_enabled(alg_name):
        return
    with (
        mock.patch.object(oqs.oqs, "_KEM_ENCAPS_DERAND_SUPPORTED", new=False),
        oqs.KeyEncapsulation(alg_name) as kem,
    ):
        public_key = kem.generate_keypair()
        if kem.length_encaps_seed != 0 or kem.details["length_encaps_seed"] != 0:
            msg = "length_encaps_seed is nonzero without OQS_KEM_encaps_derand"
            raise AssertionError(msg)
        try:
            kem.encap_secret_seed(public_key, bytes(32))
        except RuntimeError:
            pass
        else:
            msg = "encap_secret_seed() did not raise without OQS_KEM_encaps_derand"
            raise AssertionError(msg)


def test_correctness() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        if any(item in alg_name for item in disabled_KEM_patterns):
            continue
        yield check_correctness, alg_name


def check_correctness(alg_name: str) -> None:
    with oqs.KeyEncapsulation(alg_name) as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret_server = kem.encap_secret(public_key)
        shared_secret_client = kem.decap_secret(ciphertext)
        assert shared_secret_client == shared_secret_server  # noqa: S101


def test_wrong_ciphertext() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        if any(item in alg_name for item in disabled_KEM_patterns):
            continue
        yield check_wrong_ciphertext, alg_name


def check_wrong_ciphertext(alg_name: str) -> None:
    with oqs.KeyEncapsulation(alg_name) as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret_server = kem.encap_secret(public_key)
        wrong_ciphertext = bytes(random.getrandbits(8) for _ in range(len(ciphertext)))
        try:
            shared_secret_client = kem.decap_secret(wrong_ciphertext)
            assert shared_secret_client != shared_secret_server  # noqa: S101
        except RuntimeError:
            pass
        except Exception as ex:
            msg = f"An unexpected exception was raised: {ex}"
            raise AssertionError(msg) from ex


def test_not_supported() -> None:
    try:
        with oqs.KeyEncapsulation("unsupported_sig"):
            pass
    except oqs.MechanismNotSupportedError:
        pass
    except Exception as ex:
        msg = f"An unexpected exception was raised {ex}"
        raise AssertionError(msg) from ex
    else:
        msg = "oqs.MechanismNotSupportedError was not raised."
        raise AssertionError(msg)


def test_not_enabled() -> None:
    for alg_name in oqs.get_supported_kem_mechanisms():
        if alg_name not in oqs.get_enabled_kem_mechanisms():
            # Found a non-enabled but supported alg
            try:
                with oqs.KeyEncapsulation(alg_name):
                    pass
            except oqs.MechanismNotEnabledError:
                pass
            except Exception as ex:
                msg = f"An unexpected exception was raised: {ex}"
                raise AssertionError(msg) from ex
            else:
                msg = "oqs.MechanismNotEnabledError was not raised."
                raise AssertionError(msg)


def test_not_supported_message() -> None:
    try:
        with oqs.KeyEncapsulation("unsupported_kem"):
            pass
    except oqs.MechanismNotSupportedError as ex:
        expected = "unsupported_kem is not supported by OQS"
        if str(ex) != expected:
            msg = f"str(MechanismNotSupportedError) is {str(ex)!r}, expected {expected!r}"
            raise AssertionError(msg) from ex
    else:
        msg = "oqs.MechanismNotSupportedError was not raised."
        raise AssertionError(msg)


def test_not_enabled_message() -> None:
    ex = oqs.MechanismNotEnabledError("ML-KEM-512", enabled=["ML-KEM-768", "ML-KEM-1024"])
    expected = (
        "ML-KEM-512 is supported but not enabled by OQS. "
        "Enabled algorithms: ML-KEM-768, ML-KEM-1024"
    )
    if str(ex) != expected:
        msg = f"str(MechanismNotEnabledError) is {str(ex)!r}, expected {expected!r}"
        raise AssertionError(msg)
    # The exception still pickles (e.g. across multiprocessing) with its whole message.
    # self.args holds only alg_name, so the list of enabled algorithms comes back only
    # if the instance's attributes are restored, not rebuilt from the constructor.
    restored = pickle.loads(pickle.dumps(ex))  # noqa: S301
    if str(restored) != expected or restored.alg_name != "ML-KEM-512":
        msg = f"MechanismNotEnabledError changed when pickled: {str(restored)!r}"
        raise AssertionError(msg)


def test_python_attributes() -> None:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg_name) as kem:
            if kem.method_name.decode() != alg_name:
                msg = "Incorrect oqs.KeyEncapsulation.method_name"
                raise AssertionError(msg)
            if kem.alg_version is None:
                msg = "Undefined oqs.KeyEncapsulation.alg_version"
                raise AssertionError(msg)
            if not 1 <= kem.claimed_nist_level <= 5:
                msg = "Invalid oqs.KeyEncapsulation.claimed_nist_level"
                raise AssertionError(msg)
            if kem.length_public_key == 0:
                msg = "Incorrect oqs.KeyEncapsulation.length_public_key"
                raise AssertionError(msg)
            if kem.length_secret_key == 0:
                msg = "Incorrect oqs.KeyEncapsulation.length_secret_key"
                raise AssertionError(msg)
            if kem.length_ciphertext == 0:
                msg = "Incorrect oqs.KeyEncapsulation.length_signature"
                raise AssertionError(msg)
            if kem.length_shared_secret == 0:
                msg = "Incorrect oqs.KeyEncapsulation.length_shared_secret"
                raise AssertionError(msg)
            # Just to check that the property exists.
            if kem.length_keypair_seed is None:
                msg = "Undefined oqs.KeyEncapsulation.length_keypair_seed"
                raise AssertionError(msg)


def test_free_twice() -> None:
    lib = oqs.native()
    real_free = lib.OQS_KEM_free
    freed: list[object] = []

    def recording_free(ptr: object) -> None:
        freed.append(ptr)
        real_free(ptr)

    for alg_name in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg_name) as kem:
            secret_key = b"\x01" * kem.length_secret_key
        freed.clear()
        with mock.patch.object(lib, "OQS_KEM_free", recording_free):
            # Passing a secret key exercises the cleanse path in free().
            with oqs.KeyEncapsulation(alg_name, secret_key=secret_key) as obj:
                pass
            obj.free()  # Explicit free after the context manager must be a no-op.
        if len(freed) != 1:
            msg = f"{alg_name}: OQS_KEM_free called {len(freed)} times"
            raise AssertionError(msg)


def test_generate_keypair_cleanses_old_secret_key() -> None:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg_name) as kem:
            kem.generate_keypair()
            old_secret_key = kem.secret_key
            kem.generate_keypair()
            if any(old_secret_key.raw):
                msg = f"{alg_name}: generate_keypair() left the old secret key in memory"
                raise AssertionError(msg)
            if kem.length_keypair_seed == 0:
                continue
            old_secret_key = kem.secret_key
            kem.generate_keypair_seed(os.urandom(kem.length_keypair_seed))
            if any(old_secret_key.raw):
                msg = f"{alg_name}: generate_keypair_seed() left the old secret key in memory"
                raise AssertionError(msg)


def test_constructor_failure_frees() -> None:
    lib = oqs.native()
    real_free = lib.OQS_KEM_free
    freed: list[object] = []

    def recording_free(ptr: object) -> None:
        freed.append(ptr)
        real_free(ptr)

    for alg_name in oqs.get_enabled_kem_mechanisms():
        freed.clear()
        with mock.patch.object(lib, "OQS_KEM_free", recording_free):
            try:
                oqs.KeyEncapsulation(alg_name, secret_key=b"")
            except ValueError:
                pass
            else:
                msg = f"An invalid secret key was accepted for {alg_name}"
                raise AssertionError(msg)
        if len(freed) != 1:
            msg = f"{alg_name}: OQS_KEM_free called {len(freed)} times"
            raise AssertionError(msg)


def test_new_returning_null_raises_runtime_error() -> None:
    alg_name = oqs.get_enabled_kem_mechanisms()[0]
    null = ct.POINTER(oqs.KeyEncapsulation)()
    with mock.patch.object(oqs.native(), "OQS_KEM_new", return_value=null):
        try:
            oqs.KeyEncapsulation(alg_name)
        except RuntimeError as e:
            if alg_name not in str(e):
                msg = f"RuntimeError does not name {alg_name}: {e}"
                raise AssertionError(msg) from e
        else:
            msg = "A NULL OQS_KEM_new result was not reported"
            raise AssertionError(msg)


def _wrong_lengths(length: int) -> set[int]:
    # Empty, a bare 32-byte seed (e.g. ML-KEM rho with t-hat = 0), off by one either way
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
    for alg_name in oqs.get_enabled_kem_mechanisms():
        if any(item in alg_name for item in disabled_KEM_patterns):
            continue
        yield check_wrong_length_public_key, alg_name


def check_wrong_length_public_key(alg_name: str) -> None:
    with oqs.KeyEncapsulation(alg_name) as kem:
        for n in _wrong_lengths(kem.length_public_key):
            _assert_raises_value_error(
                f"{alg_name}: encap_secret() with a {n}-byte public key",
                kem.encap_secret,
                bytes(n),
            )


def test_wrong_length_ciphertext() -> tuple[None, str]:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        if any(item in alg_name for item in disabled_KEM_patterns):
            continue
        yield check_wrong_length_ciphertext, alg_name


def check_wrong_length_ciphertext(alg_name: str) -> None:
    with oqs.KeyEncapsulation(alg_name) as kem:
        kem.generate_keypair()
        for n in _wrong_lengths(kem.length_ciphertext):
            _assert_raises_value_error(
                f"{alg_name}: decap_secret() with a {n}-byte ciphertext",
                kem.decap_secret,
                bytes(n),
            )


def test_wrong_length_secret_key() -> None:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg_name) as kem:
            length = kem.length_secret_key
        for n in _wrong_lengths(length):
            _assert_raises_value_error(
                f"{alg_name}: KeyEncapsulation() with a {n}-byte secret key",
                oqs.KeyEncapsulation,
                alg_name,
                secret_key=bytes(n),
            )


def test_export_secret_key_after_free() -> None:
    for alg_name in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg_name) as kem:
            kem.generate_keypair()
        try:
            kem.export_secret_key()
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
