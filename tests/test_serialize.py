from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import oqs
from oqs import serialize


def test_generated_xmss_fixture_is_loaded_from_the_same_directory() -> None:
    name = "XMSS-SHA2_16_256"
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        fixtures = root / "custom" / "xmss_xmssmt_keys"
        default = root / "default" / "xmss_xmssmt_keys"
        # Exercise the DER round trip without generating an expensive XMSS key.
        with (
            mock.patch.object(serialize, "_KEY_DIR", default),
            mock.patch.object(oqs, "StatefulSignature") as signature,
        ):
            signer = signature.return_value.__enter__.return_value
            signer.method_name = name.encode()
            signer.export_secret_key.return_value = b"private"
            signer.generate_keypair.return_value = b"public"
            first = serialize.gen_or_load_stateful_signature_key(name, fixtures)
            second = serialize.gen_or_load_stateful_signature_key(name, str(fixtures))

        signature.assert_called_once_with(name)
        assert first == second == (b"private", b"public")  # noqa: S101
        assert (fixtures.parent / "tmp_keys" / "xmss-sha2_16_256.der").is_file()  # noqa: S101


def test_custom_directory_ignores_the_default_fixture_cache() -> None:
    name = "XMSS-SHA2_20_256"
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        default = root / "xmss_xmssmt_keys"
        cache = root / "tmp_keys"
        cache.mkdir()
        signer = mock.Mock(method_name=name.encode())
        signer.export_secret_key.return_value = b"default"
        serialize.serialize_stateful_signature_key(
            signer, b"public", str(cache / f"{name.lower()}.der")
        )

        with mock.patch.object(serialize, "_KEY_DIR", default):
            pair = serialize.gen_or_load_stateful_signature_key(name, root / "other")

        assert pair == (None, None)  # noqa: S101
