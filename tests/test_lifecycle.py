import subprocess
import sys
from pathlib import Path

import oqs

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_isolated(code: str) -> subprocess.CompletedProcess[str]:
    # liboqs must not be used after OQS_destroy(), so each of these runs in its
    # own interpreter instead of in the test process.
    return subprocess.run(  # noqa: S603
        [sys.executable, "-W", "ignore", "-c", code],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def _assert_ok(result: subprocess.CompletedProcess[str], expected: str) -> None:
    if result.returncode != 0 or expected not in result.stdout:
        msg = f"exit code {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        raise AssertionError(msg)


def test_exported() -> None:
    for name in ("destroy", "thread_stop"):
        if name not in oqs.__all__ or not callable(getattr(oqs, name)):
            msg = f"oqs.{name} is not exported"
            raise AssertionError(msg)


def test_destroy_after_use() -> None:
    # The OpenSSL objects that destroy() frees are only fetched once liboqs has
    # used them, so exercise an OpenSSL-backed algorithm (AES) first if enabled.
    result = _run_isolated(
        "import oqs\n"
        "alg = 'FrodoKEM-640-AES' if oqs.is_kem_enabled('FrodoKEM-640-AES') else 'ML-KEM-768'\n"
        "with oqs.KeyEncapsulation(alg) as kem:\n"
        "    ct, ss = kem.encap_secret(kem.generate_keypair())\n"
        "    assert kem.decap_secret(ct) == ss\n"
        "oqs.destroy()\n"
        "oqs.destroy()  # calling it again is harmless\n"
        "print('destroyed')\n"
    )
    _assert_ok(result, "destroyed")


def test_thread_stop_in_worker() -> None:
    result = _run_isolated(
        "import threading, oqs\n"
        "done = []\n"
        "def work():\n"
        "    with oqs.KeyEncapsulation('ML-KEM-768') as kem:\n"
        "        ct, ss = kem.encap_secret(kem.generate_keypair())\n"
        "        assert kem.decap_secret(ct) == ss\n"
        "    oqs.thread_stop()\n"
        "    done.append(True)\n"
        "t = threading.Thread(target=work)\n"
        "t.start(); t.join()\n"
        "assert done, 'worker thread failed'\n"
        "with oqs.Signature('ML-DSA-65') as sig:\n"
        "    pk = sig.generate_keypair()\n"
        "    assert sig.verify(b'm', sig.sign(b'm'), pk)\n"
        "print('main thread still works')\n"
    )
    _assert_ok(result, "main thread still works")
