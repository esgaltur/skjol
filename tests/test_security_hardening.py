"""Regression tests for fail-closed protection and safe artifact publication."""

import base64
import marshal
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.exceptions import InvalidTag

from pyobfuscator.cli import main as cli_main
from pyobfuscator.crypto import CryptoEngine
from pyobfuscator.obfuscator import Obfuscator
from pyobfuscator.pyd_protection import PydRuntimeProtector
from pyobfuscator.runtime_protection import RuntimeProtector


def metadata(**overrides):
    values = {
        "created": datetime.now().isoformat(),
        "license": "security-test",
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}",
        "checksum": "0" * 16,
        "expiration": None,
        "machines": [],
        "anti_debug": False,
        "domains": [],
        "vm_detect": False,
        "license_server": None,
        "license_offline": False,
    }
    values.update(overrides)
    return values


def payload_for(protector: RuntimeProtector, **metadata_overrides) -> bytes:
    bytecode = marshal.dumps(compile("print('protected-execution')", "security_test.py", "exec"))
    payload = protector._create_payload(bytecode, metadata(**metadata_overrides))
    return base64.b64encode(payload)


def execute_runtime(runtime: str, payload: bytes) -> None:
    namespace = {"__name__": "skjol_security_test_runtime"}
    exec(compile(runtime, "generated_runtime.py", "exec"), namespace)
    namespace["__skjol__"]("skjol_security_test", "security_test.py", payload)


@pytest.mark.parametrize("key", [b"", b"x" * 31, b"x" * 33, bytearray(32)])
def test_crypto_engine_requires_an_exact_256_bit_key(key) -> None:
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        CryptoEngine(key)


def test_crypto_engine_authenticates_associated_data() -> None:
    engine = CryptoEngine(b"k" * 32)
    encrypted = engine.encrypt(b"secret", b"format-v1")

    assert engine.decrypt(encrypted, b"format-v1") == b"secret"
    with pytest.raises(InvalidTag):
        engine.decrypt(encrypted, b"format-v2")
    with pytest.raises(ValueError, match="truncated"):
        engine.decrypt(b"short")


def test_missing_cryptography_fails_instead_of_using_custom_cipher(monkeypatch) -> None:
    import pyobfuscator.crypto as crypto_module

    monkeypatch.setattr(crypto_module, "HAS_CRYPTOGRAPHY", False)
    with pytest.raises(RuntimeError, match="custom cipher fallback has been removed"):
        CryptoEngine(b"k" * 32)


def test_runtime_uses_json_metadata_without_eval_and_rejects_unknown_fields() -> None:
    protector = RuntimeProtector(anti_debug=False)
    _, runtime = protector.protect_source("pass")

    assert "_mt = eval(" not in runtime
    assert "literal_eval" not in runtime
    with pytest.raises(RuntimeError, match="Invalid format"):
        execute_runtime(runtime, payload_for(protector, unexpected="rejected"))


def test_runtime_rejects_legacy_format_and_header_tampering() -> None:
    protector = RuntimeProtector(anti_debug=False)
    payload = bytearray(base64.b64decode(payload_for(protector)))
    _, runtime = protector.protect_source("pass")

    legacy = bytearray(payload)
    legacy[:8] = b"PYO00004"
    with pytest.raises(RuntimeError, match="Invalid format"):
        execute_runtime(runtime, base64.b64encode(legacy))

    damaged = bytearray(payload)
    damaged[-1] ^= 1
    with pytest.raises(RuntimeError, match="Data corrupted"):
        execute_runtime(runtime, base64.b64encode(damaged))


def test_invalid_expiration_and_domain_lookup_failure_deny_execution() -> None:
    expired_protector = RuntimeProtector(anti_debug=False)
    _, expired_runtime = expired_protector.protect_source("pass")
    with pytest.raises(RuntimeError, match="License expired"):
        execute_runtime(expired_runtime, payload_for(expired_protector, expiration="not-a-date"))

    domain_protector = RuntimeProtector(anti_debug=False)
    _, domain_runtime = domain_protector.protect_source("pass")
    with (
        patch("socket.gethostname", side_effect=OSError("unavailable")),
        patch("socket.getfqdn", side_effect=OSError("unavailable")),
        pytest.raises(RuntimeError, match="Domain unauthorized"),
    ):
        execute_runtime(domain_runtime, payload_for(domain_protector, domains=["allowed.example"]))


def test_network_license_is_fail_closed_unless_offline_is_explicit(capsys) -> None:
    denied = RuntimeProtector(anti_debug=False)
    _, denied_runtime = denied.protect_source("pass")
    with (
        patch("urllib.request.urlopen", side_effect=OSError("offline")),
        pytest.raises(RuntimeError, match="License expired"),
    ):
        execute_runtime(
            denied_runtime,
            payload_for(denied, license_server="https://licenses.example/validate"),
        )

    allowed = RuntimeProtector(anti_debug=False, allow_offline_license=True)
    _, allowed_runtime = allowed.protect_source("pass")
    with patch("urllib.request.urlopen", side_effect=OSError("offline")):
        execute_runtime(
            allowed_runtime,
            payload_for(
                allowed,
                license_server="https://licenses.example/validate",
                license_offline=True,
            ),
        )
    assert "protected-execution" in capsys.readouterr().out


def test_non_https_remote_license_endpoint_is_rejected_without_network_access() -> None:
    protector = RuntimeProtector(anti_debug=False, allow_offline_license=True)
    _, runtime = protector.protect_source("pass")
    with (
        patch("urllib.request.urlopen") as request,
        pytest.raises(RuntimeError, match="License expired"),
    ):
        execute_runtime(
            runtime,
            payload_for(
                protector,
                license_server="http://licenses.example/validate",
                license_offline=True,
            ),
        )
    request.assert_not_called()


def test_license_and_filename_newlines_cannot_inject_loader_source(tmp_path: Path) -> None:
    marker = tmp_path / "injected"
    injection = f"safe\n__import__('pathlib').Path({str(marker)!r}).write_text('bad')"

    for protector in (RuntimeProtector(anti_debug=False), PydRuntimeProtector(anti_debug=False)):
        protected = protector.protect_source("pass", "app.py\n" + injection)[0]
        compile(protected, "protected.py", "exec")

    assert not marker.exists()


def test_cli_refuses_to_overwrite_source_or_write_inside_input_tree(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    original = "print('source must survive')\n"
    source.write_text(original, encoding="utf-8")

    assert cli_main(["obfuscate", "-i", str(source), "-o", str(source)]) == 1
    assert source.read_text(encoding="utf-8") == original

    nested_output = tmp_path / "dist"
    assert cli_main(["obfuscate", "-i", str(tmp_path), "-o", str(nested_output)]) == 1
    assert not nested_output.exists()


def test_failed_directory_build_preserves_previous_output(tmp_path: Path) -> None:
    source = tmp_path / "src"
    output = tmp_path / "dist"
    source.mkdir()
    output.mkdir()
    (source / "good.py").write_text("print('new good')\n", encoding="utf-8")
    (source / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    previous = output / "good.py"
    previous.write_text("previous known-good build\n", encoding="utf-8")

    result = Obfuscator(anti_debug=False).protect_directory(source, output)

    assert result["runtime"] is None
    assert result["files"]["good.py"] == "success"
    assert result["files"]["broken.py"].startswith("error:")
    assert previous.read_text(encoding="utf-8") == "previous known-good build\n"
    assert not list(tmp_path.glob(".dist.skjol-*"))


def test_failed_native_build_is_an_error_and_does_not_publish(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    output = tmp_path / "dist"
    source.write_text("print('native')\n", encoding="utf-8")
    output.mkdir()
    previous = output / "app.py"
    previous.write_text("previous native build\n", encoding="utf-8")
    protector = PydRuntimeProtector(anti_debug=False)

    with (
        patch.object(protector, "build_pyd", return_value=None),
        pytest.raises(RuntimeError, match="no protected output was published"),
    ):
        protector.protect_file(source, output)

    assert previous.read_text(encoding="utf-8") == "previous native build\n"
    assert not list(tmp_path.glob(".dist.skjol-*"))


def test_pyd_python_runtime_executes_current_format_and_rejects_legacy(tmp_path: Path) -> None:
    protector = PydRuntimeProtector(anti_debug=False)
    protected, _, _ = protector.protect_source("print('pyd-current-format')", "app.py")
    runtime = protector.create_fallback_py_runtime(tmp_path)
    application = tmp_path / "app.py"
    application.write_text(protected, encoding="utf-8")

    execution = subprocess.run(
        [sys.executable, application.name],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert execution.returncode == 0, execution.stderr
    assert execution.stdout.strip() == "pyd-current-format"

    encoded = re.search(r"b'([^']+)'", protected).group(1)
    legacy = bytearray(base64.b64decode(encoded))
    legacy[:8] = b"PYD00003"
    application.write_text(
        protected.replace(encoded, base64.b64encode(legacy).decode("ascii")),
        encoding="utf-8",
    )
    rejected = subprocess.run(
        [sys.executable, application.name],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert rejected.returncode != 0
    assert "Invalid protected file format" in rejected.stderr
    assert runtime.exists()


@pytest.mark.parametrize("days", [-10, 0])
def test_cli_rejects_non_positive_expiration(tmp_path: Path, days: int) -> None:
    source = tmp_path / "app.py"
    output = tmp_path / "dist" / "app.py"
    source.write_text("pass\n", encoding="utf-8")

    result = cli_main([
        "obfuscate", "-i", str(source), "-o", str(output), "--expire-days", str(days)
    ])

    assert result == 1
    assert not output.exists()


def test_http_license_rejection_is_not_bypassed_by_offline_mode() -> None:
    import urllib.error

    protector = RuntimeProtector(anti_debug=False, allow_offline_license=True)
    _, runtime = protector.protect_source("pass")
    http_403 = urllib.error.HTTPError(
        "https://licenses.example/validate", 403, "Forbidden", {}, None
    )
    with (
        patch("urllib.request.urlopen", side_effect=http_403),
        pytest.raises(RuntimeError, match="License expired"),
    ):
        execute_runtime(
            runtime,
            payload_for(
                protector,
                license_server="https://licenses.example/validate",
                license_offline=True,
            ),
        )


def test_pyd_and_rust_reject_unsupported_security_policies() -> None:
    from pyobfuscator.runtime_backends import RustRuntimeBackend, RustRuntimeError

    pyd_obf = Obfuscator(use_pyd_compilation=True, anti_debug=False)
    assert isinstance(pyd_obf.runtime_protector, PydRuntimeProtector)

    with pytest.raises(ValueError, match="network license validation"):
        Obfuscator(
            use_pyd_compilation=True,
            enable_network_check=True,
            license_server_url="https://licenses.example/validate",
        )

    rust_obf = Obfuscator(
        runtime_backend="rust",
        enable_network_check=True,
        license_server_url="https://licenses.example/validate",
    )
    with pytest.raises(RustRuntimeError, match="network license validation"):
        RustRuntimeBackend(rust_obf)

    with pytest.raises(ValueError, match="must use https://"):
        RuntimeProtector(
            enable_network_check=True,
            license_server_url="http://licenses.example/validate",
        )


def test_whitebox_runtime_roundtrip_strips_padding_cleanly(capsys) -> None:
    protector = RuntimeProtector(anti_debug=False, use_whitebox=True)
    _, runtime = protector.protect_source("pass")
    execute_runtime(runtime, payload_for(protector))
    assert "protected-execution" in capsys.readouterr().out
