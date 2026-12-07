# -*- coding: utf-8 -*-
"""
Runtime Protection with PYD (Cython-compiled) runtime module.

This creates protected Python files that require a compiled .pyd runtime
module to execute, making reverse engineering much harder.

Uses AES-256-GCM encryption with PBKDF2 key derivation for strong protection.

Features:
- AES-256-GCM encryption with PBKDF2 key derivation
- Cython compilation to native binary (.pyd/.so)
- Anti-debugging detection
- Time-based license expiration
- Hardware/machine binding
- Code integrity verification
- Memory protection (sensitive data clearing)
"""

import base64
import hashlib
import json
import marshal
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple, Dict, Any, List, Callable

from ._version import __version__
from .constants import PRODUCT_NAME, RUNTIME_ENTRY_POINT, RUNTIME_MODULE_PREFIX
from .crypto import CryptoEngine, get_machine_id
from .infrastructure.secure_files import (
    atomic_write_bytes,
    atomic_write_text,
    publish_directory,
    staged_directory,
    validate_directory_output,
    validate_file_output,
)


class PydRuntimeProtector:
    """
    Creates protected Python files with a compiled .pyd runtime module.

    The protection works by:
    1. Compiling source to bytecode
    2. Encrypting the bytecode with AES-256-GCM
    3. Creating a Cython-compiled .pyd runtime that decrypts and executes

    Additional security features:
    - Anti-debugging detection
    - Time-based license expiration
    - Hardware/machine binding
    - Code integrity verification
    """

    MAGIC = b'PYD00004'  # JSON metadata and authenticated format header
    VERSION = b'\x00\x04'

    # Default filename constants
    DEFAULT_FILENAME = '<protected>'
    SETUP_PY_FILENAME = 'setup.py'

    # Error messages (centralized to avoid duplication)
    ERR_INVALID_FORMAT = "Invalid protected file format"
    ERR_CORRUPTED = "Protected file corrupted or tampered"
    ERR_AUTH_FAILED = "Authentication failed - data corrupted or tampered"
    ERR_DEBUG_DETECTED = "Debugging detected - execution blocked"
    ERR_LICENSE_EXPIRED = "License expired - please renew"
    ERR_MACHINE_UNAUTHORIZED = "Machine not authorized. ID: {machine_id}"
    ERR_DOMAIN_UNAUTHORIZED = "Domain not authorized"

    # Debug detection strings (centralized)
    DEBUG_ENV_VARS = ['PYTHONDEBUG', 'PYCHARM_DEBUG', 'PYDEVD_USE_FRAME_EVAL',
                      'DEBUGPY_LAUNCHER_PORT', 'PYTHONBREAKPOINT']
    DEBUG_MODULES = ['pydevd', 'debugpy', 'pdb', '_pydevd_bundle']
    DEBUG_FRAME_INDICATORS = ['pydevd', 'debugpy', 'pdb']

    # Machine ID constants
    WMIC_COMMAND = ['wmic', 'diskdrive', 'get', 'serialnumber']
    SERIAL_NUMBER_HEADER = 'SerialNumber'

    def __init__(
        self,
        license_info: str = "Skjol PYD Protection",
        encryption_key: Optional[bytes] = None,
        expiration_date: Optional[datetime] = None,
        allowed_machines: Optional[List[str]] = None,
        anti_debug: bool = True,
        domain_lock: Optional[List[str]] = None
    ):
        """
        Initialize the PydRuntimeProtector.

        Args:
            license_info: License/author information embedded in protected files
            encryption_key: Custom encryption key (32 bytes), or auto-generated
            expiration_date: Optional expiration date for the protected code
            allowed_machines: List of allowed machine IDs (use get_machine_id())
            anti_debug: Enable anti-debugging protection
            domain_lock: List of allowed domain names (for web apps)
        """
        self.license_info = license_info
        self.encryption_key = self._generate_key() if encryption_key is None else encryption_key
        self.crypto = CryptoEngine(self.encryption_key)
        self.runtime_id = self._generate_runtime_id()
        self.expiration_date = expiration_date
        self.allowed_machines = allowed_machines or []
        self.anti_debug = anti_debug
        self.domain_lock = domain_lock or []

    @staticmethod
    def get_machine_id() -> str:
        """
        Get a unique machine identifier for hardware binding.

        Returns:
            A hash of machine-specific information.
        """
        return get_machine_id()

    def _generate_key(self) -> bytes:
        """Generate a random encryption key."""
        return os.urandom(32)

    def _generate_runtime_id(self) -> str:
        """Generate a unique runtime identifier."""
        return hashlib.sha256(self.encryption_key).hexdigest()[:6]

    def _compile_source(self, source: str, filename: Optional[str] = None) -> bytes:
        """Compile Python source to bytecode."""
        if filename is None:
            filename = self.DEFAULT_FILENAME
        code = compile(source, filename, 'exec')
        return marshal.dumps(code)

    def _create_payload(self, bytecode: bytes, metadata: Dict[str, Any]) -> bytes:
        """Create the encrypted payload with header."""
        compressed = zlib.compress(bytecode, level=9)
        meta_bytes = json.dumps(
            metadata, ensure_ascii=True, sort_keys=True, separators=(',', ':')
        ).encode('utf-8')
        if len(meta_bytes) > 65535:
            raise ValueError("Protection metadata exceeds the 65,535-byte format limit")
        meta_len = struct.pack('<H', len(meta_bytes))
        payload = meta_len + meta_bytes + compressed
        encrypted = self.crypto.encrypt(payload, self.MAGIC + self.VERSION)
        data_len = struct.pack('<I', len(encrypted))
        checksum = hashlib.sha256(encrypted).digest()[:16]
        return self.MAGIC + self.VERSION + data_len + checksum + encrypted

    def protect_source(self, source: str, filename: Optional[str] = None) -> Tuple[str, str, str]:
        """
        Protect Python source code.

        Returns:
            Tuple of (protected_code, cython_pyx_code, setup_py_code)
        """
        if filename is None:
            filename = self.DEFAULT_FILENAME
        bytecode = self._compile_source(source, filename)

        metadata = {
            'created': datetime.now().isoformat(),
            'license': self.license_info,
            'python_version': f"{sys.version_info.major}.{sys.version_info.minor}",
            'checksum': hashlib.sha256(source.encode()).hexdigest()[:16],
            'expiration': self.expiration_date.isoformat() if self.expiration_date else None,
            'machines': self.allowed_machines,
            'anti_debug': self.anti_debug,
            'domains': self.domain_lock,
        }

        payload = self._create_payload(bytecode, metadata)
        encoded_payload = base64.b64encode(payload).decode('ascii')

        protected_code = self._create_protected_file(encoded_payload, filename)
        pyx_code = self._create_cython_runtime()
        setup_code = self._create_setup_py()

        return protected_code, pyx_code, setup_code

    def _create_protected_file(self, encoded_payload: str, filename: str) -> str:
        """Create the protected Python file content."""
        timestamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        # Sanitize filename for comment (remove path, keep basename)
        safe_filename = Path(filename).name if filename else self.DEFAULT_FILENAME
        safe_filename = ' '.join(safe_filename.splitlines())
        safe_license = ' '.join(str(self.license_info).splitlines())

        return f'''# {PRODUCT_NAME} {__version__} (PYD), {self.runtime_id}, {safe_license}, {timestamp}
# Source: {safe_filename}
from {RUNTIME_MODULE_PREFIX}{self.runtime_id} import {RUNTIME_ENTRY_POINT}
{RUNTIME_ENTRY_POINT}(__name__, __file__, b'{encoded_payload}')
'''

    def _get_template_values(self) -> Dict[str, str]:
        """
        Get common template values used by both Cython and Python runtimes.


        Returns:
            Dict of template variable names to their repr() values
        """
        return {
            'debug_env_vars': repr(self.DEBUG_ENV_VARS),
            'debug_modules': repr(self.DEBUG_MODULES),
            'debug_frame_indicators': repr(self.DEBUG_FRAME_INDICATORS),
            'wmic_cmd': repr(self.WMIC_COMMAND),
            'serial_header': repr(self.SERIAL_NUMBER_HEADER),
            'err_invalid': repr(self.ERR_INVALID_FORMAT),
            'err_corrupted': repr(self.ERR_CORRUPTED),
            'err_auth': repr(self.ERR_AUTH_FAILED),
            'err_debug': repr(self.ERR_DEBUG_DETECTED),
            'err_expired': repr(self.ERR_LICENSE_EXPIRED),
            'err_domain': repr(self.ERR_DOMAIN_UNAUTHORIZED),
            'magic': self.MAGIC.decode(),
            'runtime_id': self.runtime_id,
            'salt_size': '16',
            'nonce_size': '12',
            'key_size': '32',
            'iterations': '100000',
        }

    def _get_common_runtime_code(self, is_cython: bool = False) -> str:
        """
        Get the common runtime code shared between Cython and Python versions.

        Args:
            is_cython: If True, generate Cython-compatible code with cdef declarations

        Returns:
            Common runtime function implementations as a string
        """
        # Function signature prefix (cdef for Cython, def for Python)
        cdef_bint = "cdef bint " if is_cython else "def "
        cdef_str = "cdef str " if is_cython else "def "
        cdef_bytes = "cdef bytes " if is_cython else "def "
        cdef_void = "cdef void " if is_cython else "def "

        # Parameter type annotations (Cython uses type before param name, no cdef)
        param_str = "str " if is_cython else ""
        param_bytes = "bytes " if is_cython else ""
        param_list = "list " if is_cython else ""
        param_int = "int " if is_cython else ""

        # Local variable declarations (Cython needs 'cdef type var', Python uses plain assignment)
        # For Cython, we declare variables at the start of function body
        local_bytes = "cdef bytes " if is_cython else ""
        local_int = "cdef int " if is_cython else ""
        local_list = "cdef list " if is_cython else ""
        local_str = "cdef str " if is_cython else ""

        return f'''
# ============== Anti-Debugging ==============
{cdef_bint}_check_debugger():
    """Detect if code is running under a debugger."""
    if sys.gettrace() is not None:
        return True
    for v in _DEBUG_ENV_VARS:
        if os.environ.get(v):
            return True
    for dm in _DEBUG_MODULES:
        if dm in sys.modules:
            return True
    return False

# ============== Machine Binding ==============
{cdef_str}_get_machine_id():
    """Get unique machine identifier."""
    {local_list}info = []
    info.append(platform.node())
    info.append(platform.machine())
    info.append(platform.processor())
    try:
        info.append(str(uuid.getnode()))
    except:
        pass
    if sys.platform == 'win32':
        try:
            import subprocess
            r = subprocess.run(_WMIC_CMD, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                lines = [l.strip() for l in r.stdout.split('\\n') 
                        if l.strip() and l.strip() != _SERIAL_HEADER]
                if lines:
                    info.append(lines[0])
        except:
            pass
    return hashlib.sha256('|'.join(info).encode()).hexdigest()[:32]

# ============== Expiration Check ==============
{cdef_bint}_check_expiration({param_str}exp_str):
    """Check if the license has expired."""
    if not exp_str:
        return False
    try:
        exp = datetime.fromisoformat(exp_str)
        now = datetime.now(exp.tzinfo) if exp.tzinfo else datetime.now()
        return now > exp
    except (ValueError, TypeError, OverflowError):
        return True

# ============== Domain Lock ==============
{cdef_bint}_check_domain({param_list}domains):
    """Check if running on allowed domain."""
    if not domains:
        return True
    try:
        hosts = (socket.gethostname().lower().rstrip('.'), socket.getfqdn().lower().rstrip('.'))
        for d in domains:
            d = d.lower().rstrip('.')
            if d and any(host == d or host.endswith('.' + d) for host in hosts):
                return True
        return False
    except (OSError, AttributeError, TypeError):
        return False

# ============== Crypto Functions ==============
{cdef_bytes}_derive_key({param_bytes}key, {param_bytes}salt):
    return hashlib.pbkdf2_hmac('sha256', key, salt, _ITERATIONS, dklen=_KEY_SIZE)

{cdef_bytes}_decrypt({param_bytes}data, {param_bytes}master_key, {param_bytes}associated_data):
    if len(data) < _SALT_SIZE + _NONCE_SIZE + 16:
        raise RuntimeError(_ERR_INVALID)
    salt = data[:_SALT_SIZE]
    nonce = data[_SALT_SIZE:_SALT_SIZE + _NONCE_SIZE]
    ciphertext = data[_SALT_SIZE + _NONCE_SIZE:]
    key = _derive_key(master_key, salt)
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)

# ============== Strict Metadata and Decompression ==============
def _parse_metadata(meta_bytes):
    try:
        meta = json.loads(meta_bytes.decode('utf-8'))
    except (ValueError, TypeError, UnicodeDecodeError):
        raise RuntimeError(_ERR_INVALID) from None
    if type(meta) is not dict:
        raise RuntimeError(_ERR_INVALID)
    allowed_fields = {'created', 'license', 'python_version', 'checksum',
                      'expiration', 'machines', 'anti_debug', 'domains'}
    if any(type(key) is not str or key not in allowed_fields for key in meta):
        raise RuntimeError(_ERR_INVALID)
    for field in ('created', 'license', 'python_version', 'checksum'):
        if type(meta.get(field)) is not str or len(meta[field]) > 4096:
            raise RuntimeError(_ERR_INVALID)
    for field in ('machines', 'domains'):
        items = meta.get(field, [])
        if type(items) is not list or len(items) > 128 or any(type(item) is not str or len(item) > 256 for item in items):
            raise RuntimeError(_ERR_INVALID)
    if type(meta.get('anti_debug', False)) is not bool:
        raise RuntimeError(_ERR_INVALID)
    if meta.get('expiration') is not None and type(meta.get('expiration')) is not str:
        raise RuntimeError(_ERR_INVALID)
    return meta

{cdef_bytes}_decompress({param_bytes}data):
    max_size = 64 * 1024 * 1024
    decoder = zlib.decompressobj()
    result = decoder.decompress(data, max_size + 1)
    if len(result) > max_size or decoder.unconsumed_tail or not decoder.eof or decoder.unused_data:
        raise RuntimeError(_ERR_CORRUPTED)
    return result

# ============== Memory Protection ==============
{cdef_void}_secure_clear(data):
    """Clear sensitive data from memory."""
    if isinstance(data, bytearray):
        for i in range(len(data)):
            data[i] = 0
'''

    def _get_main_entry_code(self, is_cython: bool = False) -> str:
        """
        Get the main Skjol runtime entry point code.

        Args:
            is_cython: If True, generate Cython-compatible code

        Returns:
            Main entry point function as a string
        """
        # Variable type declarations for Cython
        cdef_vars = """
    cdef bytes data, enc, dec, bc, meta_bytes
    cdef bytes chk, stored_chk
    cdef int dlen, mlen""" if is_cython else ""

        return f'''
# ============== Main Entry Point ==============
def {RUNTIME_ENTRY_POINT}(name, file, payload):
    """Decrypt and execute protected code with security checks."""{cdef_vars}
    key_copy = bytearray(_KEY)
    
    try:
        # Decode payload
        data = base64.b64decode(payload, validate=True)
        if len(data) < 74 or len(data) > 30 + 64 * 1024 * 1024:
            raise RuntimeError(_ERR_INVALID)
        if data[:8] != _MAGIC or data[8:10] != b'\\x00\\x04':
            raise RuntimeError(_ERR_INVALID)
        
        dlen = struct.unpack('<I', data[10:14])[0]
        if dlen < 44 or dlen > 64 * 1024 * 1024 or len(data) != 30 + dlen:
            raise RuntimeError(_ERR_INVALID)
        stored_chk = data[14:30]
        enc = data[30:30+dlen]
        
        # Verify checksum
        chk = hashlib.sha256(enc).digest()[:16]
        if not hmac.compare_digest(chk, stored_chk):
            raise RuntimeError(_ERR_CORRUPTED)
        
        # Decrypt using AES-256-GCM
        dec = _decrypt(enc, bytes(key_copy), data[:10])
        if len(dec) < 2:
            raise RuntimeError(_ERR_INVALID)
        mlen = struct.unpack('<H', dec[:2])[0]
        if mlen == 0 or mlen >= len(dec) - 2:
            raise RuntimeError(_ERR_INVALID)
        meta_bytes = dec[2:2+mlen]
        meta = _parse_metadata(meta_bytes)
        version = sys.version_info
        if meta['python_version'] != f'{{version.major}}.{{version.minor}}':
            raise RuntimeError(_ERR_INVALID)
        bc = _decompress(dec[2+mlen:])
        
        # ===== Security Checks =====
        
        # Anti-debugging check
        if meta.get('anti_debug', False) and _check_debugger():
            raise RuntimeError(_ERR_DEBUG)
        
        # Expiration check
        if _check_expiration(meta.get('expiration')):
            raise RuntimeError(_ERR_EXPIRED)
        
        # Machine binding check
        allowed = meta.get('machines', [])
        if allowed:
            current = _get_machine_id()
            if current not in allowed:
                raise RuntimeError(f"Machine not authorized. ID: {{current}}")
        
        # Domain lock check
        if not _check_domain(meta.get('domains', [])):
            raise RuntimeError(_ERR_DOMAIN)
        
        # ===== Execute Code =====
        code = marshal.loads(bc)
        
        g = {{
            '__name__': name,
            '__file__': file,
            '__builtins__': __builtins__,
        }}
        
        exec(code, g)
        
        # Export to caller's module
        caller = sys.modules.get(name)
        if caller:
            for k, v in g.items():
                if not k.startswith('_'):
                    setattr(caller, k, v)
    
    finally:
        # Clear sensitive data
        _secure_clear(key_copy)
        del key_copy
'''

    def _create_cython_runtime(self) -> str:
        """Create the Cython .pyx file for compilation to .pyd with AES-256-GCM and advanced protection."""
        key_bytes = ', '.join(str(b) for b in self.encryption_key)
        tv = self._get_template_values()

        # Get common code sections
        common_code = self._get_common_runtime_code(is_cython=True)
        main_entry = self._get_main_entry_code(is_cython=True)

        return f'''# cython: language_level=3
# cython: boundscheck=False
# cython: wraparound=False
# {PRODUCT_NAME} PYD Runtime Module - {tv['runtime_id']}
# AES-256-GCM encryption with PBKDF2 key derivation
# Advanced protection: anti-debug, expiration, machine binding
# Compiled runtime for maximum protection

cimport cython
from cpython.mem cimport PyMem_Malloc, PyMem_Free
from libc.string cimport memcpy, memset

import base64
import hashlib
import hmac
import json
import marshal
import os
import platform
import socket
import struct
import sys
import uuid
import zlib
from datetime import datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Embedded encryption key (obfuscated in compiled binary)
cdef bytes _get_key():
    cdef unsigned char key_data[32]
    cdef list key_parts = [{key_bytes}]
    cdef int i
    for i in range(32):
        key_data[i] = key_parts[i]
    return bytes(key_data[:32])

# Constants
cdef bytes _MAGIC = b'{tv['magic']}'
cdef bytes _KEY = _get_key()
cdef int _SALT_SIZE = {tv['salt_size']}
cdef int _NONCE_SIZE = {tv['nonce_size']}
cdef int _KEY_SIZE = {tv['key_size']}
cdef int _ITERATIONS = {tv['iterations']}

# Error messages
cdef str _ERR_INVALID = {tv['err_invalid']}
cdef str _ERR_CORRUPTED = {tv['err_corrupted']}
cdef str _ERR_AUTH = {tv['err_auth']}
cdef str _ERR_DEBUG = {tv['err_debug']}
cdef str _ERR_EXPIRED = {tv['err_expired']}
cdef str _ERR_DOMAIN = {tv['err_domain']}

# Debug detection lists
cdef list _DEBUG_ENV_VARS = {tv['debug_env_vars']}
cdef list _DEBUG_MODULES = {tv['debug_modules']}
cdef list _DEBUG_FRAME_INDICATORS = {tv['debug_frame_indicators']}

# Machine ID constants
cdef list _WMIC_CMD = {tv['wmic_cmd']}
cdef str _SERIAL_HEADER = {tv['serial_header']}
{common_code}
{main_entry}
'''

    def _create_setup_py(self) -> str:
        """Create the setup.py for building the .pyd."""
        return f'''# Setup script for building {RUNTIME_MODULE_PREFIX}{self.runtime_id}.pyd
from setuptools import setup
from Cython.Build import cythonize
import sys

setup(
    name="{RUNTIME_MODULE_PREFIX}{self.runtime_id}",
    ext_modules=cythonize(
        "{RUNTIME_MODULE_PREFIX}{self.runtime_id}.pyx",
        compiler_directives={{
            'language_level': 3,
            'boundscheck': False,
            'wraparound': False,
        }}
    ),
    zip_safe=False,
)
'''

    def build_pyd(
        self,
        output_dir: Path,
        cleanup: bool = True
    ) -> Optional[Path]:
        """
        Build the .pyd runtime module.

        Requires Cython and a C compiler to be installed.

        Args:
            output_dir: Directory to place the built .pyd file
            cleanup: If True, remove intermediate build files. If False, keep
                     the .pyx source and setup.py in output_dir for debugging.

        Returns:
            Path to the built .pyd/.so file, or None if build failed.
        """
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        # Generate runtime code
        _, pyx_code, setup_code = self.protect_source("pass", "<dummy>")

        # If not cleaning up, write files to output_dir for inspection
        if not cleanup:
            pyx_file = output_dir / f"{RUNTIME_MODULE_PREFIX}{self.runtime_id}.pyx"
            setup_file = output_dir / self.SETUP_PY_FILENAME
            atomic_write_text(pyx_file, pyx_code)
            atomic_write_text(setup_file, setup_code)

        # Create temp build directory
        with tempfile.TemporaryDirectory() as tmpdir:
            tmpdir_path = Path(tmpdir)

            # Write Cython source
            pyx_file = tmpdir_path / f"{RUNTIME_MODULE_PREFIX}{self.runtime_id}.pyx"

            atomic_write_text(pyx_file, pyx_code)

            # Write setup.py
            setup_file = tmpdir_path / self.SETUP_PY_FILENAME
            atomic_write_text(setup_file, setup_code)

            # Build the extension
            try:
                result = subprocess.run(
                    [sys.executable, self.SETUP_PY_FILENAME, "build_ext", "--inplace"],
                    cwd=tmpdir_path,
                    capture_output=True,
                    text=True
                )

                if result.returncode != 0:
                    print(f"Build failed: {result.stderr}")
                    return None

                # Find the built .pyd file
                for f in tmpdir_path.glob(f"{RUNTIME_MODULE_PREFIX}{self.runtime_id}*.pyd"):
                    dest = output_dir / f.name
                    atomic_write_bytes(dest, f.read_bytes())
                    return dest

                # On Linux, look for .so file
                for f in tmpdir_path.glob(f"{RUNTIME_MODULE_PREFIX}{self.runtime_id}*.so"):
                    dest = output_dir / f.name
                    atomic_write_bytes(dest, f.read_bytes())
                    return dest

            except Exception as e:
                print(f"Build error: {e}")
                return None

        return None

    def protect_file(
        self,
        input_path: Path,
        output_dir: Path,
        build_pyd: bool = True,
        source_transform: Optional[Callable[[str], str]] = None,
    ) -> Dict[str, Any]:
        """Protect one file and publish it only after every requested artifact succeeds."""
        input_path = Path(input_path)
        output_dir = Path(output_dir)
        protected_path = output_dir / input_path.name
        validate_file_output(input_path, protected_path)
        source = input_path.read_text(encoding='utf-8')
        if source_transform is not None:
            source = source_transform(source)
        protected, pyx, setup = self.protect_source(source, str(input_path))

        with staged_directory(output_dir) as staging:
            staged_protected = staging / input_path.name
            staged_pyx = staging / f"{RUNTIME_MODULE_PREFIX}{self.runtime_id}.pyx"
            staged_setup = staging / self.SETUP_PY_FILENAME
            staged_pyd: Optional[Path] = None
            atomic_write_text(staged_protected, protected)
            atomic_write_text(staged_pyx, pyx)
            atomic_write_text(staged_setup, setup)
            if build_pyd:
                staged_pyd = self.build_pyd(staging)
                if staged_pyd is None:
                    raise RuntimeError("Native runtime build failed; no protected output was published")
            publish_directory(staging, output_dir)
            staged_paths: Dict[str, Optional[Path]] = {
                'protected': staged_protected,
                'pyx': staged_pyx,
                'setup': staged_setup,
                'pyd': staged_pyd,
            }

        return {
            key: output_dir / path.name if path is not None else None
            for key, path in staged_paths.items()
        }

    def _should_skip_file(self, relative_path: Path, filename: str, exclude_patterns: list) -> bool:
        """Check if a file should be skipped based on exclude patterns."""
        import fnmatch
        for pattern in exclude_patterns:
            if fnmatch.fnmatch(str(relative_path), pattern):
                return True
            if fnmatch.fnmatch(filename, pattern):
                return True
        return False

    def _copy_runtime_files(
        self,
        file_result: Dict[str, Any],
        output_dir: Path,
        results: Dict[str, Any]
    ) -> None:
        """Copy runtime files to output directory."""
        runtime_name = f'{RUNTIME_MODULE_PREFIX}{self.runtime_id}'

        if file_result.get('pyx'):
            pyx_dest = output_dir / f'{runtime_name}.pyx'
            if file_result['pyx'] != pyx_dest:
                shutil.copy2(file_result['pyx'], pyx_dest)
            results['pyx'] = pyx_dest

        if file_result.get('setup'):
            setup_dest = output_dir / self.SETUP_PY_FILENAME
            if file_result['setup'] != setup_dest:
                shutil.copy2(file_result['setup'], setup_dest)
            results['setup'] = setup_dest

        if file_result.get('pyd'):
            pyd_dest = output_dir / file_result['pyd'].name
            if file_result['pyd'] != pyd_dest:
                shutil.copy2(file_result['pyd'], pyd_dest)
            results['pyd'] = pyd_dest

    def protect_directory(
        self,
        input_dir: Path,
        output_dir: Path,
        recursive: bool = True,
        exclude_patterns: Optional[list] = None,
        build_pyd: bool = True,
        source_transform: Optional[Callable[[str], str]] = None,
    ) -> Dict[str, Any]:
        """Protect a directory without publishing partial output after a failure."""
        input_dir = Path(input_dir)
        output_dir = Path(output_dir)
        validate_directory_output(input_dir, output_dir)
        exclude_patterns = exclude_patterns or ['__pycache__', '*.pyc', 'test_*']

        results: Dict[str, Any] = {'files': {}, 'pyd': None, 'pyx': None, 'setup': None}
        pattern = '**/*.py' if recursive else '*.py'
        first_file = True

        with staged_directory(output_dir) as staging:
            for py_file in input_dir.glob(pattern):
                relative = py_file.relative_to(input_dir)
                if self._should_skip_file(relative, py_file.name, exclude_patterns):
                    continue
                try:
                    out_subdir = staging / relative.parent
                    file_result = self.protect_file(
                        py_file,
                        out_subdir,
                        build_pyd=first_file and build_pyd,
                        source_transform=source_transform,
                    )
                    results['files'][str(relative)] = 'success'
                    if first_file:
                        self._copy_runtime_files(file_result, staging, results)
                        first_file = False
                except Exception as e:
                    results['files'][str(relative)] = f'error: {e}'

            if any(result != 'success' for result in results['files'].values()):
                results.update({'pyd': None, 'pyx': None, 'setup': None})
                return results
            publish_directory(staging, output_dir)

        for key in ('pyd', 'pyx', 'setup'):
            if results[key] is not None:
                results[key] = output_dir / results[key].name
        return results

    def create_fallback_py_runtime(self, output_dir: Path) -> Path:
        """
        Create a pure Python fallback runtime (for when .pyd can't be built).
        Uses the same AES-256-GCM encryption and security features as the.pyd version.
        """
        output_dir = Path(output_dir)
        key_encoded = base64.b64encode(self.encryption_key).decode('ascii')
        tv = self._get_template_values()

        # Get common code sections (Python version - no cdef)
        common_code = self._get_common_runtime_code(is_cython=False)
        main_entry = self._get_main_entry_code(is_cython=False)

        runtime_code = f'''# {PRODUCT_NAME} Runtime Module - {tv['runtime_id']}
# Pure Python fallback with AES-256-GCM encryption
# Advanced protection: anti-debug, expiration, machine binding
# Requires the cryptography package for AES-256-GCM

import base64
import hashlib
import hmac
import json
import marshal
import os
import platform
import socket
import struct
import sys
import uuid
import zlib
from datetime import datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Constants
_MAGIC = b'{tv['magic']}'
_KEY = base64.b64decode('{key_encoded}')
_SALT_SIZE = {tv['salt_size']}
_NONCE_SIZE = {tv['nonce_size']}
_KEY_SIZE = {tv['key_size']}
_ITERATIONS = {tv['iterations']}

# Error messages
_ERR_INVALID = {tv['err_invalid']}
_ERR_CORRUPTED = {tv['err_corrupted']}
_ERR_AUTH = {tv['err_auth']}
_ERR_DEBUG = {tv['err_debug']}
_ERR_EXPIRED = {tv['err_expired']}
_ERR_DOMAIN = {tv['err_domain']}

# Debug detection
_DEBUG_ENV_VARS = {tv['debug_env_vars']}
_DEBUG_MODULES = {tv['debug_modules']}

# Machine ID
_WMIC_CMD = {tv['wmic_cmd']}
_SERIAL_HEADER = {tv['serial_header']}
{common_code}
{main_entry}
'''
        runtime_path = output_dir / f'{RUNTIME_MODULE_PREFIX}{self.runtime_id}.py'
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(runtime_path, runtime_code)
        return runtime_path
