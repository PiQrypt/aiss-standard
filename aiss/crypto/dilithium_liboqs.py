# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
# sync: generated from piqrypt@manual — do not edit manually
# Source: https://github.com/piqrypt/piqrypt/blob/main//home/runner/work/piqrypt/piqrypt/piqrypt/aiss/crypto/dilithium_liboqs.py
# To modify: edit in piqrypt, changes will be synced on next release
"""
ML-DSA-65 Cryptographic Backend (AISS-2) - Hybrid Implementation

Implements the post-quantum signature scheme ML-DSA-65 (NIST FIPS 204).
Supports multiple backends with automatic fallback:
  1. liboqs-python >= 0.12.0 (preferred, faster, C-based)
  2. dilithium-py >= 1.0.0   (fallback, pure Python)
  3. cryptography >= 48      (native, "cryptography-native"; used when neither
                              of the two above is available)

Key sizes (FIPS 204):
  public key  : 1952 bytes
  private key : 4032 bytes (legacy expanded key, liboqs / dilithium-py)
                32 bytes   (seed, the only form the native backend signs from)
  signature   : 3309 bytes

Installation:
    pip install liboqs-python  # Preferred
    OR
    pip install dilithium-py   # Fallback
    OR
    pip install "cryptography>=48"   # Native, no C library to install

Usage:
    from aiss.crypto import dilithium

    priv, pub = dilithium.generate_keypair()
    sig = dilithium.sign(priv, message)
    valid = dilithium.verify(pub, message, sig)
"""

import os
from aiss.exceptions import CryptoBackendError

# Initialize backend availability flags
AVAILABLE = False
BACKEND_NAME = "unavailable"
USE_LIBOQS = False
USE_DILITHIUM_PY = False
USE_NATIVE = False
# True when cryptography exposes a working ML-DSA-65 (decided by a real self-test)
NATIVE_AVAILABLE = False

ML_DSA_65_SEED_SIZE = 32
ML_DSA_65_LEGACY_SECRET_KEY_SIZE = 4032

# Try liboqs first (preferred) - verify ML-DSA-65 is available (requires liboqs >= 0.12.0)
try:
    import oqs
    _enabled = oqs.get_enabled_sig_mechanisms() if hasattr(oqs, "get_enabled_sig_mechanisms") else []
    if "ML-DSA-65" in _enabled or not _enabled:
        test_signer = oqs.Signature("ML-DSA-65")
        del test_signer
        AVAILABLE = True
        BACKEND_NAME = "liboqs-python"
        USE_LIBOQS = True
except (ImportError, RuntimeError, Exception):
    pass

# Fall back to dilithium-py if liboqs not available (requires dilithium-py >= 1.0.0)
if not AVAILABLE:
    try:
        from dilithium_py.ml_dsa import ML_DSA_65
        AVAILABLE = True
        BACKEND_NAME = "dilithium-py"
        USE_DILITHIUM_PY = True
    except ImportError:
        pass

# Native backend: cryptography >= 48. The decision rests on a real
# generate / sign / verify round trip, not on the import (46: module absent,
# 47: UnsupportedAlgorithm at first use).
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
    _native_key = _mldsa.MLDSA65PrivateKey.generate()
    _native_sig = _native_key.sign(b"aiss-self-test")
    _native_key.public_key().verify(_native_sig, b"aiss-self-test")
    NATIVE_AVAILABLE = True
    del _native_key, _native_sig
except Exception:  # ImportError, UnsupportedAlgorithm, AttributeError, ...
    _mldsa = None

# The native backend becomes the active one only when no legacy backend exists
if not AVAILABLE and NATIVE_AVAILABLE:
    AVAILABLE = True
    BACKEND_NAME = "cryptography-native"
    USE_NATIVE = True

# Demo mode: evaluated lazily in _check_license to pick up all license sources
EVENT_COUNT = 0
DEMO_LIMIT = 1000


def _has_valid_license() -> bool:
    """Check whether any license source grants quantum access.

    Returns True when no licence system exists at all: in the aiss-standard
    (MIT) build the module aiss.license is absent, so there is nothing to
    check and no demo limit applies. This mirrors aiss.stamp_aiss2._pro_only.
    Any other failure (for example a missing dependency inside aiss.license)
    keeps the limit active.
    """
    # Legacy: any non-empty value bypassed the demo limit before v1.9.2
    if os.getenv("AISS2_LICENSE_KEY"):
        return True
    try:
        # Lazy import to avoid circular dependencies at module load time
        from aiss.license import get_license  # type: ignore
        return get_license().has_feature("quantum")
    except ModuleNotFoundError as exc:
        # Only the licence module itself being absent lifts the limit.
        return exc.name == "aiss.license"
    except Exception:
        return False


def _check_available():
    """Check if any ML-DSA-65 backend is available"""
    if not AVAILABLE:
        raise CryptoBackendError(
            "ML-DSA-65",
            "Post-quantum crypto not installed.\n"
            "Install one of:\n"
            "  pip install \"liboqs-python>=0.16.0.1\"  (recommended)\n"
            "  pip install dilithium-py>=1.0.0    (pure Python)\n"
            "  pip install \"cryptography>=48\"      (native)\n"
        )


def _check_license():
    """Enforce demo limit; bypassed when any license source grants quantum access."""
    global EVENT_COUNT

    if _has_valid_license():
        return

    EVENT_COUNT += 1
    if EVENT_COUNT > DEMO_LIMIT:
        raise CryptoBackendError(
            "ML-DSA-65",
            f"Demo limit reached ({DEMO_LIMIT} events).\n"
            f"Get free OSS license: https://piqrypt.com/oss\n"
            f"Or set AISS2_LICENSE_KEY or PIQRYPT_LICENSE_KEY environment variable"
        )

    # Warning every 100 events
    if EVENT_COUNT % 100 == 0:
        print(f"AISS-2 Demo Mode: {EVENT_COUNT}/{DEMO_LIMIT} events used")


def generate_keypair() -> tuple[bytes, bytes]:
    """
    Generate an ML-DSA-65 keypair.

    Returns:
        Tuple of (private_key_bytes, public_key_bytes)

    Raises:
        CryptoBackendError: If the ML-DSA-65 backend is not available
    """
    _check_available()
    _check_license()

    try:
        if USE_LIBOQS:
            # liboqs backend
            signer = oqs.Signature("ML-DSA-65")
            public_key = signer.generate_keypair()
            private_key = signer.export_secret_key()
            return private_key, public_key

        elif USE_DILITHIUM_PY:
            # dilithium-py backend — returns (public, private), so we swap
            public_key, private_key = ML_DSA_65.keygen()
            return private_key, public_key

        elif USE_NATIVE:
            # native backend: the private key is the 32-byte seed
            key = _mldsa.MLDSA65PrivateKey.generate()
            return key.private_bytes_raw(), key.public_key().public_bytes_raw()
        else:
            raise CryptoBackendError("ML-DSA-65", "No backend available")

    except Exception as e:
        raise CryptoBackendError("ML-DSA-65", f"Key generation failed: {e}")


def sign(private_key: bytes, message: bytes) -> bytes:
    """
    Sign a message with an ML-DSA-65 private key.

    Args:
        private_key: ML-DSA-65 private key bytes: the legacy 4032-byte expanded
                     key (liboqs / dilithium-py) or a 32-byte seed (native)
        message: Message bytes to sign

    Returns:
        ML-DSA-65 signature bytes (3309 bytes)

    Raises:
        CryptoBackendError: If backend not available or signing fails
    """
    _check_available()
    _check_license()

    try:
        if len(private_key) == ML_DSA_65_SEED_SIZE:
            return _sign_with_seed(bytes(private_key), message)

        if not (USE_LIBOQS or USE_DILITHIUM_PY):
            raise CryptoBackendError(
                "ML-DSA-65",
                f"a {len(private_key)}-byte private key needs liboqs-python or "
                "dilithium-py; the native backend signs only from a 32-byte seed"
            )

        if USE_LIBOQS:
            # liboqs backend
            signer = oqs.Signature("ML-DSA-65", private_key)
            return signer.sign(message)

        elif USE_DILITHIUM_PY:
            # dilithium-py backend
            return ML_DSA_65.sign(private_key, message)
        else:
            raise CryptoBackendError("ML-DSA-65", "No backend available")

    except Exception as e:
        raise CryptoBackendError("ML-DSA-65", f"Signing failed: {e}")


def _sign_with_seed(seed: bytes, message: bytes) -> bytes:
    """Sign from a 32-byte seed: native backend, else dilithium-py key_derive."""
    if NATIVE_AVAILABLE:
        return _mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).sign(message)
    if USE_DILITHIUM_PY and hasattr(ML_DSA_65, "key_derive"):
        _pk, sk = ML_DSA_65.key_derive(seed)
        return ML_DSA_65.sign(sk, message)
    raise CryptoBackendError(
        "ML-DSA-65",
        "a 32-byte seed needs the native backend (pip install \"cryptography>=48\")"
    )


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """
    Verify an ML-DSA-65 signature.

    Args:
        public_key: ML-DSA-65 public key bytes
        message: Original message bytes
        signature: Signature to verify

    Returns:
        True if signature is valid, False otherwise

    Raises:
        CryptoBackendError: If backend not available
    """
    _check_available()

    try:
        if USE_LIBOQS:
            # liboqs backend
            verifier = oqs.Signature("ML-DSA-65")
            return verifier.verify(message, signature, public_key)

        elif USE_DILITHIUM_PY:
            # dilithium-py backend
            return ML_DSA_65.verify(public_key, message, signature)

        elif USE_NATIVE:
            # native backend: InvalidSignature (or any error) means invalid
            _mldsa.MLDSA65PublicKey.from_public_bytes(bytes(public_key)).verify(
                bytes(signature), message
            )
            return True
        else:
            return False

    except Exception:
        # Verification failure is not an error, just invalid signature
        return False


def is_available() -> bool:
    """
    Check if an ML-DSA-65 backend is available.

    Returns:
        True if AISS-2 crypto is available
    """
    return AVAILABLE


def get_backend_info() -> dict:
    """
    Get backend information.

    Returns:
        Dict with backend details including which implementation is being used
    """
    _licensed = _has_valid_license()
    info = {
        "backend": BACKEND_NAME,
        "available": AVAILABLE,
        "algorithm": "ML-DSA-65" if AVAILABLE else None,
        "fips": "FIPS 204" if AVAILABLE else None,
        "demo_mode": not _licensed,
        "events_used": EVENT_COUNT if not _licensed else None,
        "events_limit": DEMO_LIMIT if not _licensed else None,
        "license_key_set": _licensed,
    }

    if AVAILABLE:
        if USE_LIBOQS:
            info["implementation"] = "liboqs (C)"
            info["performance"] = "high"
        elif USE_DILITHIUM_PY:
            info["implementation"] = "dilithium-py (Python)"
            info["performance"] = "medium"
        elif USE_NATIVE:
            info["implementation"] = "cryptography (native)"
            info["performance"] = "high"
    info["native_available"] = NATIVE_AVAILABLE

    return info


def reset_demo_counter():
    """Reset demo event counter (for testing only)."""
    global EVENT_COUNT
    EVENT_COUNT = 0


# Public API
__all__ = [
    "generate_keypair",
    "sign",
    "verify",
    "is_available",
    "get_backend_info",
    "reset_demo_counter",
]
