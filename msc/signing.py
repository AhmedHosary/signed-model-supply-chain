"""Signing with the OpenSSF Model Signing library (model_signing).

The signature covers every file in the model folder (weights, config, AI-BOM,
provenance), so none of them can change without breaking it. Locally we sign
with an ECDSA P-256 key; the CI workflow can also sign keyless with Sigstore.
"""
from __future__ import annotations

from pathlib import Path

import model_signing
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def keygen(private_path: Path, public_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    private_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
    private_path.chmod(0o600)
    public_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                          serialization.PublicFormat.SubjectPublicKeyInfo))


def sign(model_dir: Path, signature: Path, private_key: Path) -> None:
    model_signing.signing.Config().use_elliptic_key_signer(private_key=private_key).sign(model_dir, signature)


def verify(model_dir: Path, signature: Path, public_key: Path) -> None:
    """Raises if the signature is missing, invalid, or any file changed."""
    model_signing.verifying.Config().use_elliptic_key_verifier(public_key=public_key).verify(model_dir, signature)
