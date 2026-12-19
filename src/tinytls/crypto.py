"""Primitives cryptographiques utilisées par le protocole pédagogique TinyTLS."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

HASH_LENGTH = 32


def hkdf_expand(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    """HKDF-Expand SHA-256, avec un encodage de labels propre à TinyTLS."""
    info = b"tinytls-v1 " + label.encode("ascii") + len(context).to_bytes(2, "big") + context
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)


def hkdf_extract(salt: bytes, input_key_material: bytes) -> bytes:
    """HKDF-Extract SHA-256."""
    return hmac.new(salt or bytes(HASH_LENGTH), input_key_material, hashlib.sha256).digest()


def transcript_hash(transcript: bytes) -> bytes:
    return hashlib.sha256(transcript).digest()


def derive_handshake_secrets(
    shared_secret: bytes, client_random: bytes, server_random: bytes, transcript: bytes
) -> tuple[bytes, bytes]:
    salt = hashlib.sha256(client_random + server_random).digest()
    handshake_secret = hkdf_extract(salt, shared_secret)
    digest = transcript_hash(transcript)
    client_secret = hkdf_expand(handshake_secret, "client traffic", digest, HASH_LENGTH)
    server_secret = hkdf_expand(handshake_secret, "server traffic", digest, HASH_LENGTH)
    return client_secret, server_secret


def derive_finished_key(traffic_secret: bytes) -> bytes:
    return hkdf_expand(traffic_secret, "finished", b"", HASH_LENGTH)


def finished_mac(traffic_secret: bytes, transcript: bytes) -> bytes:
    return hmac.new(
        derive_finished_key(traffic_secret), transcript_hash(transcript), hashlib.sha256
    ).digest()


def generate_x25519_keypair() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


def x25519_public_bytes(key: x25519.X25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def generate_signing_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def ed25519_public_bytes(key: ed25519.Ed25519PublicKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


class TrafficCipher:
    """AES-GCM avec nonce IV XOR numéro de séquence et séquences strictes."""

    def __init__(self, traffic_secret: bytes, direction: str):
        if direction not in {"client", "server"}:
            raise ValueError("Direction inconnue")
        self.key = hkdf_expand(traffic_secret, "key", b"", 32)
        self.iv = hkdf_expand(traffic_secret, "iv", b"", 12)
        self.direction = direction
        self.send_sequence = 0
        self.receive_sequence = 0
        self._aead = AESGCM(self.key)

    def _nonce(self, sequence: int) -> bytes:
        if not 0 <= sequence < 2**64:
            raise ValueError("Numéro de séquence hors limites")
        padded = sequence.to_bytes(12, "big")
        return bytes(left ^ right for left, right in zip(self.iv, padded, strict=True))

    def encrypt(self, plaintext: bytes) -> tuple[int, bytes]:
        sequence = self.send_sequence
        aad = f"tinytls-v1|{self.direction}|{sequence}".encode("ascii")
        ciphertext = self._aead.encrypt(self._nonce(sequence), plaintext, aad)
        self.send_sequence += 1
        return sequence, ciphertext

    def decrypt(self, sequence: int, ciphertext: bytes) -> bytes:
        if sequence != self.receive_sequence:
            raise ValueError(
                f"Séquence inattendue : {sequence}, attendue : {self.receive_sequence}"
            )
        aad = f"tinytls-v1|{self.direction}|{sequence}".encode("ascii")
        try:
            plaintext = self._aead.decrypt(self._nonce(sequence), ciphertext, aad)
        except InvalidTag as exc:
            raise ValueError("Échec d'authentification AES-GCM") from exc
        self.receive_sequence += 1
        return plaintext
