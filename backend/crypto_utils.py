"""Cryptography layer: AES-256-GCM, RSA-2048 (OAEP), PBKDF2, SHA-256."""
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 310_000


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---- AES-256-GCM (file encryption) -------------------------------------
def generate_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def aes_decrypt(key: bytes, blob: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None)


# ---- PBKDF2 (password -> key) -------------------------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                     iterations=PBKDF2_ITERATIONS)
    return kdf.derive(password.encode())


def hash_password(password: str) -> tuple[bytes, bytes]:
    salt = os.urandom(16)
    return salt, derive_key(password, salt)


# ---- RSA-2048 (key exchange) ---------------------------------------------
def generate_rsa_keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def public_key_to_pem(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def private_key_to_pem(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())


def load_public_key(pem: bytes):
    return serialization.load_pem_public_key(pem)


def load_private_key(pem: bytes):
    return serialization.load_pem_private_key(pem, password=None)


_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)


def rsa_wrap(pub, aes_key: bytes) -> bytes:
    return pub.encrypt(aes_key, _OAEP)


def rsa_unwrap(priv, wrapped: bytes) -> bytes:
    return priv.decrypt(wrapped, _OAEP)


# ---- Private key protection (PBKDF2 + AES-GCM) -----------------------------
def protect_private_key(priv, password: str) -> tuple[bytes, bytes]:
    salt = os.urandom(16)
    key = derive_key(password, salt)
    return salt, aes_encrypt(key, private_key_to_pem(priv))


def unlock_private_key(protected: bytes, salt: bytes, password: str):
    key = derive_key(password, salt)
    return load_private_key(aes_decrypt(key, protected))
