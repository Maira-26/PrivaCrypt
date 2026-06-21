
"""
╔══════════════════════════════════════════════════════════════╗
║         FILE VAULT  —  Core / Back-end                       ║
║         Crypto · File I/O · History · Constants              ║
╚══════════════════════════════════════════════════════════════╝
Requires: pip install cryptography
"""

import os
import json
import struct
import hashlib
import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


# ══════════════════════════════════════════════════════════════
#  CONSTANTS
# ══════════════════════════════════════════════════════════════

VAULT_EXT        = ".vault"
PRIVATE_KEY_FILE = "vault_private.pem"
PUBLIC_KEY_FILE  = "vault_public.pem"
HISTORY_FILE     = "vault_history.json"
RSA_KEY_BITS     = 2048
AES_KEY_BYTES    = 32
NONCE_BYTES      = 12
HEADER_MAGIC     = b"VAULT002"
TIMESTAMP_BYTES  = 19

# Key lifetime — NIST SP 800-57: 1 year for RSA-2048
KEY_INFO_FILE        = "vault_keyinfo.json"
KEY_LIFETIME_DAYS    = 365
KEY_LIFETIME_MINUTES = KEY_LIFETIME_DAYS * 24 * 60


# ══════════════════════════════════════════════════════════════
#  RSA KEY MANAGEMENT
# ══════════════════════════════════════════════════════════════

def generate_keys(priv_path: str, pub_path: str, password: bytes) -> None:
    priv = rsa.generate_private_key(
        public_exponent=65537, key_size=RSA_KEY_BITS, backend=default_backend()
    )
    with open(priv_path, "wb") as f:
        f.write(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.BestAvailableEncryption(password)
        ))
    with open(pub_path, "wb") as f:
        f.write(priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        ))


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read(), backend=default_backend())


def load_private_key(path: str, password: bytes):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(), password=password, backend=default_backend()
        )


# ══════════════════════════════════════════════════════════════
#  KEY LIFETIME
# ══════════════════════════════════════════════════════════════

def write_key_info() -> None:
    with open(KEY_INFO_FILE, "w") as f:
        json.dump({"generated": datetime.datetime.now().isoformat()}, f)


def read_key_age_minutes() -> float | None:
    if not os.path.isfile(KEY_INFO_FILE):
        return None
    try:
        with open(KEY_INFO_FILE, "r") as f:
            info = json.load(f)
        generated_dt = datetime.datetime.fromisoformat(info["generated"])
        return (datetime.datetime.now() - generated_dt).total_seconds() / 60
    except Exception:
        return None


def key_is_expired() -> tuple[bool, float | None]:
    """Returns (is_expired, age_minutes). False if no keyinfo file exists."""
    age = read_key_age_minutes()
    if age is None:
        return False, None
    return age > KEY_LIFETIME_MINUTES, age


def assert_key_fresh_for_encrypt() -> None:
    """
    Raise ValueError if the key pair is expired.
    Called before any encryption operation.
    Decryption is intentionally NOT gated — users must always recover their data.
    """
    expired, age_min = key_is_expired()
    if expired and age_min is not None:
        age_str = fmt_key_age(age_min)
        raise ValueError(
            f"Encryption blocked: key pair is {age_str} old.\n\n"
            f"NIST SP 800-57 requires RSA-2048 keys to be rotated every {KEY_LIFETIME_DAYS} days.\n"
            "Go to the Key Pair tab and generate a new key pair to continue encrypting."
        )


def fmt_key_age(minutes: float) -> str:
    if minutes < 60:
        return f"{int(minutes)}m"
    hours = minutes / 60
    if hours < 48:
        return f"{hours:.1f}h"
    days = hours / 24
    if days < 365:
        return f"{int(days)} days"
    return f"{days / 365:.1f} years"


# ══════════════════════════════════════════════════════════════
#  ENCRYPT / DECRYPT
# ══════════════════════════════════════════════════════════════

def _encrypt_one(src_path: str, pub_key) -> tuple:
    """
    Low-level encrypt. Does NOT check key age — callers must call
    assert_key_fresh_for_encrypt() first so batch can do it once up front.
    """
    with open(src_path, "rb") as f:
        plaintext = f.read()
    file_hash   = hashlib.sha256(plaintext).hexdigest()
    aes_key     = os.urandom(AES_KEY_BYTES)
    nonce       = os.urandom(NONCE_BYTES)
    ciphertext  = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    enc_aes_key = pub_key.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    orig_name  = os.path.basename(src_path).encode("utf-8")
    vault_path = src_path + VAULT_EXT
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S").encode("ascii")
    with open(vault_path, "wb") as f:
        f.write(HEADER_MAGIC)
        f.write(ts)
        f.write(struct.pack(">I", len(enc_aes_key)))
        f.write(enc_aes_key)
        f.write(nonce)
        f.write(struct.pack(">I", len(orig_name)))
        f.write(orig_name)
        f.write(file_hash.encode("ascii"))
        f.write(ciphertext)
    return vault_path, len(plaintext), os.path.getsize(vault_path), file_hash


def lock_file(src_path: str, pub_key_path: str) -> tuple:
    """Encrypt one file. Checks key age — raises ValueError if expired."""
    assert_key_fresh_for_encrypt()
    return _encrypt_one(src_path, load_public_key(pub_key_path))


def collect_files(folder_path: str, recursive: bool) -> list:
    files = []
    if recursive:
        for dirpath, dirnames, filenames in os.walk(folder_path):
            dirnames.sort()
            for fname in sorted(filenames):
                if not fname.endswith(VAULT_EXT):
                    files.append(os.path.join(dirpath, fname))
    else:
        for fname in sorted(os.listdir(folder_path)):
            fpath = os.path.join(folder_path, fname)
            if os.path.isfile(fpath) and not fname.endswith(VAULT_EXT):
                files.append(fpath)
    return files


def unlock_file(vault_path: str, priv_key_path: str, password: bytes) -> tuple:
    """
    Decrypt vault. No key-age check — decryption must always be available.
    Returns (output_path, plaintext_size).
    """
    try:
        priv_key = load_private_key(priv_key_path, password)
    except Exception:
        raise ValueError("Wrong password — could not decrypt the private key.")

    with open(vault_path, "rb") as f:
        magic = f.read(8)
        if magic != HEADER_MAGIC:
            raise ValueError("Not a valid .vault file (bad header).")
        _ts         = f.read(TIMESTAMP_BYTES)
        (klen,)     = struct.unpack(">I", f.read(4))
        enc_aes_key = f.read(klen)
        nonce       = f.read(NONCE_BYTES)
        (nlen,)     = struct.unpack(">I", f.read(4))
        _           = f.read(nlen)
        stored_hash = f.read(64).decode("ascii")
        ciphertext  = f.read()

    try:
        aes_key = priv_key.decrypt(
            enc_aes_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
    except Exception:
        raise ValueError("RSA decryption failed — wrong private key for this vault?")

    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("AES-GCM authentication failed — file may have been tampered with!")

    if hashlib.sha256(plaintext).hexdigest() != stored_hash:
        raise ValueError("SHA-256 integrity check failed — content mismatch after decryption!")

    out_path = vault_path[:-len(VAULT_EXT)]
    if os.path.exists(out_path):
        base, ext = os.path.splitext(out_path)
        out_path  = base + "_decrypted" + ext
    with open(out_path, "wb") as f:
        f.write(plaintext)
    return out_path, len(plaintext)


def check_vault_integrity(vault_path: str) -> tuple:
    try:
        with open(vault_path, "rb") as f:
            magic = f.read(8)
            if magic != HEADER_MAGIC:
                return "invalid", "Bad magic header — not a vault file."
            ts_raw      = f.read(TIMESTAMP_BYTES)
            enc_ts      = ts_raw.decode("ascii", errors="replace")
            (klen,)     = struct.unpack(">I", f.read(4))
            f.read(klen)
            f.read(NONCE_BYTES)
            (nlen,)     = struct.unpack(">I", f.read(4))
            orig_name   = f.read(nlen).decode("utf-8", errors="replace")
            stored_hash = f.read(64).decode("ascii")
            f.read()
        size = os.path.getsize(vault_path)
        return "ok", (f"Structure valid | Original: {orig_name} | Encrypted: {enc_ts} | "
                      f"Size: {fmt_bytes(size)} | SHA-256: {stored_hash[:16]}...")
    except struct.error:
        return "invalid", "File too short or corrupted structure."
    except Exception as e:
        return "invalid", str(e)


# ══════════════════════════════════════════════════════════════
#  SECURE DELETE
# ══════════════════════════════════════════════════════════════

def _secure_delete(path: str, passes: int = 3) -> None:
    """3-pass overwrite + delete. Strong on HDD; see info tab for SSD caveat."""
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for _ in range(passes):
            f.seek(0)
            f.write(os.urandom(size))
            f.flush()
            os.fsync(f.fileno())
    os.remove(path)


# ══════════════════════════════════════════════════════════════
#  HISTORY LOG
# ══════════════════════════════════════════════════════════════

def load_history() -> list:
    if os.path.isfile(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                return json.load(f)
        except Exception:
            pass
    return []


def save_history(entries: list) -> None:
    with open(HISTORY_FILE, "w") as f:
        json.dump(entries[-200:], f, indent=2)


def add_history(action: str, filename: str, status: str, detail: str = "") -> None:
    entries = load_history()
    entries.append({
        "time":   datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": action, "file": filename,
        "status": status, "detail": detail,
    })
    save_history(entries)


def flush_history_batch(new_entries: list) -> None:
    existing = load_history()
    existing.extend(new_entries)
    save_history(existing)


# ══════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════

def fmt_bytes(n: int | float) -> str:
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {u}" if u != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} TB"