import common_io as io
import json
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Reject code for an unknown ID, per role. Its keys are also the roles that
# take an ID (see _key_path); purchasing has a single fixed key pair.
_UNKNOWN_CODES = {
    "employee": "UNKNOWN_EMPLOYEE",
    "supervisor": "UNKNOWN_SUPERVISOR",
}

# RSA-PSS parameters
_PSS_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)

# RSA-OAEP parameters, shared by seal() and open_envelope()
_OAEP_PADDING = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                             algorithm=hashes.SHA256(), label=None)

_ENVELOPE_FIELDS = ("encrypted_key", "nonce", "ciphertext", "tag")
_GCM_NONCE_SIZE = 12  # bytes (96 bits)
_GCM_TAG_SIZE = 16    # bytes (128 bits)
_AES_KEY_SIZE = 32    # bytes (AES-256)


def canonical_bytes(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                        ensure_ascii=False, allow_nan=False).encode('utf-8')


def _known_ids(role, key_type):
    """Return the IDs that have a '<role>_<ID>_<key_type>.pem' file in keys/.

    Example: role="employee", key_type="public" and the file
    'employee_E01_public.pem' gives the ID 'E01'.
    """
    prefix = f"{role}_"
    suffix = f"_{key_type}.pem"

    if not os.path.isdir(io.KEYS_DIR):
        return set()

    known_ids = set()
    for file_name in os.listdir(io.KEYS_DIR):
        if not (file_name.startswith(prefix) and file_name.endswith(suffix)):
            continue
        identifier = file_name.removeprefix(prefix).removesuffix(suffix)
        if identifier:
            known_ids.add(identifier)
    return known_ids


def _key_path(role, identifier, key_type):
    """Return the path of a key file, checking the ID first.

    key_type is "public" or "private". An unknown employee/supervisor ID
    raises Reject(UNKNOWN_EMPLOYEE / UNKNOWN_SUPERVISOR) before any path is built.
    """
    if role == "purchasing":
        return os.path.join(io.KEYS_DIR, f"purchasing_{key_type}.pem")
    if role not in _UNKNOWN_CODES:
        raise ValueError(f"unknown role: {role!r}")
    if not isinstance(identifier, str) or identifier not in _known_ids(role, key_type):
        raise io.Reject(_UNKNOWN_CODES[role])
    return os.path.join(io.KEYS_DIR, f"{role}_{identifier}_{key_type}.pem")


def load_public_key(role, identifier=None):
    """Load the RSA public key for an employee/supervisor ID, or purchasing.

    Purchasing has a single key pair, so it takes no identifier.
    """
    with open(_key_path(role, identifier, "public"), "rb") as handle:
        key = serialization.load_pem_public_key(handle.read())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("not an RSA public key")
    return key


def load_private_key(role, identifier=None):
    """Load the RSA private key for an employee/supervisor ID, or purchasing.

    Purchasing has a single key pair, so it takes no identifier.
    """
    with open(_key_path(role, identifier, "private"), "rb") as handle:
        key = serialization.load_pem_private_key(handle.read(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("not an RSA private key")
    return key


def sign(private_key, obj):
    """Sign canonical_bytes(obj) with RSA-PSS and return the base64 signature."""
    canonical_data = canonical_bytes(obj)
    signature = private_key.sign(canonical_data, _PSS_PADDING, hashes.SHA256())
    return io.b64encode(signature)


def verify(public_key, signature_b64, obj):
    """Return True if signature_b64 is a valid RSA-PSS signature on obj, else False."""
    try:
        canonical_data = canonical_bytes(obj)  # ValueError on NaN/Infinity
        signature = io.b64decode(signature_b64)
        public_key.verify(signature, canonical_data, _PSS_PADDING, hashes.SHA256())
        return True
    except (InvalidSignature, ValueError):  # ValueError: bad base64, non-string, or NaN
        return False


def seal(inner, recipient_public_key):
    """Encrypt inner with a fresh AES-256-GCM key, wrap the key with RSA-OAEP,
    and return the envelope dict (A.3)."""
    plaintext = canonical_bytes(inner)
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(_GCM_NONCE_SIZE)
    # AESGCM.encrypt returns ciphertext + tag joined; the tag is the last 16 bytes.
    ct_and_tag = aesgcm.encrypt(nonce, plaintext, None)
    split = len(ct_and_tag) - _GCM_TAG_SIZE  # where the tag starts
    ciphertext = ct_and_tag[:split]
    tag = ct_and_tag[split:]
    encrypted_key = recipient_public_key.encrypt(aes_key, _OAEP_PADDING)
    return {
        "version": 1,
        "encrypted_key": io.b64encode(encrypted_key),
        "nonce": io.b64encode(nonce),
        "ciphertext": io.b64encode(ciphertext),
        "tag": io.b64encode(tag),
    }


def _parse_envelope(envelope):
    """Check the envelope's structure and decode its base64 fields.

    Returns a dict of raw bytes. Any problem raises Reject(INVALID_FORMAT).
    """
    if not isinstance(envelope, dict):
        raise io.Reject("INVALID_FORMAT")

    version = envelope.get("version")
    if type(version) is not int or version != 1:
        raise io.Reject("INVALID_FORMAT")

    raw = {}
    for field in _ENVELOPE_FIELDS:
        if field not in envelope:
            raise io.Reject("INVALID_FORMAT")
        try:
            raw[field] = io.b64decode(envelope[field])  # also rejects non-strings
        except ValueError:
            raise io.Reject("INVALID_FORMAT")

    if len(raw["nonce"]) != _GCM_NONCE_SIZE or len(raw["tag"]) != _GCM_TAG_SIZE:
        raise io.Reject("INVALID_FORMAT")
    return raw


def open_envelope(envelope, recipient_private_key):
    """Decrypt an envelope made by seal() and return the inner dict.

    Raises Reject with, in this order:
      INVALID_FORMAT    - the envelope is malformed (missing fields, bad base64, ...)
      DECRYPTION_FAILED - RSA-OAEP unwrap fails or the GCM tag doesn't match
      INVALID_FORMAT    - the decrypted bytes aren't a JSON object
    """
    raw = _parse_envelope(envelope)

    try:
        aes_key = recipient_private_key.decrypt(raw["encrypted_key"], _OAEP_PADDING)
    except ValueError:  # wrong recipient key, or encrypted_key was altered
        raise io.Reject("DECRYPTION_FAILED")
    if len(aes_key) != _AES_KEY_SIZE:  # AESGCM would also accept 16/24-byte keys
        raise io.Reject("DECRYPTION_FAILED")

    try:
        plaintext = AESGCM(aes_key).decrypt(
            raw["nonce"], raw["ciphertext"] + raw["tag"], None)
    except InvalidTag:  # ciphertext, nonce or tag was altered
        raise io.Reject("DECRYPTION_FAILED")

    try:
        inner = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise io.Reject("INVALID_FORMAT")
    if not isinstance(inner, dict):
        raise io.Reject("INVALID_FORMAT")
    return inner


