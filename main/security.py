import common_io as io  # noqa: F401


def canonical_bytes(obj):
    raise NotImplementedError("canonical_bytes")


def load_public_key(role, identifier):
    raise NotImplementedError("load_public_key")


def load_private_key(role, identifier):
    raise NotImplementedError("load_private_key")


def sign(private_key, obj):
    raise NotImplementedError("sign")


def verify(public_key, signature_b64, obj):
    raise NotImplementedError("verify")


def seal(inner, recipient_public_key):
    raise NotImplementedError("seal")


def open_envelope(envelope, recipient_private_key):
    raise NotImplementedError("open_envelope")
