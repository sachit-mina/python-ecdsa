import hashlib
import secrets

from src.curve import SECP256R1, Curve, Point
from src.field import mod_inv

Signature = tuple[int, int]


def hash_message(message: bytes, curve: Curve = SECP256R1) -> int:
    """Hash `message` and reduce it to an integer in [0, n-1]."""
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
    excess = 256 - curve.n.bit_length()
    return digest >> excess if excess > 0 else digest


def generate_keypair(curve: Curve = SECP256R1) -> tuple[int, Point]:
    """Generate a random ECDSA keypair (private key d, public key Q = d*G)."""
    d = secrets.randbelow(curve.n - 1) + 1
    return d, curve.scalar_mul(d, curve.G)


def public_key(d: int, curve: Curve = SECP256R1) -> Point:
    """Derive the public key Q = d*G from the private key d."""
    if not 1 <= d < curve.n:
        raise ValueError("Private key must lie in [1, n-1].")
    return curve.scalar_mul(d, curve.G)


def sign(
    message: bytes,
    d: int,
    curve: Curve = SECP256R1,
    k: int | None = None,
) -> Signature:
    """Return an ECDSA signature (r, s) on `message` using private key `d`."""
    if not 1 <= d < curve.n:
        raise ValueError("Private key must lie in [1, n-1].")

    n = curve.n
    z = hash_message(message, curve)

    while True:
        nonce = k if k is not None else secrets.randbelow(n - 1) + 1

        # r = x-coordinate of k*G, reduced modulo the curve order
        R = curve.scalar_mul(nonce, curve.G)
        if not R.is_infinity:
            r = R.x % n
            if r != 0:
                # s = k^-1 * (z + r*d) mod n
                s = mod_inv(nonce, n) * (z + r * d) % n
                if s != 0:
                    return r, s

        if k is not None:
            raise ValueError("The supplied nonce k yields an invalid signature.")


def verify(
    message: bytes,
    signature: Signature,
    Q: Point,
    curve: Curve = SECP256R1,
) -> bool:
    """Return True if `signature` is valid for `message` and public key `Q`."""
    r, s = signature
    n = curve.n

    # Reject out-of-range signature components.
    if not (1 <= r < n and 1 <= s < n):
        return False

    # Reject public keys that are not valid curve points.
    if Q.is_infinity or not curve.is_on_curve(Q):
        return False

    z = hash_message(message, curve)

    w = mod_inv(s, n)
    u1 = z * w % n
    u2 = r * w % n

    # X = u1*G + u2*Q should reconstruct the signer's point R = k*G.
    X = curve.point_add(curve.scalar_mul(u1, curve.G), curve.scalar_mul(u2, Q))
    if X.is_infinity:
        return False

    return X.x % n == r


# --- Serialization -------------------------------------------------------
#
# Private key : 64 hex characters (32 bytes, big-endian).
# Public key  : uncompressed SEC1 point, "04" || X || Y (130 hex characters).
# Signature   : r || s (128 hex characters).


def _field_size(curve: Curve) -> int:
    """Number of hex characters needed for one coordinate of `curve`."""
    return (curve.p.bit_length() + 7) // 8 * 2


def private_key_to_hex(d: int, curve: Curve = SECP256R1) -> str:
    return format(d, f"0{_field_size(curve)}x")


def private_key_from_hex(text: str, curve: Curve = SECP256R1) -> int:
    d = int(text.strip(), 16)
    if not 1 <= d < curve.n:
        raise ValueError("Private key must lie in [1, n-1].")
    return d


def public_key_to_hex(Q: Point, curve: Curve = SECP256R1) -> str:
    """Encode Q in uncompressed SEC1 format: 04 || X || Y."""
    if Q.is_infinity:
        raise ValueError("The point at infinity is not a valid public key.")
    width = _field_size(curve)
    return "04" + format(Q.x, f"0{width}x") + format(Q.y, f"0{width}x")


def public_key_from_hex(text: str, curve: Curve = SECP256R1) -> Point:
    """Decode an uncompressed SEC1 public key and validate it."""
    text = text.strip()
    width = _field_size(curve)

    if not text.startswith("04") or len(text) != 2 + 2 * width:
        raise ValueError("Expected an uncompressed SEC1 public key (04 || X || Y).")

    Q = Point(int(text[2 : 2 + width], 16), int(text[2 + width :], 16))
    if Q.is_infinity or not curve.is_on_curve(Q):
        raise ValueError("Public key is not a point on the curve.")
    return Q


def signature_to_hex(signature: Signature, curve: Curve = SECP256R1) -> str:
    r, s = signature
    width = _field_size(curve)
    return format(r, f"0{width}x") + format(s, f"0{width}x")


def signature_from_hex(text: str, curve: Curve = SECP256R1) -> Signature:
    text = text.strip()
    width = _field_size(curve)
    if len(text) != 2 * width:
        raise ValueError(f"Expected {2 * width} hex characters for a signature.")
    return int(text[:width], 16), int(text[width:], 16)