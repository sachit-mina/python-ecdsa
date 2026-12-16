"""ECDSA (Elliptic Curve Digital Signature Algorithm) operations and SEC1/hex serialization.

Implements message hashing, keypair generation, signing, verification, and fixed-width
hexadecimal encoding/decoding over prime-field elliptic curves (defaulting to SECP256R1).
"""

import hashlib
import secrets

from src.curve import SECP256R1, Curve, Point
from src.field import mod_inv

# Type alias representing an ECDSA signature pair (r, s).
Signature = tuple[int, int]


def hash_message(message: bytes, curve: Curve = SECP256R1) -> int:
    """Hash a raw message with SHA-256 and truncate to the curve order's bit length.

    Per FIPS 186-4, when the hash digest bit length exceeds the bit length of the
    subgroup order `n`, the leftmost `n.bit_length()` bits are retained via a right shift.

    Args:
        message: Raw byte payload to digest.
        curve: Elliptic curve parameters providing the subgroup order `n`.

    Returns:
        An integer representation of the truncated message digest.
    """
    # Step 1: Compute the 256-bit SHA-256 digest and interpret it as a big-endian integer.
    digest = int.from_bytes(hashlib.sha256(message).digest(), "big")

    # Step 2: Determine how many trailing bits exceed the bit length of the curve order `n`.
    excess = 256 - curve.n.bit_length()

    # Step 3: Shift right to retain only the most significant `n.bit_length()` bits if needed.
    return digest >> excess if excess > 0 else digest


def generate_keypair(curve: Curve = SECP256R1) -> tuple[int, Point]:
    """Generate a cryptographically random ECDSA private/public keypair.

    Args:
        curve: Elliptic curve parameters defining generator `G` and order `n`.

    Returns:
        A tuple `(d, Q)` where `d` is the private scalar in `[1, n - 1]` and
        `Q = d * G` is the corresponding public curve point.
    """
    # Step 1: Sample a uniform random integer `d` in the range [1, n - 1].
    d = secrets.randbelow(curve.n - 1) + 1

    # Step 2: Compute the public key point Q = d * G and return the pair.
    return d, curve.scalar_mul(d, curve.G)


def public_key(d: int, curve: Curve = SECP256R1) -> Point:
    """Derive the public key point `Q = d * G` from an existing private scalar `d`.

    Args:
        d: Secret private scalar in `[1, n - 1]`.
        curve: Elliptic curve parameters defining generator `G` and order `n`.

    Returns:
        The public key `Point` `Q = d * G`.

    Raises:
        ValueError: If `d` is outside the valid interval `[1, n - 1]`.
    """
    # Step 1: Validate that the private key lies within the subgroup scalar bounds [1, n - 1].
    if not 1 <= d < curve.n:
        raise ValueError("Private key must lie in [1, n-1].")

    # Step 2: Multiply the curve generator point G by the private scalar d.
    return curve.scalar_mul(d, curve.G)


def sign(
    message: bytes,
    d: int,
    curve: Curve = SECP256R1,
    k: int | None = None,
) -> Signature:
    """Produce an ECDSA signature `(r, s)` for `message` using private key `d`.

    Args:
        message: Raw byte payload to sign.
        d: Signer's secret private scalar in `[1, n - 1]`.
        curve: Elliptic curve parameters defining generator `G` and order `n`.
        k: Optional ephemeral nonce in `[1, n - 1]`. Intended strictly for deterministic
            test vectors; if omitted, a fresh CSPRNG nonce is generated per signature.

    Returns:
        A valid ECDSA `(r, s)` integer tuple with `r, s` in `[1, n - 1]`.

    Raises:
        ValueError: If `d` is outside `[1, n - 1]`, or if an explicitly supplied `k`
            produces `R = infinity`, `r == 0`, or `s == 0`.
    """
    # Step 1: Validate the private key scalar range.
    if not 1 <= d < curve.n:
        raise ValueError("Private key must lie in [1, n-1].")

    # Step 2: Cache subgroup order `n` and compute the truncated message hash `z`.
    n = curve.n
    z = hash_message(message, curve)

    # Step 3: Loop until a valid (r, s) pair with non-zero components is produced.
    while True:
        # Step 3a: Use the caller-supplied nonce `k` or draw a fresh random nonce in [1, n - 1].
        nonce = k if k is not None else secrets.randbelow(n - 1) + 1

        # Step 3b: Compute the ephemeral curve point R = nonce * G.
        R = curve.scalar_mul(nonce, curve.G)
        if not R.is_infinity:
            # Step 3c: Project R's x-coordinate modulo `n` to obtain `r`.
            r = R.x % n
            if r != 0:
                # Step 3d: Compute s = nonce^-1 * (z + r * d) mod n.
                s = mod_inv(nonce, n) * (z + r * d) % n
                if s != 0:
                    return r, s

        # Step 3e: Abort immediately instead of looping infinitely if a fixed `k` failed.
        if k is not None:
            raise ValueError("The supplied nonce k yields an invalid signature.")


def verify(
    message: bytes,
    signature: Signature,
    Q: Point,
    curve: Curve = SECP256R1,
) -> bool:
    """Verify an ECDSA signature `(r, s)` against `message` and public key `Q`.

    Args:
        message: Raw byte payload that was signed.
        signature: Tuple `(r, s)` representing the candidate signature.
        Q: Signer's public key `Point`.
        curve: Elliptic curve parameters defining generator `G` and order `n`.

    Returns:
        `True` if the signature is mathematically valid for `message` and `Q`;
        `False` otherwise.
    """
    r, s = signature
    n = curve.n

    # Step 1: Verify that both signature integers lie strictly within [1, n - 1].
    if not (1 <= r < n and 1 <= s < n):
        return False

    # Step 2: Ensure the public key Q is not the identity element and lies on the curve.
    if Q.is_infinity or not curve.is_on_curve(Q):
        return False

    # Step 3: Hash the message into the truncated integer `z`.
    z = hash_message(message, curve)

    # Step 4: Compute modular inverse w = s^-1 mod n and linear combination scalars u1, u2.
    w = mod_inv(s, n)
    u1 = z * w % n
    u2 = r * w % n

    # Step 5: Reconstruct X = u1 * G + u2 * Q (equals k * G if the signature is authentic).
    X = curve.point_add(curve.scalar_mul(u1, curve.G), curve.scalar_mul(u2, Q))
    if X.is_infinity:
        return False

    # Step 6: Confirm that X's x-coordinate modulo `n` matches `r`.
    return X.x % n == r


# --- Serialization -------------------------------------------------------
#
# Private key : 64 hex characters (32 bytes, big-endian).
# Public key  : uncompressed SEC1 point, "04" || X || Y (130 hex characters).
# Signature   : r || s (128 hex characters).


def _field_size(curve: Curve) -> int:
    """Calculate the fixed hex string length required to represent one field element.

    Args:
        curve: Elliptic curve parameters providing the prime modulus `p`.

    Returns:
        Number of hexadecimal characters (2 hex chars per byte, rounded up).
    """
    return (curve.p.bit_length() + 7) // 8 * 2


def private_key_to_hex(d: int, curve: Curve = SECP256R1) -> str:
    """Serialize a private key scalar `d` into a zero-padded lowercase hex string.

    Args:
        d: Private scalar integer.
        curve: Elliptic curve parameters determining field byte width.

    Returns:
        Zero-padded hexadecimal string representation of `d`.
    """
    return format(d, f"0{_field_size(curve)}x")


def private_key_from_hex(text: str, curve: Curve = SECP256R1) -> int:
    """Deserialize and validate a hexadecimal private key string.

    Args:
        text: Hexadecimal string encoding the private scalar.
        curve: Elliptic curve parameters defining the valid upper bound `n`.

    Returns:
        Validated private scalar integer `d` in `[1, n - 1]`.

    Raises:
        ValueError: If `text` is invalid hex or outside `[1, n - 1]`.
    """
    # Step 1: Strip whitespace and parse base-16 integer.
    d = int(text.strip(), 16)

    # Step 2: Enforce valid scalar bounds [1, n - 1].
    if not 1 <= d < curve.n:
        raise ValueError("Private key must lie in [1, n-1].")
    return d


def public_key_to_hex(Q: Point, curve: Curve = SECP256R1) -> str:
    """Serialize a public key point `Q` into uncompressed SEC1 hex format (`04 || X || Y`).

    Args:
        Q: Public key curve `Point`.
        curve: Elliptic curve parameters determining coordinate byte width.

    Returns:
        Hexadecimal string prefixed with `"04"` followed by zero-padded `X` and `Y`.

    Raises:
        ValueError: If `Q` is the point at infinity.
    """
    # Step 1: Reject the point at infinity because it has no finite (x, y) coordinates.
    if Q.is_infinity:
        raise ValueError("The point at infinity is not a valid public key.")

    # Step 2: Format `04` prefix concatenated with fixed-width hex `Q.x` and `Q.y`.
    width = _field_size(curve)
    return "04" + format(Q.x, f"0{width}x") + format(Q.y, f"0{width}x")


def public_key_from_hex(text: str, curve: Curve = SECP256R1) -> Point:
    """Deserialize and validate an uncompressed SEC1 hexadecimal public key.

    Args:
        text: Hex string formatted as `"04" || X || Y`.
        curve: Elliptic curve parameters used to check point membership.

    Returns:
        Validated `Point` `Q` on `curve`.

    Raises:
        ValueError: If prefix/length is invalid or the decoded point is not on `curve`.
    """
    # Step 1: Normalize whitespace and compute expected coordinate hex width.
    text = text.strip()
    width = _field_size(curve)

    # Step 2: Verify the `"04"` uncompressed SEC1 tag and total length (2 + 2 * width).
    if not text.startswith("04") or len(text) != 2 + 2 * width:
        raise ValueError("Expected an uncompressed SEC1 public key (04 || X || Y).")

    # Step 3: Slice X and Y substrings, parse as base-16 integers, and construct `Point`.
    Q = Point(int(text[2 : 2 + width], 16), int(text[2 + width :], 16))

    # Step 4: Validate that `Q` is finite and satisfies the curve equation.
    if Q.is_infinity or not curve.is_on_curve(Q):
        raise ValueError("Public key is not a point on the curve.")
    return Q


def signature_to_hex(signature: Signature, curve: Curve = SECP256R1) -> str:
    """Serialize an ECDSA signature `(r, s)` into a concatenated fixed-width hex string.

    Args:
        signature: Tuple `(r, s)` of signature integers.
        curve: Elliptic curve parameters determining component width.

    Returns:
        Concatenated lowercase hex string `r || s`.
    """
    r, s = signature
    width = _field_size(curve)
    return format(r, f"0{width}x") + format(s, f"0{width}x")


def signature_from_hex(text: str, curve: Curve = SECP256R1) -> Signature:
    """Deserialize a concatenated fixed-width hex signature into `(r, s)`.

    Args:
        text: Hexadecimal string formatted as `r || s`.
        curve: Elliptic curve parameters determining expected component width.

    Returns:
        Tuple `(r, s)` of parsed integers.

    Raises:
        ValueError: If the stripped string length does not equal `2 * width`.
    """
    # Step 1: Strip whitespace and verify total hex length matches two field-sized integers.
    text = text.strip()
    width = _field_size(curve)
    if len(text) != 2 * width:
        raise ValueError(f"Expected {2 * width} hex characters for a signature.")

    # Step 2: Split the string down the middle and parse `r` and `s` in base 16.
    return int(text[:width], 16), int(text[width:], 16)