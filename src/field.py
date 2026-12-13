"""Finite field arithmetic modulo p."""


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Compute (g, x, y) such that a*x + b*y == g == gcd(a, b)."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    return old_r, old_s, old_t


def mod_inv(a: int, m: int) -> int:
    """Return the modular multiplicative inverse of a modulo m.

    Raises:
        ValueError: If m <= 0 or a is not invertible modulo m (gcd(a, m) != 1).
    """
    if m <= 0:
        raise ValueError("Modulus must be positive.")

    a = a % m
    if a == 0:
        raise ValueError("0 has no modular multiplicative inverse.")

    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise ValueError(f"{a} is not invertible modulo {m} (gcd = {g}).")

    return x % m