"""Finite field arithmetic modulo p."""


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Compute (g, x, y) such that a*x + b*y == g == gcd(a, b)."""
    raise NotImplementedError


def mod_inv(a: int, m: int) -> int:
    """Return the modular multiplicative inverse of a modulo m.

    Raises:
        ValueError: If a is not invertible modulo m (i.e., gcd(a, m) != 1).
    """
    raise NotImplementedError