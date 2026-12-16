"""Modular arithmetic helpers for prime-field and scalar-ring operations.

Provides the Extended Euclidean Algorithm and modular multiplicative inversion
used by elliptic curve point arithmetic and ECDSA signature generation/verification.
"""


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Compute the greatest common divisor and Bézout coefficients of `a` and `b`.

    Finds integers `(g, x, y)` satisfying Bézout's identity:
        `a * x + b * y == g == gcd(a, b)`

    Args:
        a: First integer operand.
        b: Second integer operand.

    Returns:
        A 3-tuple `(g, x, y)` where `g` is the greatest common divisor and
        `(x, y)` are the integer Bézout coefficients.
    """
    # Step 1: Initialize remainder sequence (old_r, r) and Bézout coefficient sequences
    # so that the invariants `a * old_s + b * old_t == old_r` and `a * s + b * t == r` hold.
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1

    # Step 2: Repeatedly apply Euclidean division until the remainder reaches zero.
    while r != 0:
        # Step 2a: Compute integer quotient of the current remainder pair.
        quotient = old_r // r

        # Step 2b: Advance remainders and update both Bézout coefficient pairs in lockstep.
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t

    # Step 3: When `r == 0`, `old_r` holds the GCD and `(old_s, old_t)` hold its coefficients.
    return old_r, old_s, old_t


def mod_inv(a: int, m: int) -> int:
    """Compute the modular multiplicative inverse `a^-1 mod m`.

    Finds the unique integer `x` in `[1, m - 1]` such that `(a * x) % m == 1`.

    Args:
        a: Integer value to invert.
        m: Positive modulus (e.g., field prime `p` or subgroup order `n`).

    Returns:
        The canonical modular inverse `x % m`.

    Raises:
        ValueError: If `m <= 0`, if `a % m == 0`, or if `gcd(a, m) != 1`.
    """
    # Step 1: Reject non-positive moduli.
    if m <= 0:
        raise ValueError("Modulus must be positive.")

    # Step 2: Reduce `a` into its canonical representative in `[0, m - 1]` and reject zero.
    a = a % m
    if a == 0:
        raise ValueError("0 has no modular multiplicative inverse.")

    # Step 3: Solve `a * x + m * y = g` via Extended GCD; discard `y` since `m * y ≡ 0 (mod m)`.
    g, x, _ = extended_gcd(a, m)

    # Step 4: Confirm `a` and `m` are coprime; otherwise no inverse exists in Z/mZ.
    if g != 1:
        raise ValueError(f"{a} is not invertible modulo {m} (gcd = {g}).")

    # Step 5: Normalize `x` into `[1, m - 1]` in case Bézout's coefficient `x` is negative.
    return x % m