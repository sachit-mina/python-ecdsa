"""Elliptic curve domain parameters and point operations over F_p."""
from dataclasses import dataclass

from src.field import mod_inv


@dataclass(frozen=True)
class Point:
    """Affine point on an elliptic curve.

    The point at infinity (identity element) is represented by x=None, y=None.
    """
    x: int | None
    y: int | None

    @property
    def is_infinity(self) -> bool:
        return self.x is None and self.y is None


INFINITY = Point(None, None)


@dataclass(frozen=True)
class Curve:
    """Short Weierstrass elliptic curve: y^2 = x^3 + a*x + b (mod p)."""
    name: str
    p: int
    a: int
    b: int
    G: Point
    n: int

    def is_on_curve(self, P: Point) -> bool:
        """Return True if point P lies on the curve (or is the point at infinity)."""
        if P.is_infinity:
            return True
        assert P.x is not None and P.y is not None
        lhs = (P.y * P.y) % self.p
        rhs = (P.x * P.x * P.x + self.a * P.x + self.b) % self.p
        return lhs == rhs

    def point_neg(self, P: Point) -> Point:
        """Return the additive inverse -P on the curve."""
        if P.is_infinity:
            return INFINITY
        assert P.x is not None and P.y is not None
        return Point(P.x, (-P.y) % self.p)

    def point_double(self, P: Point) -> Point:
        """Return 2*P on the curve."""
        if P.is_infinity or P.y == 0:
            return INFINITY
        assert P.x is not None and P.y is not None

        # Slope of tangent line: (3*x^2 + a) / (2*y) mod p
        num = (3 * P.x * P.x + self.a) % self.p
        den = mod_inv(2 * P.y, self.p)
        lam = (num * den) % self.p

        x3 = (lam * lam - 2 * P.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        return Point(x3, y3)

    def point_add(self, P: Point, Q: Point) -> Point:
        """Return P + Q on the curve."""
        if P.is_infinity:
            return Q
        if Q.is_infinity:
            return P
        assert P.x is not None and P.y is not None
        assert Q.x is not None and Q.y is not None

        # P + (-P) = O (vertical line)
        if P.x == Q.x and (P.y + Q.y) % self.p == 0:
            return INFINITY

        # P + P = 2*P
        if P == Q:
            return self.point_double(P)

        # General case: slope of secant line (y2 - y1) / (x2 - x1) mod p
        num = (Q.y - P.y) % self.p
        den = mod_inv(Q.x - P.x, self.p)
        lam = (num * den) % self.p

        x3 = (lam * lam - P.x - Q.x) % self.p
        y3 = (lam * (P.x - x3) - P.y) % self.p
        return Point(x3, y3)

    def scalar_mul(self, k: int, P: Point) -> Point:
        """Return k*P using the binary double-and-add algorithm."""
        if k == 0 or P.is_infinity:
            return INFINITY

        if k < 0:
            k = -k
            P = self.point_neg(P)

        result = INFINITY
        addend = P

        while k > 0:
            if k & 1:
                result = self.point_add(result, addend)
            addend = self.point_double(addend)
            k >>= 1

        return result


# NIST P-256 (secp256r1) standard domain parameters
SECP256R1 = Curve(
    name="secp256r1",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    G=Point(
        x=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        y=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    ),
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
)