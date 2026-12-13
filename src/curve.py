"""Elliptic curve domain parameters and point operations over F_p."""
from dataclasses import dataclass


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
        raise NotImplementedError

    def point_neg(self, P: Point) -> Point:
        """Return the additive inverse -P on the curve."""
        raise NotImplementedError

    def point_double(self, P: Point) -> Point:
        """Return 2*P on the curve."""
        raise NotImplementedError

    def point_add(self, P: Point, Q: Point) -> Point:
        """Return P + Q on the curve."""
        raise NotImplementedError

    def scalar_mul(self, k: int, P: Point) -> Point:
        """Return k*P using the double-and-add algorithm."""
        raise NotImplementedError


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