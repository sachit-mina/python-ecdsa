"""Unit tests for finite field and elliptic curve operations."""
import unittest

from src.curve import INFINITY, SECP256R1, Curve, Point
from src.field import extended_gcd, mod_inv

# Small textbook curve (Paar & Pelzl): y^2 = x^3 + 2x + 2 (mod 17), order n = 19
TOY_CURVE = Curve(
    name="toy_17",
    p=17,
    a=2,
    b=2,
    G=Point(5, 1),
    n=19,
)


class TestFieldArithmetic(unittest.TestCase):
    def test_extended_gcd_coprime(self) -> None:
        g, x, y = extended_gcd(35, 15)
        self.assertEqual(g, 5)
        self.assertEqual(35 * x + 15 * y, g)

    def test_extended_gcd_prime_modulus(self) -> None:
        g, x, y = extended_gcd(7, 26)
        self.assertEqual(g, 1)
        self.assertEqual(7 * x + 26 * y, 1)

    def test_mod_inv_basic(self) -> None:
        self.assertEqual(mod_inv(3, 11), 4)   # 3 * 4 = 12 == 1 (mod 11)
        self.assertEqual(mod_inv(7, 26), 15)  # 7 * 15 = 105 == 1 (mod 26)

    def test_mod_inv_negative_and_large_inputs(self) -> None:
        inv_neg = mod_inv(-3, 11)
        self.assertEqual((-3 * inv_neg) % 11, 1)

        inv_large = mod_inv(123456789, SECP256R1.p)
        self.assertEqual((123456789 * inv_large) % SECP256R1.p, 1)

    def test_mod_inv_non_invertible_raises(self) -> None:
        with self.assertRaises(ValueError):
            mod_inv(0, 17)
        with self.assertRaises(ValueError):
            mod_inv(6, 9)  # gcd(6, 9) = 3 != 1


class TestCurveOperations(unittest.TestCase):
    def test_is_on_curve(self) -> None:
        self.assertTrue(TOY_CURVE.is_on_curve(INFINITY))
        self.assertTrue(TOY_CURVE.is_on_curve(TOY_CURVE.G))
        self.assertFalse(TOY_CURVE.is_on_curve(Point(5, 2)))

        self.assertTrue(SECP256R1.is_on_curve(INFINITY))
        self.assertTrue(SECP256R1.is_on_curve(SECP256R1.G))
        self.assertFalse(SECP256R1.is_on_curve(Point(1, 1)))

    def test_toy_curve_known_multiples(self) -> None:
        G = TOY_CURVE.G
        self.assertEqual(TOY_CURVE.point_double(G), Point(6, 3))
        self.assertEqual(TOY_CURVE.point_add(Point(6, 3), G), Point(10, 6))
        self.assertEqual(TOY_CURVE.scalar_mul(2, G), Point(6, 3))
        self.assertEqual(TOY_CURVE.scalar_mul(3, G), Point(10, 6))
        self.assertEqual(TOY_CURVE.scalar_mul(TOY_CURVE.n, G), INFINITY)

    def test_identity_element(self) -> None:
        G = SECP256R1.G
        self.assertEqual(SECP256R1.point_add(G, INFINITY), G)
        self.assertEqual(SECP256R1.point_add(INFINITY, G), G)
        self.assertEqual(SECP256R1.point_double(INFINITY), INFINITY)
        self.assertEqual(SECP256R1.point_neg(INFINITY), INFINITY)

    def test_point_negation_and_inverse(self) -> None:
        G = SECP256R1.G
        neg_G = SECP256R1.point_neg(G)
        self.assertTrue(SECP256R1.is_on_curve(neg_G))
        self.assertEqual(SECP256R1.point_add(G, neg_G), INFINITY)

    def test_commutativity_and_associativity(self) -> None:
        P = SECP256R1.G
        Q = SECP256R1.point_double(P)
        R = SECP256R1.point_add(P, Q)

        # P + Q == Q + P
        self.assertEqual(SECP256R1.point_add(P, Q), SECP256R1.point_add(Q, P))

        # (P + Q) + R == P + (Q + R)
        lhs = SECP256R1.point_add(SECP256R1.point_add(P, Q), R)
        rhs = SECP256R1.point_add(P, SECP256R1.point_add(Q, R))
        self.assertEqual(lhs, rhs)

    def test_scalar_mul_edge_cases(self) -> None:
        G = SECP256R1.G
        self.assertEqual(SECP256R1.scalar_mul(0, G), INFINITY)
        self.assertEqual(SECP256R1.scalar_mul(1, G), G)
        self.assertEqual(SECP256R1.scalar_mul(2, G), SECP256R1.point_double(G))
        self.assertEqual(SECP256R1.scalar_mul(-1, G), SECP256R1.point_neg(G))

    def test_secp256r1_order_and_distributivity(self) -> None:
        G = SECP256R1.G
        n = SECP256R1.n

        # Ultimate sanity checks on 256-bit parameters and arithmetic
        self.assertEqual(SECP256R1.scalar_mul(n, G), INFINITY)
        self.assertEqual(SECP256R1.scalar_mul(n + 1, G), G)
        self.assertEqual(SECP256R1.scalar_mul(n - 1, G), SECP256R1.point_neg(G))

        # (a + b) * G == a * G + b * G
        a, b = 123456789, 987654321
        lhs = SECP256R1.scalar_mul(a + b, G)
        rhs = SECP256R1.point_add(
            SECP256R1.scalar_mul(a, G),
            SECP256R1.scalar_mul(b, G),
        )
        self.assertEqual(lhs, rhs)


if __name__ == "__main__":
    unittest.main()