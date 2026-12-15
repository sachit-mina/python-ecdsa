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
        """Extended GCD satisfies Bezout's identity for non-coprime inputs (35, 15)."""
        g, x, y = extended_gcd(35, 15)
        self.assertEqual(g, 5, msg=f"Expected gcd(35, 15) == 5, got {g}")
        self.assertEqual(35 * x + 15 * y, g, msg="Bezout identity 35*x + 15*y == g failed")

    def test_extended_gcd_prime_modulus(self) -> None:
        """Extended GCD returns gcd == 1 for coprime inputs (7, 26)."""
        g, x, y = extended_gcd(7, 26)
        self.assertEqual(g, 1, msg=f"Expected gcd(7, 26) == 1, got {g}")
        self.assertEqual(7 * x + 26 * y, 1, msg="Bezout identity 7*x + 26*y == 1 failed")

    def test_mod_inv_basic(self) -> None:
        """Modular inverse matches known small-modulus values."""
        self.assertEqual(mod_inv(3, 11), 4, msg="Expected 3^-1 mod 11 == 4")
        self.assertEqual(mod_inv(7, 26), 15, msg="Expected 7^-1 mod 26 == 15")

    def test_mod_inv_negative_and_large_inputs(self) -> None:
        """Modular inverse handles negative inputs and 256-bit SECP256R1 prime p."""
        inv_neg = mod_inv(-3, 11)
        self.assertEqual((-3 * inv_neg) % 11, 1, msg="Negative input modular inverse failed")

        inv_large = mod_inv(123456789, SECP256R1.p)
        self.assertEqual(
            (123456789 * inv_large) % SECP256R1.p,
            1,
            msg="256-bit modular inverse failed",
        )

    def test_mod_inv_non_invertible_raises(self) -> None:
        """Modular inverse raises ValueError for 0 and non-coprime inputs."""
        with self.assertRaises(ValueError, msg="mod_inv(0, 17) should raise ValueError"):
            mod_inv(0, 17)
        with self.assertRaises(ValueError, msg="mod_inv(6, 9) should raise ValueError"):
            mod_inv(6, 9)


class TestCurveOperations(unittest.TestCase):
    def test_is_on_curve(self) -> None:
        """is_on_curve accepts INFINITY and valid points, rejects off-curve points."""
        self.assertTrue(TOY_CURVE.is_on_curve(INFINITY), msg="INFINITY must be on toy curve")
        self.assertTrue(TOY_CURVE.is_on_curve(TOY_CURVE.G), msg="Toy generator G must be on curve")
        self.assertFalse(TOY_CURVE.is_on_curve(Point(5, 2)), msg="(5, 2) must be rejected on toy curve")

        self.assertTrue(SECP256R1.is_on_curve(INFINITY), msg="INFINITY must be on SECP256R1")
        self.assertTrue(SECP256R1.is_on_curve(SECP256R1.G), msg="SECP256R1 generator G must be on curve")
        self.assertFalse(SECP256R1.is_on_curve(Point(1, 1)), msg="(1, 1) must be rejected on SECP256R1")

    def test_toy_curve_known_multiples(self) -> None:
        """Toy curve point doubling, addition, and scalar multiplication match hand-verified values."""
        G = TOY_CURVE.G
        self.assertEqual(TOY_CURVE.point_double(G), Point(6, 3), msg="2*G mismatch on toy curve")
        self.assertEqual(TOY_CURVE.point_add(Point(6, 3), G), Point(10, 6), msg="2*G + G mismatch on toy curve")
        self.assertEqual(TOY_CURVE.scalar_mul(2, G), Point(6, 3), msg="scalar_mul(2, G) mismatch")
        self.assertEqual(TOY_CURVE.scalar_mul(3, G), Point(10, 6), msg="scalar_mul(3, G) mismatch")
        self.assertEqual(TOY_CURVE.scalar_mul(TOY_CURVE.n, G), INFINITY, msg="n*G must equal INFINITY")

    def test_identity_element(self) -> None:
        """Point at infinity acts as the additive identity on SECP256R1."""
        G = SECP256R1.G
        self.assertEqual(SECP256R1.point_add(G, INFINITY), G, msg="G + O != G")
        self.assertEqual(SECP256R1.point_add(INFINITY, G), G, msg="O + G != G")
        self.assertEqual(SECP256R1.point_double(INFINITY), INFINITY, msg="2*O != O")
        self.assertEqual(SECP256R1.point_neg(INFINITY), INFINITY, msg="-O != O")

    def test_point_negation_and_inverse(self) -> None:
        """Negated point lies on SECP256R1 and sums with original to INFINITY."""
        G = SECP256R1.G
        neg_G = SECP256R1.point_neg(G)
        self.assertTrue(SECP256R1.is_on_curve(neg_G), msg="-G is not on SECP256R1")
        self.assertEqual(SECP256R1.point_add(G, neg_G), INFINITY, msg="G + (-G) != INFINITY")

    def test_commutativity_and_associativity(self) -> None:
        """Point addition on SECP256R1 is commutative and associative."""
        P = SECP256R1.G
        Q = SECP256R1.point_double(P)
        R = SECP256R1.point_add(P, Q)

        self.assertEqual(
            SECP256R1.point_add(P, Q),
            SECP256R1.point_add(Q, P),
            msg="Commutativity P + Q == Q + P failed",
        )

        lhs = SECP256R1.point_add(SECP256R1.point_add(P, Q), R)
        rhs = SECP256R1.point_add(P, SECP256R1.point_add(Q, R))
        self.assertEqual(lhs, rhs, msg="Associativity (P + Q) + R == P + (Q + R) failed")

    def test_scalar_mul_edge_cases(self) -> None:
        """Scalar multiplication handles 0, 1, 2, and -1 correctly."""
        G = SECP256R1.G
        self.assertEqual(SECP256R1.scalar_mul(0, G), INFINITY, msg="0*G != INFINITY")
        self.assertEqual(SECP256R1.scalar_mul(1, G), G, msg="1*G != G")
        self.assertEqual(SECP256R1.scalar_mul(2, G), SECP256R1.point_double(G), msg="2*G != point_double(G)")
        self.assertEqual(SECP256R1.scalar_mul(-1, G), SECP256R1.point_neg(G), msg="(-1)*G != -G")

    def test_secp256r1_order_and_distributivity(self) -> None:
        """SECP256R1 satisfies n*G == O, (n+1)*G == G, (n-1)*G == -G, and distributivity."""
        G = SECP256R1.G
        n = SECP256R1.n

        self.assertEqual(SECP256R1.scalar_mul(n, G), INFINITY, msg="n*G != INFINITY on SECP256R1")
        self.assertEqual(SECP256R1.scalar_mul(n + 1, G), G, msg="(n+1)*G != G on SECP256R1")
        self.assertEqual(SECP256R1.scalar_mul(n - 1, G), SECP256R1.point_neg(G), msg="(n-1)*G != -G")

        a, b = 123456789, 987654321
        lhs = SECP256R1.scalar_mul(a + b, G)
        rhs = SECP256R1.point_add(
            SECP256R1.scalar_mul(a, G),
            SECP256R1.scalar_mul(b, G),
        )
        self.assertEqual(lhs, rhs, msg="Distributivity (a+b)*G == a*G + b*G failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)