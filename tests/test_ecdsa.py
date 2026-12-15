"""Reference test vectors and negative test cases for ECDSA."""
import unittest

from src.curve import SECP256R1, Curve, Point
from src.ecdsa import generate_keypair, sign, verify



PRIVATE_KEY = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
PUBLIC_KEY_X = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
PUBLIC_KEY_Y = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299

# (message, k, r, s) with SHA-256
SHA256_VECTORS = [
    (
        b"sample",
        0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
        0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
        0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8,
    ),
    (
        b"test",
        0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
        0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
        0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083,
    ),
]


TOY_CURVE = Curve(name="toy_17", p=17, a=2, b=2, G=Point(5, 1), n=19)
TOY_PRIVATE_KEY = 7
TOY_PUBLIC_KEY = (0, 6)
TOY_Z = 10
TOY_K = 3
TOY_SIGNATURE = (10, 14)


class TestReferenceVectors(unittest.TestCase):
    """Known-answer tests against RFC 6979 Appendix A.2.5."""

    def test_public_key_derivation(self) -> None:
        Q = SECP256R1.scalar_mul(PRIVATE_KEY, SECP256R1.G)
        self.assertEqual(Q.x, PUBLIC_KEY_X)
        self.assertEqual(Q.y, PUBLIC_KEY_Y)

    def test_signature_matches_rfc6979(self) -> None:
        for msg, k, expected_r, expected_s in SHA256_VECTORS:
            with self.subTest(message=msg):
                r, s = sign(msg, PRIVATE_KEY, SECP256R1, k=k)
                self.assertEqual(r, expected_r)
                self.assertEqual(s, expected_s)

    def test_rfc_signatures_verify(self) -> None:
        Q = Point(PUBLIC_KEY_X, PUBLIC_KEY_Y)
        for msg, _k, r, s in SHA256_VECTORS:
            with self.subTest(message=msg):
                self.assertTrue(verify(msg, (r, s), Q, SECP256R1))


class TestToyCurve(unittest.TestCase):
    """Hand-computable example on y^2 = x^3 + 2x + 2 mod 17."""

    def test_public_key(self) -> None:
        Q = TOY_CURVE.scalar_mul(TOY_PRIVATE_KEY, TOY_CURVE.G)
        self.assertEqual((Q.x, Q.y), TOY_PUBLIC_KEY)

    def test_known_signature(self) -> None:
        # Worked by hand: r = (3*G).x = 10, s = 3^-1 * (10 + 10*7) mod 19 = 14
        from src.field import mod_inv

        n = TOY_CURVE.n
        r = TOY_CURVE.scalar_mul(TOY_K, TOY_CURVE.G).x % n
        s = mod_inv(TOY_K, n) * (TOY_Z + r * TOY_PRIVATE_KEY) % n
        self.assertEqual((r, s), TOY_SIGNATURE)


class TestRoundTrip(unittest.TestCase):
    def test_sign_then_verify(self) -> None:
        d, Q = generate_keypair(SECP256R1)
        msg = b"attack at dawn"
        self.assertTrue(verify(msg, sign(msg, d, SECP256R1), Q, SECP256R1))

    def test_distinct_nonces_give_distinct_signatures(self) -> None:
        d, _Q = generate_keypair(SECP256R1)
        msg = b"same message twice"
        self.assertNotEqual(sign(msg, d, SECP256R1), sign(msg, d, SECP256R1))


class TestNegativeCases(unittest.TestCase):
    def setUp(self) -> None:
        self.d, self.Q = generate_keypair(SECP256R1)
        self.msg = b"transfer 10 EUR to Bob"
        self.sig = sign(self.msg, self.d, SECP256R1)

    def test_tampered_message_fails(self) -> None:
        self.assertFalse(verify(b"transfer 99 EUR to Bob", self.sig, self.Q, SECP256R1))

    def test_tampered_r_fails(self) -> None:
        r, s = self.sig
        self.assertFalse(verify(self.msg, (r ^ 1, s), self.Q, SECP256R1))

    def test_tampered_s_fails(self) -> None:
        r, s = self.sig
        self.assertFalse(verify(self.msg, (r, s ^ 1), self.Q, SECP256R1))

    def test_wrong_public_key_fails(self) -> None:
        _other_d, other_Q = generate_keypair(SECP256R1)
        self.assertFalse(verify(self.msg, self.sig, other_Q, SECP256R1))

    def test_out_of_range_values_fail(self) -> None:
        r, s = self.sig
        n = SECP256R1.n
        for bad in [(0, s), (r, 0), (n, s), (r, n), (-1, s)]:
            with self.subTest(signature=bad):
                self.assertFalse(verify(self.msg, bad, self.Q, SECP256R1))

    def test_public_key_not_on_curve_fails(self) -> None:
        bad_Q = Point(self.Q.x, (self.Q.y + 1) % SECP256R1.p)
        self.assertFalse(verify(self.msg, self.sig, bad_Q, SECP256R1))


class TestNonceReuseAttack(unittest.TestCase):
    """Signing two messages with one nonce leaks the private key."""

    def test_private_key_recovered_from_reused_nonce(self) -> None:
        from src.field import mod_inv

        n = TOY_CURVE.n
        d, k = TOY_PRIVATE_KEY, TOY_K
        r = TOY_CURVE.scalar_mul(k, TOY_CURVE.G).x % n

        z1, z2 = 10, 4
        s1 = mod_inv(k, n) * (z1 + r * d) % n
        s2 = mod_inv(k, n) * (z2 + r * d) % n

        recovered_k = (z1 - z2) * mod_inv(s1 - s2, n) % n
        recovered_d = (s1 * recovered_k - z1) * mod_inv(r, n) % n

        self.assertEqual(recovered_k, k)
        self.assertEqual(recovered_d, d)


if __name__ == "__main__":
    unittest.main()