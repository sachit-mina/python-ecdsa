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

class TestNistCavpVectors(unittest.TestCase):
    """Official NIST CAVP FIPS 186-4 [P-256, SHA-256] reference vectors."""

    # (name, msg_hex, qx_hex, qy_hex, r_hex, s_hex, expected_valid)
    VECTORS = [
        # --- SigGen.rsp (Valid NIST-generated signatures) ---
        (
            "SigGen_01_Valid",
            "5905238877c77421f73e43ee3da6f2d9e2ccad5fc942dcec0cbd25482935faaf416983fe165b1a045ee2bcd2e6dca3bdf46c4310a7461f9a37960ca672d3feb5473e253605fb1ddfd28065b53cb5858a8ad28175bf9bd386a5e471ea7a65c17cc934a9d791e91491eb3754d03799790fe2d308d16146d5c9b0d0debd97d79ce8",
            "1ccbe91c075fc7f4f033bfa248db8fccd3565de94bbfb12f3c59ff46c271bf83",
            "ce4014c68811f9a21a1fdb2c0e6113e06db7ca93b7404e78dc7ccd5ca89a4ca9",
            "f3ac8061b514795b8843e3d6629527ed2afd6b1f6a555a7acabb5e6f79c8c2ac",
            "8bf77819ca05a6b2786c76262bf7371cef97b218e96f175a3ccdda2acc058903",
            True,
        ),
        (
            "SigGen_02_Valid",
            "c35e2f092553c55772926bdbe87c9796827d17024dbb9233a545366e2e5987dd344deb72df987144b8c6c43bc41b654b94cc856e16b96d7a821c8ec039b503e3d86728c494a967d83011a0e090b5d54cd47f4e366c0912bc808fbb2ea96efac88fb3ebec9342738e225f7c7c2b011ce375b56621a20642b4d36e060db4524af1",
            "e266ddfdc12668db30d4ca3e8f7749432c416044f2d2b8c10bf3d4012aeffa8a",
            "bfa86404a2e9ffe67d47c587ef7a97a7f456b863b4d02cfc6928973ab5b1cb39",
            "976d3a4e9d23326dc0baa9fa560b7c4e53f42864f508483a6473b6a11079b2db",
            "1b766e9ceb71ba6c01dcd46e0af462cd4cfa652ae5017d4555b8eeefe36e1932",
            True,
        ),
        (
            "SigGen_03_Valid",
            "3c054e333a94259c36af09ab5b4ff9beb3492f8d5b4282d16801daccb29f70fe61a0b37ffef5c04cd1b70e85b1f549a1c4dc672985e50f43ea037efa9964f096b5f62f7ffdf8d6bfb2cc859558f5a393cb949dbd48f269343b5263dcdb9c556eca074f2e98e6d94c2c29a677afaf806edf79b15a3fcd46e7067b7669f83188ee",
            "74ccd8a62fba0e667c50929a53f78c21b8ff0c3c737b0b40b1750b2302b0bde8",
            "29074e21f3a0ef88b9efdf10d06aa4c295cc1671f758ca0e4cd108803d0f2614",
            "35fb60f5ca0f3ca08542fb3cc641c8263a2cab7a90ee6a5e1583fac2bb6f6bd1",
            "ee59d81bc9db1055cc0ed97b159d8784af04e98511d0a9a407b99bb292572e96",
            True,
        ),
        # --- SigVer.rsp (Valid and tampered NIST verification vectors) ---
        (
            "SigVer_01_Pass",
            "e1130af6a38ccb412a9c8d13e15dbfc9e69a16385af3c3f1e5da954fd5e7c45fd75e2b8c36699228e92840c0562fbf3772f07e17f1add56588dd45f7450e1217ad239922dd9c32695dc71ff2424ca0dec1321aa47064a044b7fe3c2b97d03ce470a592304c5ef21eed9f93da56bb232d1eeb0035f9bf0dfafdcc4606272b20a3",
            "e424dc61d4bb3cb7ef4344a7f8957a0c5134e16f7a67c074f82e6e12f49abf3c",
            "970eed7aa2bc48651545949de1dddaf0127e5965ac85d1243d6f60e7dfaee927",
            "bf96b99aa49c705c910be33142017c642ff540c76349b9dab72f981fd9347f4f",
            "17c55095819089c2e03b9cd415abdf12444e323075d98f31920b9e0f57ec871c",
            True,
        ),
        (
            "SigVer_02_Pass",
            "73c5f6a67456ae48209b5f85d1e7de7758bf235300c6ae2bdceb1dcb27a7730fb68c950b7fcada0ecc4661d3578230f225a875e69aaa17f1e71c6be5c831f22663bac63d0c7a9635edb0043ff8c6f26470f02a7bc56556f1437f06dfa27b487a6c4290d8bad38d4879b334e341ba092dde4e4ae694a9c09302e2dbf443581c08",
            "e0fc6a6f50e1c57475673ee54e3a57f9a49f3328e743bf52f335e3eeaa3d2864",
            "7f59d689c91e463607d9194d99faf316e25432870816dde63f5d4b373f12f22a",
            "1d75830cd36f4c9aa181b2c4221e87f176b7f05b7c87824e82e396c88315c407",
            "cb2acb01dac96efc53a32d4a0d85d0c2e48955214783ecf50a4f0414a319c05a",
            True,
        ),
        (
            "SigVer_03_Fail_MsgChanged",
            "1669bfb657fdc62c3ddd63269787fc1c969f1850fb04c933dda063ef74a56ce13e3a649700820f0061efabf849a85d474326c8a541d99830eea8131eaea584f22d88c353965dabcdc4bf6b55949fd529507dfb803ab6b480cd73ca0ba00ca19c438849e2cea262a1c57d8f81cd257fb58e19dec7904da97d8386e87b84948169",
            "69b7667056e1e11d6caf6e45643f8b21e7a4bebda463c7fdbc13bc98efbd0214",
            "d3f9b12eb46c7c6fda0da3fc85bc1fd831557f9abc902a3be3cb3e8be7d1aa2f",
            "288f7a1cd391842cce21f00e6f15471c04dc182fe4b14d92dc18910879799790",
            "247b3c4e89a3bcadfea73c7bfd361def43715fa382b8c3edf4ae15d6e55e9979",
            False,
        ),
        (
            "SigVer_04_Fail_RChanged",
            "069a6e6b93dfee6df6ef6997cd80dd2182c36653cef10c655d524585655462d683877f95ecc6d6c81623d8fac4e900ed0019964094e7de91f1481989ae1873004565789cbf5dc56c62aedc63f62f3b894c9c6f7788c8ecaadc9bd0e81ad91b2b3569ea12260e93924fdddd3972af5273198f5efda0746219475017557616170e",
            "5cf02a00d205bdfee2016f7421807fc38ae69e6b7ccd064ee689fc1a94a9f7d2",
            "ec530ce3cc5c9d1af463f264d685afe2b4db4b5828d7e61b748930f3ce622a85",
            "dc23d130c6117fb5751201455e99f36f59aba1a6a21cf2d0e7481a97451d6693",
            "d6ce7708c18dbf35d4f8aa7240922dc6823f2e7058cbc1484fcad1599db5018c",
            False,
        ),
        (
            "SigVer_05_Fail_SChanged",
            "e4796db5f785f207aa30d311693b3702821dff1168fd2e04c0836825aefd850d9aa60326d88cde1a23c7745351392ca2288d632c264f197d05cd424a30336c19fd09bb229654f0222fcb881a4b35c290a093ac159ce13409111ff0358411133c24f5b8e2090d6db6558afc36f06ca1f6ef779785adba68db27a409859fc4c4a0",
            "87f8f2b218f49845f6f10eec3877136269f5c1a54736dbdf69f89940cad41555",
            "e15f369036f49842fac7a86c8a2b0557609776814448b8f5e84aa9f4395205e9",
            "d19ff48b324915576416097d2544f7cbdf8768b1454ad20e0baac50e211f23b0",
            "a3e81e59311cdfff2d4784949f7a2cb50ba6c3a91fa54710568e61aca3e847c6",
            False,
        ),
        (
            "SigVer_06_Fail_QChanged",
            "df04a346cf4d0e331a6db78cca2d456d31b0a000aa51441defdb97bbeb20b94d8d746429a393ba88840d661615e07def615a342abedfa4ce912e562af714959896858af817317a840dcff85a057bb91a3c2bf90105500362754a6dd321cdd86128cfc5f04667b57aa78c112411e42da304f1012d48cd6a7052d7de44ebcc01de",
            "2ddfd145767883ffbb0ac003ab4a44346d08fa2570b3120dcce94562422244cb",
            "5f70c7d11ac2b7a435ccfbbae02c3df1ea6b532cc0e9db74f93fffca7c6f9a64",
            "9913111cff6f20c5bf453a99cd2c2019a4e749a49724a08774d14e4c113edda8",
            "9467cd4cd21ecb56b0cab0a9a453b43386845459127a952421f5c6382866c5cc",
            False,
        ),
        (
            "SigVer_07_Pass",
            "60cd64b2cd2be6c33859b94875120361a24085f3765cb8b2bf11e026fa9d8855dbe435acf7882e84f3c7857f96e2baab4d9afe4588e4a82e17a78827bfdb5ddbd1c211fbc2e6d884cddd7cb9d90d5bf4a7311b83f352508033812c776a0e00c003c7e0d628e50736c7512df0acfa9f2320bd102229f46495ae6d0857cc452a84",
            "2d98ea01f754d34bbc3003df5050200abf445ec728556d7ed7d5c54c55552b6d",
            "9b52672742d637a32add056dfd6d8792f2a33c2e69dafabea09b960bc61e230a",
            "06108e525f845d0155bf60193222b3219c98e3d49424c2fb2a0987f825c17959",
            "62b5cdd591e5b507e560167ba8f6f7cda74673eb315680cb89ccbc4eec477dce",
            True,
        ),
    ]

    def test_nist_cavp_vectors(self) -> None:
        """Verify 10 official NIST CAVP FIPS 186-4 P-256/SHA-256 test vectors."""
        for name, msg_hex, qx_hex, qy_hex, r_hex, s_hex, expected in self.VECTORS:
            with self.subTest(vector=name):
                msg = bytes.fromhex(msg_hex)
                Q = Point(int(qx_hex, 16), int(qy_hex, 16))
                sig = (int(r_hex, 16), int(s_hex, 16))
                result = verify(msg, sig, Q, SECP256R1)
                self.assertEqual(
                    result,
                    expected,
                    msg=f"NIST vector {name} failed: expected {expected}, got {result}",
                )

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