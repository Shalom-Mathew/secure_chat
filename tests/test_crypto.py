import unittest

from Crypto.Util.number import isPrime

from crypto import elgamal_crypto
from crypto.des_crypto import DESCipher
from crypto.elgamal_crypto import ElGamalCipher


class DESTests(unittest.TestCase):
    def test_round_trip(self):
        des = DESCipher(b"secret12")
        for text in ["Hello from DES", "", "ünïcödé 🔐", "x" * 1000]:
            self.assertEqual(des.decrypt(des.encrypt(text)), text)

    def test_same_key_interoperates(self):
        self.assertEqual(DESCipher(b"secret12").decrypt(DESCipher(b"secret12").encrypt("hi")), "hi")

    def test_ciphertext_differs_from_plaintext(self):
        self.assertNotIn("Hello", DESCipher().encrypt("Hello"))

    def test_encryption_is_randomized(self):
        des = DESCipher()
        self.assertNotEqual(des.encrypt("same"), des.encrypt("same"))

    def test_repeated_blocks_do_not_repeat_in_ciphertext(self):
        import base64
        blob = base64.b64decode(DESCipher().encrypt("A" * 64))
        blocks = [blob[i:i + 8] for i in range(8, len(blob), 8)]
        self.assertEqual(len(blocks), len(set(blocks)))  # CBC: no identical blocks (ECB would repeat)

    def test_short_key_is_padded(self):
        des = DESCipher(b"abc")
        self.assertEqual(des.decrypt(des.encrypt("ok")), "ok")


class ElGamalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice = ElGamalCipher()
        cls.bob = ElGamalCipher()

    def test_round_trip_own_key(self):
        self.assertEqual(self.alice.decrypt(self.alice.encrypt("Hello from ElGamal")), "Hello from ElGamal")

    def test_encrypt_for_other_public_key(self):
        blocks = self.alice.encrypt("meet at 9", self.bob.public_key)
        self.assertEqual(self.bob.decrypt(blocks), "meet at 9")

    def test_wrong_key_cannot_decrypt(self):
        blocks = self.alice.encrypt("secret", self.bob.public_key)
        try:
            result = self.alice.decrypt(blocks)
        except (ValueError, UnicodeDecodeError):
            return
        self.assertNotEqual(result, "secret")

    def test_long_and_unicode_messages(self):
        for text in ["a" * 500, "ünïcödé 🔐 " * 20, "", "\x00leading nul"]:
            self.assertEqual(self.bob.decrypt(self.alice.encrypt(text, self.bob.public_key)), text)

    def test_public_key_is_json_safe(self):
        import json
        self.assertEqual(json.loads(json.dumps(self.alice.public_key)), self.alice.public_key)

    def test_encryption_is_randomized(self):
        self.assertNotEqual(self.alice.encrypt("same"), self.alice.encrypt("same"))

    def test_group_is_a_2048_bit_safe_prime(self):
        self.assertEqual(elgamal_crypto.P.bit_length(), 2048)
        self.assertTrue(isPrime(elgamal_crypto.P))
        self.assertTrue(isPrime(elgamal_crypto.Q))

    def test_rejects_public_keys_from_a_foreign_group(self):
        bad = dict(self.bob.public_key, p=23, g=5, y=8)
        with self.assertRaises(ValueError):
            self.alice.encrypt("x", bad)
        for y in (0, 1, elgamal_crypto.P - 1):
            with self.assertRaises(ValueError):
                self.alice.encrypt("x", dict(self.bob.public_key, y=y))
        with self.assertRaises(ValueError):
            self.alice.encrypt("x", {"p": "junk"})

    def test_multi_chunk_message(self):
        text = "z" * (elgamal_crypto.CHUNK_SIZE * 3 + 5)
        blocks = self.alice.encrypt(text, self.bob.public_key)
        self.assertEqual(len(blocks), 4)
        self.assertEqual(self.bob.decrypt(blocks), text)

    def test_key_generation_is_fast(self):
        import time
        start = time.monotonic()
        for _ in range(5):
            ElGamalCipher()
        self.assertLess(time.monotonic() - start, 2.0)


class FixedBaseTableTests(unittest.TestCase):
    """The precomputed-table exponentiation must match pow() exactly."""

    def test_table_pow_matches_pow(self):
        from Crypto.Random import random
        P, G, Q = elgamal_crypto.P, elgamal_crypto.G, elgamal_crypto.Q
        y = ElGamalCipher().y
        rows_g = elgamal_crypto.build_table(G, elgamal_crypto.G_WINDOW)
        rows_y = elgamal_crypto.build_table(y, elgamal_crypto.PEER_WINDOW)
        rng = random.StrongRandom()
        exponents = [0, 1, 2, 63, 64, 65, Q - 1, Q, P - 2] + [rng.randint(1, Q - 1) for _ in range(20)]
        for k in exponents:
            self.assertEqual(elgamal_crypto.table_pow(rows_g, k, elgamal_crypto.G_WINDOW), pow(G, k, P), k)
            self.assertEqual(elgamal_crypto.table_pow(rows_y, k, elgamal_crypto.PEER_WINDOW), pow(y, k, P), k)

    def test_out_of_range_exponent_rejected(self):
        rows = elgamal_crypto.build_table(elgamal_crypto.G, 8)
        with self.assertRaises(ValueError):
            elgamal_crypto.table_pow(rows, -1, 8)
        with self.assertRaises(ValueError):
            elgamal_crypto.table_pow(rows, 1 << (len(rows) * 8), 8)

    def test_table_and_plain_modes_interoperate(self):
        alice, bob = ElGamalCipher(), ElGamalCipher()
        original = elgamal_crypto.FIXED_BASE_TABLES
        try:
            for mode in (True, False):
                elgamal_crypto.FIXED_BASE_TABLES = mode
                blocks = alice.encrypt("interop ✓ " * 60, bob.public_key)
                elgamal_crypto.FIXED_BASE_TABLES = not mode
                self.assertEqual(bob.decrypt(blocks), "interop ✓ " * 60)
        finally:
            elgamal_crypto.FIXED_BASE_TABLES = original

    def test_peer_table_cache_is_bounded(self):
        for _ in range(elgamal_crypto.PEER_CACHE_SIZE + 3):
            elgamal_crypto.peer_pow(ElGamalCipher().y, 5)
        self.assertLessEqual(len(elgamal_crypto._peer_tables), elgamal_crypto.PEER_CACHE_SIZE)

    def test_tables_make_encryption_faster(self):
        import time
        cipher = ElGamalCipher()
        text = "s" * (elgamal_crypto.CHUNK_SIZE * 6)
        elgamal_crypto.warm_up(cipher.public_key)
        original = elgamal_crypto.FIXED_BASE_TABLES
        timings = {}
        try:
            for mode in (False, True):
                elgamal_crypto.FIXED_BASE_TABLES = mode
                best = float("inf")
                for _ in range(3):
                    start = time.perf_counter()
                    cipher.encrypt(text)
                    best = min(best, time.perf_counter() - start)
                timings[mode] = best
        finally:
            elgamal_crypto.FIXED_BASE_TABLES = original
        self.assertLess(timings[True], timings[False] / 1.5, timings)  # measured ~4x; 1.5x leaves room for noise


if __name__ == "__main__":
    unittest.main()
