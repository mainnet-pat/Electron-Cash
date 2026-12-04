import hashlib
import unittest

from .. import slhdsa


class TestSlhDsa128s(unittest.TestCase):

    def test_constants(self):
        self.assertEqual(slhdsa.N, 16)
        self.assertEqual(slhdsa.PUBKEY_SIZE, 32)
        self.assertEqual(slhdsa.PREFIXED_PUBKEY_SIZE, 33)
        self.assertEqual(slhdsa.SIG_SIZE, 7856)
        self.assertEqual(slhdsa.SECKEY_SIZE, 64)
        self.assertEqual(slhdsa.SEED_SIZE, 48)
        self.assertEqual(slhdsa.TYPE_BYTE, 0x08)
        self.assertEqual(slhdsa.SIGCHECK_COST, 32)

    def test_nist_acvp_fips205_vectors(self):
        """Official NIST ACVP v1.1.0.40 FIPS 205 SLH-DSA-SHA2-128s known-answer
        vectors (matching BCHN src/test/slhdsa_tests.cpp)."""
        # 1. SLH-DSA-keyGen-FIPS205 tcId=1
        seed = bytes.fromhex(
            "173D04C938C1C36BF289C3C022D04B14"
            "63AE23C41AA546DA589774AC20B745C4"
            "0D794777914C99766827F0F09CA972BE"
        )
        expected_sk = bytes.fromhex(
            "173D04C938C1C36BF289C3C022D04B1463AE23C41AA546DA589774AC20B745C4"
            "0D794777914C99766827F0F09CA972BE0162C10219D422ADBA1359E6AA65299C"
        )
        expected_pk = bytes.fromhex(
            "0D794777914C99766827F0F09CA972BE0162C10219D422ADBA1359E6AA65299C"
        )
        sk, pk = slhdsa.keygen_seeded(seed)
        self.assertEqual(sk, expected_sk)
        self.assertEqual(pk, expected_pk)
        self.assertEqual(slhdsa.pubkey_from_seckey(sk), expected_pk)

        # 2. SLH-DSA-sigGen-FIPS205 tcId=475 (external pure, hedged, 54-byte ctx)
        sk2 = bytes.fromhex(
            "A1CEF86250F022E5B54A0EF13BE1352DDBA6DF5FC3EED3E094D2EB98CAE13AC2"
            "1F4BA5233F593980B95384F745C672C884825C9037C5C99047186CDB92CAD8BA"
        )
        pk2 = sk2[32:]
        msg2 = bytes.fromhex("8F")
        ctx2 = bytes.fromhex(
            "67DFC73575C6906087C7C328B1E3BA08C1EDC03B4C75FD05CA9B909A4AB3CE95"
            "131B639A973CDBC22375AFF89EC1DEE447ACC0F56D78"
        )
        addrnd2 = bytes.fromhex("01E82939FB98F64354AD620D27D76574")
        sig2 = slhdsa.sign_message(sk2, msg2, ctx2, addrnd2)
        self.assertEqual(len(sig2), slhdsa.SIG_SIZE)
        self.assertEqual(
            hashlib.sha256(sig2).hexdigest(),
            "496c14417e055ee9dea075af8db1301d194134958aa44641ba0ad3efec6455b0",
        )
        self.assertTrue(slhdsa.verify_message(pk2, sig2, msg2, ctx2))
        self.assertFalse(slhdsa.verify_message(pk2, sig2, msg2, b""))
        self.assertFalse(slhdsa.verify_message(pk2, sig2, bytes.fromhex("8E"), ctx2))

        # 3. SLH-DSA-sigGen-FIPS205 tcId=161 (external pure, deterministic, 255-byte ctx)
        sk3 = bytes.fromhex(
            "9AE2F36B1EB8295ACDAA5589D996788F06977D16AC51524D770152E02DE29C8A"
            "DB30F66D17E197683997000BC98342AF9B0862379CA9F32EDB1A2EF3A9262207"
        )
        pk3 = sk3[32:]
        msg3 = bytes.fromhex("20")
        ctx3 = bytes.fromhex(
            "0610D63CCA608F79C617F1C311FB4CF35D63982536A41B2C305A21D56641AD21"
            "3B9B0253E8518F46642033680F25F91D936C184F78F6170864BE8E59A6F399FA"
            "7F01E80B19DF5F76B3111C4EAC7FEBBEB4C7C9FF3B2C2324A61B3348C8425781"
            "6EE0E8FBE3AEE55C6C547C9B1ABE239707569CFD7408DA68FDCCB9FE3BCBCA2F"
            "AC370CCF17F31551C53E07169520F0601A6E14937204B87BB0FFEFF8FFAB9A73"
            "6A12BC0B1E3D051CE90F022D848A68ECC5B8AAD63F354269422B0D1D0FFE60C8"
            "6B8BA0FD0DB518C44454C8B46DFAA7BD1DFEF75F7305FF0B10CAC037024A70B1"
            "C470282B4885EBBD181EDB3F4052330362106780B0243893B7E983F97230E3"
        )
        self.assertEqual(len(ctx3), 255)
        sig3 = slhdsa.sign_message(sk3, msg3, ctx3, None)
        self.assertEqual(len(sig3), slhdsa.SIG_SIZE)
        self.assertEqual(
            hashlib.sha256(sig3).hexdigest(),
            "8ceee1f1b9feeb53f65e63a54c2ef252bfa4307df171ecdc2367923ef63d5223",
        )
        self.assertTrue(slhdsa.verify_message(pk3, sig3, msg3, ctx3))

    def test_seed_kdf_and_rejection(self):
        # Empty seed must fail
        with self.assertRaises(ValueError):
            slhdsa.derive_seed48(b"")
        with self.assertRaises(ValueError):
            slhdsa.keygen_seeded(b"")

        # Exact 48-byte seed is passed verbatim
        seed48 = bytes([0x5C]) * 48
        self.assertEqual(slhdsa.derive_seed48(seed48), seed48)

        # Shorter 32-byte seed is KDF-expanded so PK.seed is never zero-padded
        short_seed = bytes([0x42]) * 32
        expanded = slhdsa.derive_seed48(short_seed)
        self.assertEqual(len(expanded), 48)
        self.assertTrue(any(b != 0 for b in expanded[32:]))

        sk1, pk1 = slhdsa.keygen_seeded(short_seed)
        sk2, pk2 = slhdsa.keygen_seeded(short_seed)
        self.assertEqual(sk1, sk2)
        self.assertEqual(pk1, pk2)
        self.assertEqual(pk1[:16], expanded[32:])

    def test_sign_verify_roundtrip_and_tamper_rejection(self):
        sk, pk = slhdsa.keygen_seeded(b"electron-cash-slhdsa-test")
        digest = hashlib.sha256(b"bch-sighash-test").digest()

        # Deterministic signing is reproducible
        det1 = slhdsa.sign(sk, digest, deterministic=True)
        det2 = slhdsa.sign(sk, digest, deterministic=True)
        self.assertEqual(det1, det2)
        self.assertTrue(slhdsa.verify(pk, det1, digest))

        # Hedged signing also verifies
        hedged = slhdsa.sign(sk, digest, deterministic=False)
        self.assertEqual(len(hedged), slhdsa.SIG_SIZE)
        self.assertTrue(slhdsa.verify(pk, hedged, digest))

        # Wrong digest fails
        other_digest = bytes([digest[0] ^ 0x01]) + digest[1:]
        self.assertFalse(slhdsa.verify(pk, det1, other_digest))

        # Bit flips in sig or pubkey fail
        for pos in (0, len(det1) // 2, len(det1) - 1):
            bad_sig = bytearray(det1)
            bad_sig[pos] ^= 0x01
            self.assertFalse(slhdsa.verify(pk, bytes(bad_sig), digest))
        for pos in (0, len(pk) // 2, len(pk) - 1):
            bad_pk = bytearray(pk)
            bad_pk[pos] ^= 0x01
            self.assertFalse(slhdsa.verify(bytes(bad_pk), det1, digest))

        # Malformed sizes / prefixed pubkey / all-zero / all-0xff / >255B ctx rejected
        self.assertFalse(slhdsa.verify(pk, det1[:-1], digest))
        self.assertFalse(slhdsa.verify(pk, det1 + b"\x00", digest))
        self.assertFalse(slhdsa.verify(bytes([slhdsa.TYPE_BYTE]) + pk, det1, digest))
        self.assertFalse(slhdsa.verify(b"", det1, digest))
        self.assertFalse(slhdsa.verify(pk, b"", digest))
        self.assertFalse(slhdsa.verify(pk, b"\x00" * slhdsa.SIG_SIZE, digest))
        self.assertFalse(slhdsa.verify(pk, b"\xff" * slhdsa.SIG_SIZE, digest))
        self.assertFalse(slhdsa.verify_message(pk, det1, digest, b"\x01" * 256))
        with self.assertRaises(ValueError):
            slhdsa.sign(sk[:-1], digest)
        with self.assertRaises(ValueError):
            slhdsa.sign(sk, digest, addrnd=b"\xaa" * 15)
        with self.assertRaises(ValueError):
            slhdsa.sign(sk, b"short")
