import hashlib
import hmac
import json
import os
import shutil
import tempfile
import unittest

from .. import bitcoin, consolidate, keystore, mnemonic, sigschemes, slhdsa, wallet
from ..address import Address, AddressError, PublicKey, Script
from ..base_wizard import BaseWizard
from ..bitcoin import TYPE_ADDRESS, TYPE_PUBKEY
from ..commands import Commands, get_parser
from ..simple_config import SimpleConfig
from ..storage import WalletStorage
from ..transaction import Transaction, get_address_from_output_script
from ..util import InvalidPassword


# === Synthetic test schemes proving full generic extensibility ===

class _MockFixedScheme(sigschemes.SignatureScheme):
    """Lightweight HMAC-based fixed-size test scheme (order=2, type byte 0x09)."""
    name = "mock_hmac"
    display_name = "Mock HMAC Scheme"
    order = 2
    type_bytes = (0x09,)
    sigcheck_cost = 4
    fixed_sig_len = 32
    min_sig_body_len = 32
    default_pubkey_len = 33
    supports_public_derivation = False

    def pubkey_len_for_type_byte(self, type_byte):
        return 33 if type_byte == 0x09 else None

    def validate_pubkey(self, pubkey):
        return isinstance(pubkey, (bytes, bytearray)) and len(pubkey) == 33 and pubkey[0] == 0x09

    def keygen_from_seed(self, seed):
        priv = hashlib.sha256(b"MOCK-PRIV:" + bytes(seed)).digest()
        return priv, self.pubkey_from_privkey(priv)

    def pubkey_from_privkey(self, privkey, compressed=True):
        del compressed
        # Toy scheme for unit tests: pubkey embeds priv so verifier can check HMAC
        assert len(privkey) == 32
        return bytes((0x09,)) + bytes(privkey)

    def sign_digest(self, privkey, pubkey, digest32, *, sign_schnorr=False, ndata=None, deterministic=False):
        del pubkey, sign_schnorr, ndata, deterministic
        return hmac.digest(privkey, digest32, "sha256")

    def verify_digest(self, pubkey, sig_body, digest32, reason=None):
        if not self.validate_pubkey(pubkey) or len(sig_body) != 32:
            if isinstance(reason, list):
                reason.insert(0, "mock invalid size")
            return False
        expected = hmac.digest(bytes(pubkey[1:]), bytes(digest32), "sha256")
        return hmac.compare_digest(expected, bytes(sig_body))


class _MockVarKeyScheme(sigschemes.SignatureScheme):
    """Synthetic variable-length-pubkey & variable-length-sig scheme (order=3, type byte 0x0a)."""
    name = "mock_varkey"
    display_name = "Mock VarKey Scheme"
    order = 3
    type_bytes = (0x0A,)
    sigcheck_cost = 5
    fixed_sig_len = None
    min_sig_body_len = 32
    default_pubkey_len = 40
    supports_public_derivation = False

    def is_variable_pubkey(self):
        return True

    def pubkey_len_for_type_byte(self, type_byte):
        return None

    def validate_pubkey(self, pubkey):
        return (
            isinstance(pubkey, (bytes, bytearray))
            and 33 <= len(pubkey) <= 80
            and pubkey[0] == 0x0A
        )

    def keygen_from_seed(self, seed):
        priv = hashlib.sha256(b"MOCKVAR-PRIV:" + bytes(seed)).digest()
        return priv, self.pubkey_from_privkey(priv)

    def pubkey_from_privkey(self, privkey, compressed=True):
        del compressed
        tag = hashlib.sha256(b"MOCKVAR-TAG:" + bytes(privkey)).digest()[:7]
        return bytes((0x0A,)) + bytes(privkey) + tag  # 40 bytes

    def sign_digest(self, privkey, pubkey, digest32, *, sign_schnorr=False, ndata=None, deterministic=False):
        del pubkey, sign_schnorr, ndata, deterministic
        return hmac.digest(privkey, digest32, "sha256") + b"\x42\x43"  # 34 bytes

    def verify_digest(self, pubkey, sig_body, digest32, reason=None):
        if not self.validate_pubkey(pubkey) or len(sig_body) != 34 or not sig_body.endswith(b"\x42\x43"):
            return False
        expected = hmac.digest(bytes(pubkey[1:33]), bytes(digest32), "sha256")
        return hmac.compare_digest(expected, bytes(sig_body[:32]))


class _MockOversizedScheme(_MockFixedScheme):
    """Scheme whose minimum signature exceeds MAX_SCRIPT_ELEMENT_SIZE when paired."""
    name = "mock_oversized"
    display_name = "Mock Oversized Scheme"
    order = 99
    type_bytes = (0x0B,)
    fixed_sig_len = 9995
    min_sig_body_len = 9995

    def pubkey_len_for_type_byte(self, type_byte):
        return 33 if type_byte == 0x0B else None

    def validate_pubkey(self, pubkey):
        return isinstance(pubkey, (bytes, bytearray)) and len(pubkey) == 33 and pubkey[0] == 0x0B


class TestSigSchemesGrammar(unittest.TestCase):

    def setUp(self):
        self.secp_comp = bytes((0x02,)) + bytes([0x11]) * 32
        self.secp_uncomp = bytes((0x04,)) + bytes([0x11]) * 64
        self.slh_pk = bytes((0x08,)) + bytes([0x77]) * 32

    def test_framing_codec(self):
        for length in (1, 33, 64, 75, 76, 255, 256, 1000):
            payload = bytes([length & 0xFF]) * length
            framed = sigschemes.frame_component(payload)
            self.assertEqual(len(framed), sigschemes.framed_size(length))
            out, off = sigschemes.read_framed_component(framed, 0)
            self.assertEqual(out, payload)
            self.assertEqual(off, len(framed))

        # Forbidden framing cases
        with self.assertRaises(ValueError):
            sigschemes.frame_component(b"")
        # Non-minimal OP_PUSHDATA1 for 33-byte payload
        with self.assertRaises(ValueError):
            sigschemes.read_framed_component(b"\x4c\x21" + b"\xaa" * 33)
        # Non-minimal OP_PUSHDATA2 for 100-byte payload
        with self.assertRaises(ValueError):
            sigschemes.read_framed_component(b"\x4d\x64\x00" + b"\xaa" * 100)
        # OP_PUSHDATA4 forbidden
        with self.assertRaises(ValueError):
            sigschemes.read_framed_component(b"\x4e\x01\x00\x00\x00\xaa")
        # Empty / OP_0 forbidden
        with self.assertRaises(ValueError):
            sigschemes.read_framed_component(b"\x00")
        # Truncated payload
        with self.assertRaises(ValueError):
            sigschemes.read_framed_component(b"\x05abc")

    def test_parse_atomic_and_initial_policy(self):
        self.assertEqual(sigschemes.parse_atomic_pubkey(self.secp_comp).name, "secp256k1")
        self.assertEqual(sigschemes.parse_atomic_pubkey(self.secp_uncomp).name, "secp256k1")
        self.assertEqual(sigschemes.parse_atomic_pubkey(self.slh_pk).name, "slhdsa128s")

        # Wrong lengths & reserved/unassigned type bytes
        self.assertIsNone(sigschemes.parse_atomic_pubkey(b""))
        self.assertIsNone(sigschemes.parse_atomic_pubkey(self.slh_pk[:-1]))
        self.assertIsNone(sigschemes.parse_atomic_pubkey(self.slh_pk + b"\x00"))
        self.assertIsNone(sigschemes.parse_atomic_pubkey(b"\x05" + b"\x11" * 32))
        self.assertIsNone(sigschemes.parse_atomic_pubkey(b"\x06" + b"\x11" * 64))
        self.assertIsNone(sigschemes.parse_atomic_pubkey(b"\x07" + b"\x11" * 64))
        self.assertIsNone(sigschemes.parse_atomic_pubkey(b"\x09" + b"\x77" * 32))

        # Initial policy: atomic secp valid, standalone atomic SLH-DSA rejected
        self.assertTrue(sigschemes.is_valid_pubkey(self.secp_comp))
        self.assertTrue(sigschemes.is_valid_pubkey(self.secp_uncomp))
        self.assertFalse(sigschemes.is_valid_pubkey(self.slh_pk))
        self.assertTrue(sigschemes.is_valid_pubkey(self.slh_pk, enforce_initial_policy=False))

    def test_parse_compound_valid_and_malformed(self):
        cmp_bytes = sigschemes.make_compound_pubkey("secp256k1", self.secp_comp, "slhdsa128s", self.slh_pk)
        self.assertEqual(len(cmp_bytes), 66)
        self.assertTrue(sigschemes.is_valid_pubkey(cmp_bytes))
        parsed = sigschemes.parse_compound_pubkey(cmp_bytes)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.scheme_a.name, "secp256k1")
        self.assertEqual(parsed.scheme_b.name, "slhdsa128s")
        self.assertEqual(parsed.pubkey_a, self.secp_comp)
        self.assertEqual(parsed.pubkey_b, self.slh_pk)

        # Uncompressed secp256k1 + SLH-DSA (98 bytes)
        cmp_uncomp = sigschemes.make_compound_pubkey("secp256k1", self.secp_uncomp, "slhdsa128s", self.slh_pk)
        self.assertEqual(len(cmp_uncomp), 98)
        self.assertIsNotNone(sigschemes.parse_compound_pubkey(cmp_uncomp))

        # Malformed compounds rejected (mirroring BCHN sigschemes_tests.cpp)
        self.assertIsNone(sigschemes.parse_compound_pubkey(b""))
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.secp_comp))
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.slh_pk))
        self.assertIsNone(sigschemes.parse_compound_pubkey(cmp_bytes + b"\x00"))
        self.assertIsNone(sigschemes.parse_compound_pubkey(cmp_bytes + self.secp_comp))
        self.assertIsNone(sigschemes.parse_compound_pubkey(b"\x05" * 66))
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.secp_comp + b"\x09" + b"\x77" * 32))
        # Framed fixed-length key MUST be rejected
        self.assertIsNone(sigschemes.parse_compound_pubkey(b"\x21" + self.secp_comp + self.slh_pk))
        # Duplicate schemes & reversed order MUST be rejected
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.secp_comp + self.secp_comp))
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.secp_comp + self.secp_uncomp))
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.slh_pk + self.slh_pk))
        self.assertIsNone(sigschemes.parse_compound_pubkey(self.slh_pk + self.secp_comp))

        # Sigcheck cost & sizes
        self.assertEqual(sigschemes.sigcheck_cost(self.secp_comp), 1)
        self.assertEqual(sigschemes.sigcheck_cost(self.slh_pk), 1)  # disallowed atomic
        self.assertEqual(sigschemes.sigcheck_cost(cmp_bytes), 33)
        self.assertEqual(sigschemes.min_tx_sig_size(self.secp_comp), 9)
        self.assertEqual(sigschemes.min_tx_sig_size(cmp_bytes), 9 + 7856 + 1)
        self.assertIsNone(sigschemes.min_tx_sig_size(self.slh_pk))
        self.assertEqual(sigschemes.estimate_tx_sig_size_for_pubkey(cmp_bytes, sign_schnorr=True), 7922)
        self.assertEqual(sigschemes.estimate_tx_sig_size_for_pubkey(cmp_bytes, sign_schnorr=False), 7929)
        self.assertEqual(sigschemes.estimate_p2pkh_input_size_for_schemes("secp256k1", "slhdsa128s", sign_schnorr=True), 8035)

    def test_compound_sign_verify_and_semantics(self):
        priv_a, pub_a = sigschemes.SECP256K1.keygen_from_seed(b"secp-leg-seed")
        priv_b, pub_b = sigschemes.SLHDSA128S.keygen_from_seed(b"slh-leg-seed")
        cmp_pk = sigschemes.make_compound_pubkey("secp256k1", pub_a, "slhdsa128s", pub_b)
        digest = hashlib.sha256(b"test-compound-sighash").digest()

        # Schnorr + SLH-DSA
        sig_schnorr = sigschemes.sign_compound_digest(cmp_pk, priv_a, priv_b, digest, sign_schnorr=True, deterministic=True)
        self.assertEqual(len(sig_schnorr), 1 + 64 + 7856)
        self.assertTrue(sigschemes.verify_signature(cmp_pk, sig_schnorr, digest))
        self.assertTrue(sigschemes.is_schnorr_compound_sig(cmp_pk, sig_schnorr + b"\x41"))

        # ECDSA + SLH-DSA
        sig_ecdsa = sigschemes.sign_compound_digest(cmp_pk, priv_a, priv_b, digest, sign_schnorr=False, deterministic=True)
        self.assertTrue(sigschemes.verify_signature(cmp_pk, sig_ecdsa, digest))
        self.assertFalse(sigschemes.is_schnorr_compound_sig(cmp_pk, sig_ecdsa + b"\x41"))

        # AND semantics: corrupting leg A fails
        bad_a = bytearray(sig_schnorr)
        bad_a[10] ^= 0xFF
        self.assertFalse(sigschemes.verify_signature(cmp_pk, bytes(bad_a), digest))

        # AND semantics: corrupting leg B fails
        bad_b = bytearray(sig_schnorr)
        bad_b[-10] ^= 0xFF
        self.assertFalse(sigschemes.verify_signature(cmp_pk, bytes(bad_b), digest))

        # Trailing leftover byte fails SIG_COMPOUND
        self.assertFalse(sigschemes.verify_signature(cmp_pk, sig_schnorr + b"\x00", digest))
        # Empty leg fails
        with self.assertRaises(ValueError):
            sigschemes.make_compound_sig_body("secp256k1", b"", "slhdsa128s", b"\x00" * 7856)

    def test_register_custom_and_variable_length_schemes(self):
        mock_fixed = _MockFixedScheme()
        mock_var = _MockVarKeyScheme()
        mock_big = _MockOversizedScheme()
        sigschemes.register_scheme(mock_fixed)
        self.addCleanup(sigschemes.unregister_scheme, mock_fixed.name)
        sigschemes.register_scheme(mock_var)
        self.addCleanup(sigschemes.unregister_scheme, mock_var.name)
        sigschemes.register_scheme(mock_big)
        self.addCleanup(sigschemes.unregister_scheme, mock_big.name)

        # Oversized pair exceeds MAX_SCRIPT_ELEMENT_SIZE (9 + 9995 + 1 = 10005 > 10000)
        self.assertFalse(sigschemes.is_valid_hybrid_pair("secp256k1", "mock_oversized"))
        with self.assertRaises(ValueError):
            sigschemes.resolve_scheme_pair("secp256k1", "mock_oversized")

        # Variable-length key component MUST be framed in compound key
        priv_a, pub_a = sigschemes.SECP256K1.keygen_from_seed(b"secp-var")
        priv_v, pub_v = mock_var.keygen_from_seed(b"var-leg")
        cmp_var = sigschemes.make_compound_pubkey("secp256k1", pub_a, "mock_varkey", pub_v)
        # 33B bare secp + 1B framing + 40B varkey = 74 bytes
        self.assertEqual(len(cmp_var), 74)
        self.assertEqual(cmp_var[33], 40)  # framed with 0x28 in 0x21..0x4d
        parsed = sigschemes.parse_compound_pubkey(cmp_var)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.pubkey_a, pub_a)
        self.assertEqual(parsed.pubkey_b, pub_v)
        # Bare (unframed) variable-length key MUST be rejected
        self.assertIsNone(sigschemes.parse_compound_pubkey(pub_a + pub_v))

        # End-to-end sign/verify with variable-length key & sig scheme
        digest = hashlib.sha256(b"varkey-digest").digest()
        sig = sigschemes.sign_compound_digest(cmp_var, priv_a, priv_v, digest, sign_schnorr=True)
        self.assertTrue(sigschemes.verify_signature(cmp_var, sig, digest))

        # Forbidden type byte in 0x21..0x4d rejected at registration
        class _BadRangeScheme(_MockFixedScheme):
            name = "bad_range"
            order = 100
            type_bytes = (0x21,)

        with self.assertRaises(ValueError):
            sigschemes.register_scheme(_BadRangeScheme())


class TestGenericHybridWallet(unittest.TestCase):
    """End-to-end tests of generic Hybrid_KeyStore & Hybrid_Wallet using both
    a lightweight mock scheme (fast) and real secp256k1 + SLH-DSA-SHA2-128s."""

    def setUp(self):
        self.user_dir = tempfile.mkdtemp()
        self.config = SimpleConfig({"electron_cash_path": self.user_dir})
        self.seed = "treat dwarf wealth gasp brass outside high rent blood crowd make initial"
        self.seed2 = "head frost nest keep flavor winner pretty mimic truly sense snack laugh"

    def tearDown(self):
        shutil.rmtree(self.user_dir)

    def _wallet_path(self, name="hybrid_wallet"):
        return os.path.join(self.user_dir, name)

    def _fund_utxo(self, w, addr, amount=500_000, txid="aa" * 32, n=0):
        """Inject a mock confirmed UTXO into wallet `w` at `addr`."""
        w._history[addr] = [(txid, 100)]
        w.txo[txid] = {addr: [(n, amount, False)]}
        w.storage.put("stored_height", 200)
        return {
            "address": addr,
            "prevout_hash": txid,
            "prevout_n": n,
            "value": amount,
            "height": 100,
            "coinbase": False,
            "is_frozen_coin": False,
            "slp_token": None,
            "token_data": None,
        }

    def test_generic_third_scheme_wallet_full_lifecycle(self):
        """Registering a brand-new scheme enables a full Hybrid_Wallet with zero
        changes to wallet/keystore/transaction code."""
        mock = _MockFixedScheme()
        sigschemes.register_scheme(mock)
        self.addCleanup(sigschemes.unregister_scheme, mock.name)

        pairs = [(a.name, b.name) for a, b in sigschemes.list_hybrid_pairs()]
        self.assertIn(("secp256k1", "mock_hmac"), pairs)

        path = self._wallet_path("mock_hybrid")
        res = wallet.create_new_hybrid_wallet(
            path=path, config=self.config, schemes=("secp256k1", "mock_hmac"),
            password="pw1", encrypt_file=True, gap_limit=3,
        )
        w = res["wallet"]
        self.assertIsInstance(w, wallet.Hybrid_Wallet)
        self.assertEqual(w.scheme_names, ("secp256k1", "mock_hmac"))
        self.assertEqual(len(w.get_receiving_addresses()), 3)

        # Reload encrypted wallet from disk
        storage2 = WalletStorage(path)
        self.assertTrue(storage2.is_encrypted())
        storage2.decrypt("pw1")
        w2 = wallet.Wallet(storage2)
        self.assertIsInstance(w2, wallet.Hybrid_Wallet)
        self.assertEqual(w2.get_receiving_addresses(), w.get_receiving_addresses())

        # Create, sign, serialize, deserialize, and verify a spend
        addr0 = w2.get_receiving_addresses()[0]
        dest = w2.get_receiving_addresses()[1]
        utxo = self._fund_utxo(w2, addr0, amount=100_000)
        tx = w2.make_unsigned_transaction([utxo], [(TYPE_ADDRESS, dest, 50_000)], self.config, sign_schnorr=True)
        est_size = tx.estimated_size()
        w2.sign_transaction(tx, "pw1")
        self.assertTrue(tx.is_complete())
        self.assertEqual(len(tx.serialize_bytes()), est_size)

        # Stateless deserialization recovers exact address & compound pubkey
        tx_rt = Transaction(tx.serialize())
        tx_rt.deserialize()
        self.assertTrue(tx_rt.is_complete())
        self.assertEqual(tx_rt.inputs()[0]["address"], addr0)
        self.assertEqual(tx_rt.inputs()[0]["pubkeys"][0], w2.get_public_key(addr0))
        self.assertTrue(tx_rt.is_schnorr_signed(0))

    def test_slhdsa_hybrid_wallet_create_restore_encrypt_spend(self):
        """Full lifecycle for secp256k1 + SLH-DSA-SHA2-128s hybrid wallet."""
        path1 = self._wallet_path("slh_orig")
        res = wallet.restore_hybrid_wallet_from_text(
            self.seed, path=path1, config=self.config,
            schemes=("secp256k1", "slhdsa128s"),
            passphrase="pq-ext", password="secret", encrypt_file=True, gap_limit=2,
        )
        w = res["wallet"]
        self.assertIsInstance(w, wallet.Hybrid_Wallet)
        self.assertEqual(w.scheme_names, ("secp256k1", "slhdsa128s"))
        self.assertEqual(w.txin_type, "p2pkh")
        self.assertTrue(w.has_seed())
        self.assertEqual(w.get_seed("secret"), self.seed)
        self.assertEqual(w.keystore.get_passphrase("secret"), "pq-ext")
        self.assertEqual(len(w.get_receiving_addresses()), 2)

        # PQ-aware dust threshold reflects ~8 KB hybrid input size
        self.assertGreater(w.dust_threshold(), 20_000)
        self.assertEqual(w.estimated_input_size(sign_schnorr=True), 8035)

        # Compound pubkey is 66 bytes (33B compressed secp256k1 || 0x08 || 32B SLH-DSA)
        addr0 = w.get_receiving_addresses()[0]
        pk0_hex = w.get_public_key(addr0)
        pk0 = bytes.fromhex(pk0_hex)
        self.assertEqual(len(pk0), 66)
        self.assertIn(pk0[0], (0x02, 0x03))
        self.assertEqual(pk0[33], 0x08)
        self.assertEqual(Address.from_pubkey(pk0), addr0)

        # Restoring from same seed + passphrase yields identical addresses & pubkeys
        path2 = self._wallet_path("slh_restored")
        w_restored = wallet.restore_hybrid_wallet_from_text(
            self.seed, path=path2, config=self.config,
            schemes="secp256k1+slhdsa128s",
            passphrase="pq-ext", password=None, encrypt_file=False, gap_limit=2,
        )["wallet"]
        self.assertEqual(w_restored.get_receiving_addresses(), w.get_receiving_addresses())
        self.assertEqual(w_restored.get_change_addresses(), w.get_change_addresses())
        self.assertEqual(w_restored.get_public_key(addr0), pk0_hex)

        # Reload encrypted wallet from disk & test password checks/changes
        st_reload = WalletStorage(path1)
        self.assertTrue(st_reload.is_encrypted())
        st_reload.decrypt("secret")
        w_reload = wallet.Wallet(st_reload)
        self.assertIsInstance(w_reload, wallet.Hybrid_Wallet)
        self.assertEqual(w_reload.get_public_key(addr0), pk0_hex)  # instant cache hit without password!
        with self.assertRaises(InvalidPassword):
            w_reload.check_password("wrong")
        w_reload.update_password("secret", "newpass", encrypt=True)
        w_reload.check_password("newpass")

        # Locked wallet cannot derive uncached index without password, but succeeds with password
        with self.assertRaises(keystore.SchemeDerivationNeedsPassword):
            w_reload.keystore.derive_pubkey(0, 99)
        pk_extra = w_reload.keystore.derive_pubkey(0, 99, password="newpass")
        self.assertEqual(len(bytes.fromhex(pk_extra)), 66)

        # Build & sign a Schnorr + SLH-DSA transaction
        dest = w_reload.get_receiving_addresses()[1]
        utxo = self._fund_utxo(w_reload, addr0, amount=1_000_000)
        tx = w_reload.make_unsigned_transaction(
            [utxo], [(TYPE_ADDRESS, dest, 500_000)], self.config, sign_schnorr=True
        )
        est_size = tx.estimated_size()
        self.assertFalse(tx.is_complete())
        self.assertTrue(w_reload.can_sign(tx))
        # Unsigned tx round-trip serialization (for offline signing!)
        unsigned_hex = tx.serialize()
        tx_offline = Transaction(unsigned_hex, sign_schnorr=True)
        tx_offline.deserialize()
        self.assertFalse(tx_offline.is_complete())
        self.assertEqual(tx_offline.inputs()[0]["value"], 1_000_000)
        self.assertEqual(tx_offline.inputs()[0]["address"], addr0)

        w_reload.sign_transaction(tx_offline, "newpass")
        self.assertTrue(tx_offline.is_complete())
        raw_signed = tx_offline.serialize()
        # Exact size prediction to the single byte!
        self.assertEqual(len(bytes.fromhex(raw_signed)), est_size)
        self.assertTrue(tx_offline.is_schnorr_signed(0))

        # Verify compound signature & scriptSig structure
        tx_parsed = Transaction(raw_signed)
        tx_parsed.deserialize()
        self.assertTrue(tx_parsed.is_complete())
        sig_hex = tx_parsed.inputs()[0]["signatures"][0]
        sig_bytes = bytes.fromhex(sig_hex)
        self.assertEqual(len(sig_bytes), 7922)  # 1 + 64 + 7856 + 1
        self.assertEqual(sig_bytes[-1], 0x41)
        tx_parsed.inputs()[0]["value"] = 1_000_000
        pre_hash = bitcoin.Hash(tx_parsed.serialize_preimage_bytes(0, 0x41))
        self.assertTrue(Transaction.verify_signature(pk0, sig_bytes[:-1], pre_hash))

        # Also test ECDSA + SLH-DSA signing
        tx_ecdsa = w_reload.make_unsigned_transaction(
            [utxo], [(TYPE_ADDRESS, dest, 500_000)], self.config, sign_schnorr=False
        )
        w_reload.sign_transaction(tx_ecdsa, "newpass")
        self.assertTrue(tx_ecdsa.is_complete())
        self.assertFalse(tx_ecdsa.is_schnorr_signed(0))
        sig_e = bytes.fromhex(tx_ecdsa.inputs()[0]["signatures"][0])
        pre_hash_e = bitcoin.Hash(tx_ecdsa.serialize_preimage_bytes(0, 0x41))
        self.assertTrue(Transaction.verify_signature(pk0, sig_e[:-1], pre_hash_e))

        # Message signing & verification (compound envelope)
        msg = b"Hybrid PQ message proof"
        msg_sig = w_reload.sign_message(addr0, msg, "newpass")
        self.assertTrue(bitcoin.verify_message(addr0, msg_sig, msg))
        self.assertFalse(bitcoin.verify_message(addr0, msg_sig, b"tampered"))
        self.assertFalse(bitcoin.verify_message(dest, msg_sig, msg))

        # ECIES message encryption / decryption via compound pubkey and 33-byte secp256k1 leg
        secp_pk0_hex = pk0[:33].hex()
        ct_compound = bitcoin.encrypt_message(b"secret hybrid note", pk0_hex)
        self.assertEqual(w_reload.decrypt_message(pk0_hex, ct_compound, "newpass"), b"secret hybrid note")
        self.assertEqual(w_reload.decrypt_message(secp_pk0_hex, ct_compound, "newpass"), b"secret hybrid note")
        ct_secp = bitcoin.encrypt_message(b"secret secp note", secp_pk0_hex)
        self.assertEqual(w_reload.decrypt_message(pk0_hex, ct_secp, "newpass"), b"secret secp note")
        with self.assertRaises(Exception):
            bitcoin.encrypt_message(b"bad", "08" + "11" * 32)  # standalone SLH-DSA cannot do ECIES
        with self.assertRaises(Exception):
            bitcoin.encrypt_message(b"bad", "deadbeef")

        # OP_CHECKDATASIG signing & verification
        ds_msg = b"oracle-price-feed-v1"
        ds_sig = w_reload.sign_data(addr0, ds_msg, "newpass", sign_schnorr=True, deterministic=True)
        self.assertEqual(len(ds_sig), 1 + 64 + 7856)  # no trailing hashtype byte
        self.assertTrue(sigschemes.verify_datasig(pk0, ds_sig, ds_msg))
        self.assertFalse(sigschemes.verify_datasig(pk0, ds_sig, b"wrong"))

        # Export & deserialize hybrid private key and sign standalone tx
        exported = w_reload.export_private_key(addr0, "newpass")
        exported_dict = json.loads(exported)
        self.assertEqual(exported_dict["type"], "hybrid")
        self.assertEqual(exported_dict["schemes"], ["secp256k1", "slhdsa128s"])
        slh_key_str = exported_dict["keys"]["slhdsa128s"]
        self.assertNotIn(":", slh_key_str)
        self.assertEqual(len(bytes.fromhex(slh_key_str)), slhdsa.SECKEY_SIZE)
        signer = keystore.deserialize_hybrid_privkey(exported)
        self.assertEqual(signer.pubkey_hex, pk0_hex)
        # Prefixed form should be rejected
        bad_export = dict(exported_dict, keys=dict(exported_dict["keys"], slhdsa128s=f"slhdsa128s:{slh_key_str}"))
        with self.assertRaises(ValueError):
            keystore.deserialize_hybrid_privkey(json.dumps(bad_export))
        tx_ext = Transaction(unsigned_hex, sign_schnorr=True)
        tx_ext.sign({signer.pubkey_hex: signer})
        self.assertTrue(tx_ext.is_complete())

    def test_two_independent_keys_and_watching_only(self):
        """Compose a Hybrid_Wallet from two separate seeds (independent keys),
        create a watching-only mirror, build unsigned tx on watch-only, sign offline."""
        ks_a = keystore.from_seed(self.seed, "", seed_type="bip39")
        ks_b = keystore.scheme_from_seed("slhdsa128s", self.seed2, "", seed_type="bip39")

        st = WalletStorage(self._wallet_path("two_keys"))
        w = wallet.Hybrid_Wallet.from_keystores(st, ks_a, ks_b, gap_limit=2)
        self.assertTrue(w.has_seed())  # component keystores hold seeds for backup/inspection
        self.assertFalse(w.keystore.has_single_seed())  # two separate seeds, not one shared root seed
        self.assertFalse(w.is_watching_only())
        self.assertEqual(w.scheme_names, ("secp256k1", "slhdsa128s"))

        seeds = w.get_seeds(None)
        self.assertEqual(len(seeds), 2)
        self.assertEqual([s["scheme"] for s in seeds], ["secp256k1", "slhdsa128s"])
        self.assertEqual([s["seed"] for s in seeds], [self.seed, self.seed2])
        self.assertTrue(all(not s["is_shared"] for s in seeds))
        self.assertIn(self.seed, w.get_seed(None))
        self.assertIn(self.seed2, w.get_seed(None))

        # Password encryption and rotation preserves both component seeds without creating a fake top-level seed
        w.update_password(None, "twopw", encrypt=False)
        w.check_password("twopw")
        with self.assertRaises(InvalidPassword):
            w.check_password("wrong")
        self.assertFalse(w.keystore.has_single_seed())
        self.assertEqual([s["seed"] for s in w.get_seeds("twopw")], [self.seed, self.seed2])
        w.update_password("twopw", None, encrypt=False)

        # Different from single-seed wallet derived from self.seed alone
        w_single = wallet.restore_hybrid_wallet_from_text(
            self.seed, path=self._wallet_path("single_key"), config=self.config,
            encrypt_file=False, gap_limit=2,
        )["wallet"]
        self.assertTrue(w_single.has_seed())
        self.assertTrue(w_single.keystore.has_single_seed())
        single_seeds = w_single.get_seeds(None)
        self.assertEqual(len(single_seeds), 1)
        self.assertTrue(single_seeds[0]["is_shared"])
        self.assertEqual(single_seeds[0]["seed"], self.seed)
        self.assertNotEqual(w.get_receiving_addresses()[0], w_single.get_receiving_addresses()[0])

        # Watch-only mirror keeps pre-derived addresses & cached pubkeys, drops secrets and seeds
        wo_st = WalletStorage(self._wallet_path("wo_hybrid"))
        wo = w.to_watching_only(wo_st)
        self.assertTrue(wo.is_watching_only())
        self.assertFalse(wo.has_seed())
        self.assertEqual(wo.get_seeds(None), [])
        self.assertEqual(wo.get_receiving_addresses(), w.get_receiving_addresses())

        # Build unsigned tx on watch-only wallet, sign on offline spending wallet
        addr0 = wo.get_receiving_addresses()[0]
        dest = wo.get_receiving_addresses()[1]
        utxo = self._fund_utxo(wo, addr0, amount=800_000)
        tx_unsigned = wo.make_unsigned_transaction([utxo], [(TYPE_ADDRESS, dest, 300_000)], self.config, sign_schnorr=True)
        self.assertFalse(wo.can_sign(tx_unsigned))
        unsigned_hex = tx_unsigned.serialize()

        tx_to_sign = Transaction(unsigned_hex, sign_schnorr=True)
        self.assertTrue(w.can_sign(tx_to_sign))
        w.sign_transaction(tx_to_sign, None)
        self.assertTrue(tx_to_sign.is_complete())

        # Also test 'fd' script-placeholder input signing via wallet_advice
        fd_in = {
            "type": "p2pkh",
            "address": addr0,
            "prevout_hash": "bb" * 32,
            "prevout_n": 0,
            "value": 800_000,
            "x_pubkeys": ["fd" + addr0.to_script_hex()],
            "signatures": [None],
            "num_sig": 1,
        }
        tx_fd = Transaction.from_io([fd_in], [(TYPE_ADDRESS, dest, 700_000)], sign_schnorr=True)
        self.assertTrue(w.can_sign(tx_fd))
        w.sign_transaction(tx_fd, None)
        self.assertTrue(tx_fd.is_complete())
        self.assertEqual(tx_fd.inputs()[0]["pubkeys"][0], w.get_public_key(addr0))

    def test_bare_hybrid_p2pk_and_consolidation_cap(self):
        """Bare hybrid P2PK output script classification and 12-input consolidation cap."""
        mock_pk = bytes((0x02,)) + b"\x22" * 32 + bytes((0x08,)) + b"\x33" * 32
        p2pk_script = Script.P2PK_script(mock_pk)
        out_type, out_obj = get_address_from_output_script(p2pk_script)
        self.assertEqual(out_type, TYPE_PUBKEY)
        self.assertIsInstance(out_obj, PublicKey)
        self.assertTrue(out_obj.is_compound())
        self.assertEqual(out_obj.pubkey, mock_pk)

        # Standalone 0x08 P2PK is NOT valid under initial policy -> falls through to TYPE_SCRIPT
        bad_script = Script.P2PK_script(bytes((0x08,)) + b"\x33" * 32)
        self.assertNotEqual(get_address_from_output_script(bad_script)[0], TYPE_PUBKEY)

        # Consolidation caps SLH-DSA hybrid inputs at 12 per standard 100 KB tx
        w = wallet.restore_hybrid_wallet_from_text(
            self.seed, path=self._wallet_path("consolidate_w"), config=self.config,
            encrypt_file=False, gap_limit=1,
        )["wallet"]
        addr = w.get_receiving_addresses()[0]
        w._history[addr] = []
        for i in range(15):
            txid = f"{i:064x}"
            w._history[addr].append((txid, 100))
            w.txo[txid] = {addr: [(0, 50_000, False)]}
        w.storage.put("stored_height", 200)
        consolidator = consolidate.AddressConsolidator(address=addr, wallet_instance=w, output_address=addr)
        txs = consolidator.get_unsigned_transactions()
        self.assertEqual(len(txs), 2)
        self.assertEqual(len(txs[0].inputs()), 12)
        self.assertEqual(len(txs[1].inputs()), 3)
        self.assertLess(txs[0].estimated_size(), consolidate.MAX_STANDARD_TX_SIZE)

    def test_cli_commands_and_parser(self):
        """CLI parser, create/restore hybrid, getpubkeys, signmessage/verifymessage, signtransaction."""
        parser = get_parser()
        ns = parser.parse_args(["create", "--wallet_type", "hybrid", "--schemes", "secp256k1+slhdsa128s"])
        self.assertEqual(ns.wallet_type, "hybrid")
        self.assertEqual(ns.schemes, "secp256k1+slhdsa128s")

        mock = _MockFixedScheme()
        sigschemes.register_scheme(mock)
        self.addCleanup(sigschemes.unregister_scheme, mock.name)

        path = self._wallet_path("cli_hybrid")
        cmds = Commands(self.config, None, None)
        created = cmds.create(
            password="clipw", encrypt_file=True, wallet_path=path,
            wallet_type="hybrid", schemes="secp256k1+mock_hmac",
        )
        self.assertEqual(created["schemes"], ["secp256k1", "mock_hmac"])

        st = WalletStorage(path)
        st.decrypt("clipw")
        w = wallet.Wallet(st)
        cmds_w = Commands(self.config, w, None)
        addr = w.get_receiving_addresses()[0]
        addr_str = addr.to_ui_string()
        self.assertEqual(cmds_w.getpubkeys(addr_str), [w.get_public_key(addr)])

        # signmessage / verifymessage via CLI
        sig_b64 = cmds_w.signmessage(addr_str, "hello hybrid", password="clipw")
        self.assertTrue(cmds_w.verifymessage(addr_str, sig_b64, "hello hybrid"))
        self.assertFalse(cmds_w.verifymessage(addr_str, sig_b64, "wrong msg"))

        # encrypt / decrypt via CLI using compound pubkey
        pk_cli = w.get_public_key(addr)
        enc_cli = cmds_w.encrypt(pk_cli, "cli secret")
        self.assertEqual(cmds_w.decrypt(pk_cli, enc_cli, password="clipw"), "cli secret")

        # signtransaction with exported hybrid privkey JSON
        exported = cmds_w.getprivatekeys(addr_str, password="clipw")
        dest = w.get_receiving_addresses()[1]
        utxo = self._fund_utxo(w, addr, amount=100_000)
        tx = w.make_unsigned_transaction([utxo], [(TYPE_ADDRESS, dest, 50_000)], self.config, sign_schnorr=True)
        signed = cmds_w.signtransaction(tx.serialize(), privkey=exported, schnorr=True)
        self.assertTrue(signed["complete"])

    def test_base_wizard_hybrid_flows(self):
        """Programmatically exercise BaseWizard single-seed and two-seed hybrid flows."""
        mock = _MockFixedScheme()
        sigschemes.register_scheme(mock)
        self.addCleanup(sigschemes.unregister_scheme, mock.name)

        class _ScriptedWizard(BaseWizard):
            def __init__(self, cfg, st, responses):
                super().__init__(cfg, st)
                self._responses = list(responses)
                self.terminated = False

            def _next(self):
                return self._responses.pop(0)

            def choice_dialog(self, title, message, choices, run_next, **kwargs):
                val = self._next()
                valid = [c[0] for c in choices]
                assert val in valid, f"{val!r} not in {valid!r}"
                # Match Qt @wizard_dialog tuple-unpacking behavior
                if type(val) is tuple:
                    run_next(*val)
                else:
                    run_next(val)

            def restore_seed_dialog(self, run_next, test):
                seed, is_bip39, is_ext = self._next()
                assert test(seed)
                run_next(seed, is_bip39, is_ext)

            def derivation_path_dialog(self, run_next, title, message, default, test, **kwargs):
                run_next(default)

            def request_password(self, run_next):
                pw, enc = self._next()
                run_next(pw, enc)

            def waiting_dialog(self, task, msg):
                task()

            def terminate(self):
                self.terminated = True

        # 1. Single-seed encrypted hybrid wallet via wizard
        st1 = WalletStorage(self._wallet_path("wiz_single"))
        st1.put("gap_limit", 2)
        wiz1 = _ScriptedWizard(self.config, st1, [
            "hybrid",
            "secp256k1+mock_hmac",
            "restore_from_seed",
            (self.seed, True, False),
            ("wizpw", True),
        ])
        wiz1.new()
        self.assertTrue(wiz1.terminated)
        self.assertIsInstance(wiz1.wallet, wallet.Hybrid_Wallet)
        self.assertEqual(len(wiz1.wallet.get_receiving_addresses()), 2)
        self.assertIsNone(wiz1._hybrid_init_password)
        wiz1.wallet.check_password("wizpw")

        # 2. Two-separate-seeds hybrid wallet via wizard
        st2 = WalletStorage(self._wallet_path("wiz_two"))
        st2.put("gap_limit", 2)
        wiz2 = _ScriptedWizard(self.config, st2, [
            "hybrid",
            "secp256k1+mock_hmac",
            "start_hybrid_two_seeds",
            "restore_from_seed",
            (self.seed, True, False),
            "restore_from_seed",
            (self.seed2, True, False),
            ("wizpw2", True),
        ])
        wiz2.new()
        self.assertTrue(wiz2.terminated)
        self.assertIsInstance(wiz2.wallet, wallet.Hybrid_Wallet)
        self.assertTrue(wiz2.wallet.has_seed())
        self.assertFalse(wiz2.wallet.keystore.has_single_seed())
        wiz2_seeds = wiz2.wallet.get_seeds("wizpw2")
        self.assertEqual(len(wiz2_seeds), 2)
        self.assertEqual([s["seed"] for s in wiz2_seeds], [self.seed, self.seed2])
        self.assertNotEqual(
            wiz2.wallet.get_receiving_addresses()[0],
            wiz1.wallet.get_receiving_addresses()[0],
        )
        wiz2.wallet.check_password("wizpw2")
