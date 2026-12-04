#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# -*- mode: python3 -*-
#
# Electron Cash - lightweight Bitcoin Cash client
# Copyright (C) 2026 The Electron Cash Developers
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""
Generic signature-scheme registry and compound (hybrid) key/signature codec
implementing CHIP-2026-06 (Post-Quantum and Hybrid Signatures).

Any two distinct registered schemes in strictly ascending canonical order whose
combined minimum transaction signature fits within MAX_SCRIPT_ELEMENT_SIZE
(10,000 bytes) can be composed into a hybrid key and hybrid wallet without
modifying wallet, keystore, or transaction logic.

Built-in schemes:
    - secp256k1 (order=0, type bytes 0x02/0x03/0x04)
    - slhdsa128s (order=1, type byte 0x08 — NIST FIPS 205 SLH-DSA-SHA2-128s)
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import hashlib
import hmac
import struct
from typing import Dict, List, Optional, Tuple, Union

from . import slhdsa

# === CHIP-2026-06 normative constants ===

MAX_SCRIPT_ELEMENT_SIZE = 10000
MIN_COMPONENT_SIZE = 33
RESERVED_TYPE_BYTES = frozenset((0x06, 0x07))
FRAMING_TYPE_BYTE_MIN = 0x21
FRAMING_TYPE_BYTE_MAX = 0x4D

OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D

# Default canonical scheme pair for hybrid wallets
DEFAULT_HYBRID_SCHEMES: Tuple[str, str] = ("secp256k1", "slhdsa128s")


# === Framing codec (CHIP-2026-06 Section 1.1) ===

def framed_size(length: int) -> int:
    """Return the wire size of `frame(X)` for a non-empty byte string of `length`."""
    if not (1 <= length <= 65535):
        raise ValueError(f"Framed component length out of range: {length}")
    if length <= 0x4B:
        return 1 + length
    if length <= 0xFF:
        return 2 + length
    return 3 + length


def frame_component(data: bytes) -> bytes:
    """Encode a variable-length component `X` using strictly minimal CHIP-2026-06
    pushdata framing: 0x01..0x4b (1..75 B), 0x4c <u8> (76..255 B), or
    0x4d <le16> (256..65535 B). Empty data, small-int opcodes, OP_PUSHDATA4,
    and non-minimal encodings are forbidden."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("framed component must be bytes")
    raw = bytes(data)
    length = len(raw)
    if length == 0 or length > 65535:
        raise ValueError(f"Framed component length must be 1..65535, got {length}")
    if length <= 0x4B:
        return bytes((length,)) + raw
    if length <= 0xFF:
        return bytes((OP_PUSHDATA1, length)) + raw
    return bytes((OP_PUSHDATA2,)) + length.to_bytes(2, "little") + raw


def read_framed_component(buf: bytes, offset: int = 0) -> Tuple[bytes, int]:
    """Read one strictly minimally-encoded framed component from `buf` starting
    at `offset`. Returns `(component_bytes, new_offset)` or raises ValueError."""
    end = len(buf)
    if offset >= end:
        raise ValueError("Unexpected end of buffer while reading framed component")
    op = buf[offset]
    pc = offset + 1
    if 1 <= op < OP_PUSHDATA1:
        length = op
    elif op == OP_PUSHDATA1:
        if end - pc < 1:
            raise ValueError("Truncated OP_PUSHDATA1 length")
        length = buf[pc]
        pc += 1
        if length <= 0x4B:
            raise ValueError("Non-minimal OP_PUSHDATA1 framing")
    elif op == OP_PUSHDATA2:
        if end - pc < 2:
            raise ValueError("Truncated OP_PUSHDATA2 length")
        length = buf[pc] | (buf[pc + 1] << 8)
        pc += 2
        if length <= 0xFF:
            raise ValueError("Non-minimal OP_PUSHDATA2 framing")
    else:
        raise ValueError(f"Invalid framing opcode 0x{op:02x}")
    if end - pc < length:
        raise ValueError("Truncated framed component payload")
    return bytes(buf[pc:pc + length]), pc + length


def _var_int_len(n: int) -> int:
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


# === Generic SignatureScheme interface ===

class SignatureScheme(ABC):
    """Abstract interface for a signature scheme registered under CHIP-2026-06.

    Subclasses define on-chain encoding rules, cost/sizing metadata, and
    cryptographic key derivation / signing / verification operations.
    """

    name: str
    display_name: str
    order: int
    type_bytes: Tuple[int, ...]
    sigcheck_cost: int
    fixed_sig_len: Optional[int]  # None for variable-length signatures (framed in compounds)
    min_sig_body_len: int
    default_pubkey_len: int
    supports_public_derivation: bool = False

    def is_variable_pubkey(self) -> bool:
        """True iff this scheme's on-chain public key element is variable-length
        (and thus framed via `frame(key)` inside compound public keys)."""
        return False

    @abstractmethod
    def pubkey_len_for_type_byte(self, type_byte: int) -> Optional[int]:
        """For fixed-length public keys, return the exact on-chain element length
        for `type_byte` (or None if unknown/variable-length)."""

    @abstractmethod
    def validate_pubkey(self, pubkey: bytes) -> bool:
        """Return True iff `pubkey` is a structurally valid atomic on-chain
        public-key element for this scheme."""

    def encode_pubkey_component(self, pubkey: bytes) -> bytes:
        """Encode a valid atomic pubkey as a component inside a compound key."""
        if not self.validate_pubkey(pubkey):
            raise ValueError(f"Invalid {self.name} public key")
        if self.is_variable_pubkey():
            return frame_component(pubkey)
        return bytes(pubkey)

    def encode_sig_leg(self, sig_body: bytes) -> bytes:
        """Encode a raw signature body (no trailing hashtype byte) as a leg
        inside a compound signature."""
        if not isinstance(sig_body, (bytes, bytearray)) or len(sig_body) == 0:
            raise ValueError(f"Empty {self.name} signature leg is forbidden")
        raw = bytes(sig_body)
        if self.fixed_sig_len is not None:
            if len(raw) != self.fixed_sig_len:
                raise ValueError(
                    f"Expected {self.fixed_sig_len}-byte {self.name} signature, got {len(raw)}"
                )
            return raw
        return frame_component(raw)

    def parse_sig_leg(self, buf: bytes, offset: int) -> Tuple[bytes, int]:
        """Parse one signature leg for this scheme from `buf` at `offset`."""
        if self.fixed_sig_len is not None:
            end = offset + self.fixed_sig_len
            if end > len(buf):
                raise ValueError(f"Truncated {self.name} signature leg")
            return bytes(buf[offset:end]), end
        return read_framed_component(buf, offset)

    def min_sig_leg_wire_size(self) -> int:
        """Minimum wire size of this scheme's leg inside a compound signature."""
        if self.fixed_sig_len is not None:
            return self.fixed_sig_len
        return framed_size(self.min_sig_body_len)

    def estimated_sig_body_len(self, *, sign_schnorr: bool = False) -> int:
        """Estimated raw signature body size (excluding trailing hashtype byte)."""
        if self.fixed_sig_len is not None:
            return self.fixed_sig_len
        return self.min_sig_body_len

    def estimated_sig_leg_wire_size(self, *, sign_schnorr: bool = False) -> int:
        """Estimated wire size of this scheme's leg inside a compound signature."""
        if self.fixed_sig_len is not None:
            return self.fixed_sig_len
        return framed_size(self.estimated_sig_body_len(sign_schnorr=sign_schnorr))

    @abstractmethod
    def keygen_from_seed(self, seed: bytes) -> Tuple[bytes, bytes]:
        """Deterministically generate `(privkey_bytes, onchain_pubkey_bytes)`
        from arbitrary non-empty `seed` bytes."""

    def derive_keypair_from_seed(self, master_seed: bytes, for_change: int, index: int) -> Tuple[bytes, bytes]:
        """Deterministically derive `(privkey_bytes, onchain_pubkey_bytes)` for
        `(for_change, index)` from a 64-byte scheme master seed."""
        if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) == 0:
            raise ValueError("master_seed must be non-empty bytes")
        info = f"BCH-SCHEME-DERIVE:{self.name}".encode("ascii") + struct.pack("<II", int(for_change), int(index))
        child_seed = hmac.digest(bytes(master_seed), info, "sha512")
        return self.keygen_from_seed(child_seed)

    @abstractmethod
    def pubkey_from_privkey(self, privkey: bytes, compressed: bool = True) -> bytes:
        """Derive the on-chain atomic public-key element from `privkey`."""

    @abstractmethod
    def sign_digest(self, privkey: bytes, pubkey: bytes, digest32: bytes, *,
                    sign_schnorr: bool = False, ndata: Optional[bytes] = None,
                    deterministic: bool = False) -> bytes:
        """Sign a raw 32-byte digest in internal byte order. Returns the raw
        signature body (no framing, no trailing sighash-type byte)."""

    @abstractmethod
    def verify_digest(self, pubkey: bytes, sig_body: bytes, digest32: bytes,
                      reason: Optional[list] = None) -> bool:
        """Verify raw `sig_body` (no trailing sighash-type byte) against atomic
        on-chain `pubkey` and raw 32-byte `digest32`."""

    def serialize_privkey(self, privkey: bytes, compressed: bool = True) -> str:
        """Serialize a private key to a hex string (subclasses like secp256k1 may use WIF)."""
        return bytes(privkey).hex()

    def deserialize_privkey(self, text: str) -> Tuple[bytes, bool]:
        """Deserialize a private key string produced by `serialize_privkey`."""
        if not isinstance(text, str) or not text:
            raise ValueError(f"Expected hex private key for {self.name}")
        raw = bytes.fromhex(text)
        return raw, True


# === Built-in Scheme 0: secp256k1 ===

class Secp256k1Scheme(SignatureScheme):
    name = "secp256k1"
    display_name = "secp256k1"
    order = 0
    type_bytes = (0x02, 0x03, 0x04)
    sigcheck_cost = 1
    fixed_sig_len = None  # variable: 64-byte Schnorr or strict-DER ECDSA -> framed
    min_sig_body_len = 8  # shortest strict-DER ECDSA body (CHIP-2026-06 Section 1.2)
    default_pubkey_len = 33
    supports_public_derivation = True

    def pubkey_len_for_type_byte(self, type_byte: int) -> Optional[int]:
        if type_byte in (0x02, 0x03):
            return 33
        if type_byte == 0x04:
            return 65
        return None

    def validate_pubkey(self, pubkey: bytes) -> bool:
        if not isinstance(pubkey, (bytes, bytearray)) or not pubkey:
            return False
        expected = self.pubkey_len_for_type_byte(pubkey[0])
        return expected is not None and len(pubkey) == expected

    def estimated_sig_body_len(self, *, sign_schnorr: bool = False) -> int:
        # Matches Transaction.get_siglist: 64B Schnorr (+1B ht = 0x41) or 71B DER ECDSA (+1B ht = 0x48)
        return 64 if sign_schnorr else 71

    def keygen_from_seed(self, seed: bytes) -> Tuple[bytes, bytes]:
        from . import bitcoin
        if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
            raise ValueError("seed must be non-empty bytes")
        order = bitcoin.generator_secp256k1.order()
        ctr = 0
        while True:
            digest = hashlib.sha256(b"BCH-SECP256K1-KEYGEN" + struct.pack("<I", ctr) + bytes(seed)).digest()
            secexp = int.from_bytes(digest, "big")
            if 0 < secexp < order:
                return digest, self.pubkey_from_privkey(digest, compressed=True)
            ctr += 1

    def pubkey_from_privkey(self, privkey: bytes, compressed: bool = True) -> bytes:
        from . import bitcoin
        return bytes.fromhex(bitcoin.public_key_from_private_key(privkey, compressed))

    def sign_digest(self, privkey: bytes, pubkey: bytes, digest32: bytes, *,
                    sign_schnorr: bool = False, ndata: Optional[bytes] = None,
                    deterministic: bool = False) -> bytes:
        from . import bitcoin, schnorr
        import ecdsa
        if sign_schnorr:
            sig = schnorr.sign(privkey, digest32, ndata=ndata)
            if not schnorr.verify(pubkey, sig, digest32):
                raise RuntimeError("secp256k1 Schnorr self-verification failed")
            return sig
        pkey = bitcoin.regenerate_key(privkey)
        private_key = bitcoin.MySigningKey.from_secret_exponent(pkey.secret, curve=bitcoin.SECP256k1)
        public_key = private_key.get_verifying_key()
        sig = private_key.sign_digest_deterministic(
            digest32, hashfunc=hashlib.sha256, sigencode=ecdsa.util.sigencode_der
        )
        if not public_key.verify_digest(sig, digest32, sigdecode=ecdsa.util.sigdecode_der):
            raise RuntimeError("secp256k1 ECDSA self-verification failed")
        return sig

    def verify_digest(self, pubkey: bytes, sig_body: bytes, digest32: bytes,
                      reason: Optional[list] = None) -> bool:
        from . import bitcoin, schnorr
        import ecdsa
        from ecdsa import BadSignatureError, BadDigestError
        from ecdsa.der import UnexpectedDER

        if not self.validate_pubkey(pubkey):
            if isinstance(reason, list):
                reason.insert(0, "invalid secp256k1 pubkey encoding")
            return False
        if len(sig_body) == 64:
            try:
                return schnorr.verify(bytes(pubkey), bytes(sig_body), bytes(digest32))
            except Exception as e:
                if isinstance(reason, list):
                    reason.insert(0, repr(e))
                return False
        try:
            pubkey_point = bitcoin.ser_to_point(bytes(pubkey))
            vk = bitcoin.MyVerifyingKey.from_public_point(pubkey_point, curve=bitcoin.SECP256k1)
            if vk.verify_digest(bytes(sig_body), bytes(digest32), sigdecode=ecdsa.util.sigdecode_der):
                return True
        except (AssertionError, ValueError, TypeError,
                BadSignatureError, BadDigestError, UnexpectedDER) as e:
            if isinstance(reason, list):
                reason.insert(0, repr(e))
        except BaseException as e:
            if isinstance(reason, list):
                reason.insert(0, repr(e))
        return False

    def serialize_privkey(self, privkey: bytes, compressed: bool = True) -> str:
        from . import bitcoin
        return bitcoin.serialize_privkey(privkey, compressed, "p2pkh")

    def deserialize_privkey(self, text: str) -> Tuple[bytes, bool]:
        from . import bitcoin
        _, privkey, compressed = bitcoin.deserialize_privkey(text)
        return privkey, compressed


# === Built-in Scheme 1: SLH-DSA-SHA2-128s (SPHINCS+, NIST FIPS 205) ===

class SlhDsa128sScheme(SignatureScheme):
    name = "slhdsa128s"
    display_name = "SLH-DSA-SHA2-128s (SPHINCS+)"
    order = 1
    type_bytes = (slhdsa.TYPE_BYTE,)
    sigcheck_cost = slhdsa.SIGCHECK_COST
    fixed_sig_len = slhdsa.SIG_SIZE
    min_sig_body_len = slhdsa.SIG_SIZE
    default_pubkey_len = slhdsa.PREFIXED_PUBKEY_SIZE
    supports_public_derivation = False

    def pubkey_len_for_type_byte(self, type_byte: int) -> Optional[int]:
        if type_byte == slhdsa.TYPE_BYTE:
            return slhdsa.PREFIXED_PUBKEY_SIZE
        return None

    def validate_pubkey(self, pubkey: bytes) -> bool:
        return (
            isinstance(pubkey, (bytes, bytearray))
            and len(pubkey) == slhdsa.PREFIXED_PUBKEY_SIZE
            and pubkey[0] == slhdsa.TYPE_BYTE
        )

    def keygen_from_seed(self, seed: bytes) -> Tuple[bytes, bytes]:
        seckey, native_pk = slhdsa.keygen_seeded(seed)
        return seckey, bytes((slhdsa.TYPE_BYTE,)) + native_pk

    def pubkey_from_privkey(self, privkey: bytes, compressed: bool = True) -> bytes:
        del compressed
        return bytes((slhdsa.TYPE_BYTE,)) + slhdsa.pubkey_from_seckey(privkey)

    def sign_digest(self, privkey: bytes, pubkey: bytes, digest32: bytes, *,
                    sign_schnorr: bool = False, ndata: Optional[bytes] = None,
                    deterministic: bool = False) -> bytes:
        del sign_schnorr, ndata
        sig = slhdsa.sign(privkey, digest32, deterministic=deterministic)
        if not self.verify_digest(pubkey, sig, digest32):
            raise RuntimeError("SLH-DSA-SHA2-128s self-verification failed")
        return sig

    def verify_digest(self, pubkey: bytes, sig_body: bytes, digest32: bytes,
                      reason: Optional[list] = None) -> bool:
        if not self.validate_pubkey(pubkey):
            if isinstance(reason, list):
                reason.insert(0, "invalid SLH-DSA-SHA2-128s pubkey encoding")
            return False
        if len(sig_body) != slhdsa.SIG_SIZE:
            if isinstance(reason, list):
                reason.insert(0, f"invalid SLH-DSA-SHA2-128s signature size {len(sig_body)}")
            return False
        ok = slhdsa.verify(bytes(pubkey[1:]), bytes(sig_body), bytes(digest32))
        if not ok and isinstance(reason, list):
            reason.insert(0, "SLH-DSA-SHA2-128s signature verification failed")
        return ok

    def deserialize_privkey(self, text: str) -> Tuple[bytes, bool]:
        raw, compressed = super().deserialize_privkey(text)
        if len(raw) != slhdsa.SECKEY_SIZE:
            raise ValueError(f"Expected {slhdsa.SECKEY_SIZE}-byte SLH-DSA-128s secret key, got {len(raw)}")
        return raw, compressed


# === Global Scheme Registry ===

_SCHEMES_BY_NAME: Dict[str, SignatureScheme] = {}
_SCHEMES_BY_TYPE_BYTE: Dict[int, SignatureScheme] = {}
_SCHEMES_BY_ORDER: Dict[int, SignatureScheme] = {}


def register_scheme(scheme: SignatureScheme) -> None:
    """Register a SignatureScheme instance in the global CHIP-2026-06 registry."""
    if not isinstance(scheme, SignatureScheme):
        raise TypeError("scheme must be a SignatureScheme instance")
    if not scheme.name or scheme.name in _SCHEMES_BY_NAME:
        raise ValueError(f"Invalid or duplicate scheme name: {scheme.name!r}")
    if scheme.order in _SCHEMES_BY_ORDER:
        raise ValueError(f"Duplicate scheme canonical order: {scheme.order}")
    if not scheme.type_bytes:
        raise ValueError(f"Scheme {scheme.name} must define at least one type byte")
    for tb in scheme.type_bytes:
        if not (0 <= tb <= 0xFF):
            raise ValueError(f"Type byte out of range: {tb}")
        if FRAMING_TYPE_BYTE_MIN <= tb <= FRAMING_TYPE_BYTE_MAX:
            raise ValueError(f"Type byte 0x{tb:02x} falls in forbidden framing range 0x21..0x4d")
        if tb in RESERVED_TYPE_BYTES:
            raise ValueError(f"Type byte 0x{tb:02x} is reserved")
        if tb in _SCHEMES_BY_TYPE_BYTE:
            raise ValueError(f"Type byte 0x{tb:02x} already registered")
        if not scheme.is_variable_pubkey():
            pk_len = scheme.pubkey_len_for_type_byte(tb)
            if pk_len is None or pk_len < MIN_COMPONENT_SIZE:
                raise ValueError(
                    f"Fixed pubkey length for {scheme.name} type byte 0x{tb:02x} must be >= {MIN_COMPONENT_SIZE}"
                )

    _SCHEMES_BY_NAME[scheme.name] = scheme
    _SCHEMES_BY_ORDER[scheme.order] = scheme
    for tb in scheme.type_bytes:
        _SCHEMES_BY_TYPE_BYTE[tb] = scheme


def unregister_scheme(name: str) -> None:
    """Remove a scheme from the registry (primarily intended for tests)."""
    scheme = _SCHEMES_BY_NAME.pop(name, None)
    if scheme is None:
        return
    _SCHEMES_BY_ORDER.pop(scheme.order, None)
    for tb in scheme.type_bytes:
        if _SCHEMES_BY_TYPE_BYTE.get(tb) is scheme:
            _SCHEMES_BY_TYPE_BYTE.pop(tb, None)


def get_scheme(scheme_or_name: Union[str, SignatureScheme]) -> SignatureScheme:
    if isinstance(scheme_or_name, SignatureScheme):
        return scheme_or_name
    try:
        return _SCHEMES_BY_NAME[scheme_or_name]
    except KeyError as e:
        raise ValueError(f"Unknown signature scheme: {scheme_or_name!r}") from e


def get_scheme_by_type_byte(type_byte: int) -> Optional[SignatureScheme]:
    return _SCHEMES_BY_TYPE_BYTE.get(type_byte)


def list_schemes() -> List[SignatureScheme]:
    """Return all registered schemes in canonical ascending order."""
    return [_SCHEMES_BY_ORDER[k] for k in sorted(_SCHEMES_BY_ORDER)]


def is_valid_hybrid_pair(scheme_a: Union[str, SignatureScheme],
                         scheme_b: Union[str, SignatureScheme],
                         *, enforce_initial_policy: bool = True) -> bool:
    """Return True iff `(scheme_a, scheme_b)` is a valid canonical hybrid pair."""
    try:
        resolve_scheme_pair(scheme_a, scheme_b, enforce_initial_policy=enforce_initial_policy)
        return True
    except ValueError:
        return False


def resolve_scheme_pair(scheme_a: Union[str, SignatureScheme],
                        scheme_b: Union[str, SignatureScheme],
                        *, enforce_initial_policy: bool = True,
                        auto_order: bool = False) -> Tuple[SignatureScheme, SignatureScheme]:
    """Validate and resolve a pair of schemes for compound (hybrid) use.

    Enforces CHIP-2026-06 Section 1.2 & Section 4:
      - distinct schemes
      - strictly ascending canonical order (or reorders if `auto_order=True`)
      - spendable combined minimum signature <= MAX_SCRIPT_ELEMENT_SIZE (10,000 B)
      - under initial policy: first scheme MUST be secp256k1
    """
    a = get_scheme(scheme_a)
    b = get_scheme(scheme_b)
    if a.name == b.name:
        raise ValueError(f"Hybrid pair must use two distinct schemes, got duplicate {a.name!r}")
    if a.order > b.order:
        if auto_order:
            a, b = b, a
        else:
            raise ValueError(
                f"Hybrid schemes must be in ascending canonical order: {a.name} (order {a.order}) "
                f"must come after {b.name} (order {b.order})"
            )
    if enforce_initial_policy and a.name != "secp256k1":
        raise ValueError(
            f"Initial CHIP-2026-06 scheme policy requires secp256k1 as the first hybrid leg, got {a.name!r}"
        )
    min_sig = a.min_sig_leg_wire_size() + b.min_sig_leg_wire_size() + 1
    if min_sig > MAX_SCRIPT_ELEMENT_SIZE:
        raise ValueError(
            f"Hybrid pair {a.name} + {b.name} minimum signature ({min_sig} B) exceeds "
            f"MAX_SCRIPT_ELEMENT_SIZE ({MAX_SCRIPT_ELEMENT_SIZE} B)"
        )
    return a, b


def list_hybrid_pairs(*, enforce_initial_policy: bool = True) -> List[Tuple[SignatureScheme, SignatureScheme]]:
    """Return all valid canonical two-scheme hybrid pairs from the registry."""
    schemes = list_schemes()
    pairs: List[Tuple[SignatureScheme, SignatureScheme]] = []
    for i, a in enumerate(schemes):
        for b in schemes[i + 1:]:
            if is_valid_hybrid_pair(a, b, enforce_initial_policy=enforce_initial_policy):
                pairs.append((a, b))
    return pairs


def parse_schemes_arg(text: Union[str, Tuple[str, str], List[str]]) -> Tuple[str, str]:
    """Parse a user/CLI hybrid scheme specification such as `'secp256k1+slhdsa128s'`
    or `('secp256k1', 'slhdsa128s')` into a canonical `(scheme_a, scheme_b)` tuple."""
    if isinstance(text, str):
        sep = "+" if "+" in text else ","
        parts = [p.strip() for p in text.split(sep) if p.strip()]
    else:
        parts = list(text)
    if len(parts) != 2:
        raise ValueError(f"Hybrid schemes must specify exactly two schemes, got: {text!r}")
    a, b = resolve_scheme_pair(parts[0], parts[1])
    return (a.name, b.name)


# === Compound public-key & signature grammar (CHIP-2026-06 Sections 1 & 2) ===

@dataclass(frozen=True)
class CompoundPubKey:
    scheme_a: SignatureScheme
    pubkey_a: bytes
    scheme_b: SignatureScheme
    pubkey_b: bytes
    raw: bytes


def _read_key_component(buf: bytes, offset: int) -> Optional[Tuple[bytes, SignatureScheme, int]]:
    """Read one component of a compound public key (bare if fixed-length,
    framed if variable-length starting in 0x21..0x4d)."""
    if offset >= len(buf):
        return None
    lead = buf[offset]
    if FRAMING_TYPE_BYTE_MIN <= lead <= FRAMING_TYPE_BYTE_MAX:
        # Framed variable-length key component
        try:
            comp, new_off = read_framed_component(buf, offset)
        except ValueError:
            return None
        if len(comp) < MIN_COMPONENT_SIZE:
            return None
        scheme = get_scheme_by_type_byte(comp[0])
        if scheme is None or not scheme.is_variable_pubkey():
            return None  # fixed-length keys MUST NOT be framed
        if not scheme.validate_pubkey(comp):
            return None
        return comp, scheme, new_off

    # Bare fixed-length key component
    scheme = get_scheme_by_type_byte(lead)
    if scheme is None or scheme.is_variable_pubkey():
        return None
    pk_len = scheme.pubkey_len_for_type_byte(lead)
    if pk_len is None or offset + pk_len > len(buf):
        return None
    comp = bytes(buf[offset:offset + pk_len])
    if not scheme.validate_pubkey(comp):
        return None
    return comp, scheme, offset + pk_len


def parse_atomic_pubkey(element: bytes) -> Optional[SignatureScheme]:
    """Parse an atomic on-chain public-key element (returns its SignatureScheme
    or None if empty, unknown, wrong-sized, or compound)."""
    if not isinstance(element, (bytes, bytearray)) or not element:
        return None
    scheme = get_scheme_by_type_byte(element[0])
    if scheme is None:
        return None
    raw = bytes(element)
    if not scheme.validate_pubkey(raw):
        return None
    return scheme


def parse_compound_pubkey(element: bytes, *, enforce_initial_policy: bool = True) -> Optional[CompoundPubKey]:
    """Parse a canonical two-component compound public key (CHIP-2026-06 Section 1.2
    & 1.3), returning `CompoundPubKey` or None."""
    if not isinstance(element, (bytes, bytearray)) or not element:
        return None
    raw = bytes(element)
    # Atomic-first disambiguation (Section 1.3): valid atomic keys are never compound.
    if parse_atomic_pubkey(raw) is not None:
        return None

    first = _read_key_component(raw, 0)
    if first is None:
        return None
    pk_a, scheme_a, off = first
    if off >= len(raw):
        return None

    second = _read_key_component(raw, off)
    if second is None:
        return None
    pk_b, scheme_b, end_off = second
    if end_off != len(raw):
        return None  # leftover bytes

    try:
        resolve_scheme_pair(scheme_a, scheme_b, enforce_initial_policy=enforce_initial_policy)
    except ValueError:
        return None

    return CompoundPubKey(
        scheme_a=scheme_a,
        pubkey_a=pk_a,
        scheme_b=scheme_b,
        pubkey_b=pk_b,
        raw=raw,
    )


def is_valid_pubkey(element: bytes, *, enforce_initial_policy: bool = True) -> bool:
    """True iff `element` is a valid on-chain public-key element under the active
    policy (atomic secp256k1 or canonical compound key under initial policy)."""
    if not isinstance(element, (bytes, bytearray)) or not element:
        return False
    atomic = parse_atomic_pubkey(element)
    if atomic is not None:
        return (not enforce_initial_policy) or atomic.name == "secp256k1"
    return parse_compound_pubkey(element, enforce_initial_policy=enforce_initial_policy) is not None


def make_compound_pubkey(scheme_a: Union[str, SignatureScheme], pubkey_a: bytes,
                         scheme_b: Union[str, SignatureScheme], pubkey_b: bytes,
                         *, enforce_initial_policy: bool = True) -> bytes:
    """Build a canonical compound public-key element from two atomic keys."""
    a, b = resolve_scheme_pair(scheme_a, scheme_b, enforce_initial_policy=enforce_initial_policy)
    return a.encode_pubkey_component(pubkey_a) + b.encode_pubkey_component(pubkey_b)


def make_compound_sig_body(scheme_a: Union[str, SignatureScheme], sig_a: bytes,
                           scheme_b: Union[str, SignatureScheme], sig_b: bytes) -> bytes:
    """Build a compound signature body `legA || legB` (without trailing sighash
    byte) following CHIP-2026-06 Section 2.2."""
    a = get_scheme(scheme_a)
    b = get_scheme(scheme_b)
    return a.encode_sig_leg(sig_a) + b.encode_sig_leg(sig_b)


def split_compound_sig_body(sig_body: bytes,
                            scheme_a: Union[str, SignatureScheme],
                            scheme_b: Union[str, SignatureScheme]) -> Tuple[bytes, bytes]:
    """Split a compound signature body (outer hashtype byte already stripped)
    into `(sig_a, sig_b)` or raise ValueError on malformed framing/truncation/leftover."""
    if not isinstance(sig_body, (bytes, bytearray)) or not sig_body:
        raise ValueError("Empty compound signature body")
    a = get_scheme(scheme_a)
    b = get_scheme(scheme_b)
    raw = bytes(sig_body)
    leg_a, off = a.parse_sig_leg(raw, 0)
    leg_b, end_off = b.parse_sig_leg(raw, off)
    if end_off != len(raw):
        raise ValueError("Leftover bytes in compound signature body")
    if not leg_a or not leg_b:
        raise ValueError("Empty leg in compound signature body")
    return leg_a, leg_b


# === Signing, Verification, Sizing & Cost Helpers ===

def sign_compound_digest(compound_pubkey: bytes, priv_a: bytes, priv_b: bytes,
                         digest32: bytes, *, sign_schnorr: bool = False,
                         ndata: Optional[bytes] = None,
                         deterministic: bool = False,
                         enforce_initial_policy: bool = True) -> bytes:
    """Sign raw 32-byte `digest32` with both legs of `compound_pubkey`, returning
    the compound signature body (without trailing sighash-type byte)."""
    cmp = parse_compound_pubkey(compound_pubkey, enforce_initial_policy=enforce_initial_policy)
    if cmp is None:
        raise ValueError("Invalid compound public key")
    sig_a = cmp.scheme_a.sign_digest(
        priv_a, cmp.pubkey_a, digest32,
        sign_schnorr=sign_schnorr, ndata=ndata, deterministic=deterministic,
    )
    sig_b = cmp.scheme_b.sign_digest(
        priv_b, cmp.pubkey_b, digest32,
        sign_schnorr=sign_schnorr, ndata=ndata, deterministic=deterministic,
    )
    return make_compound_sig_body(cmp.scheme_a, sig_a, cmp.scheme_b, sig_b)


def verify_signature(pubkey: bytes, sig_body: bytes, digest32: bytes, *,
                     enforce_initial_policy: bool = True,
                     reason: Optional[list] = None) -> bool:
    """Verify an atomic or compound signature body (without trailing sighash byte)
    over a raw 32-byte digest with AND semantics for compound keys."""
    if (any(not arg or not isinstance(arg, (bytes, bytearray)) for arg in (pubkey, sig_body, digest32))
            or len(digest32) != 32):
        raise ValueError("bad arguments to verify_signature")
    pk_b = bytes(pubkey)
    sig_b = bytes(sig_body)
    hash_b = bytes(digest32)

    atomic = parse_atomic_pubkey(pk_b)
    if atomic is not None:
        if enforce_initial_policy and atomic.name != "secp256k1":
            if isinstance(reason, list):
                reason.insert(0, f"standalone atomic {atomic.name} disallowed by initial policy")
            return False
        return atomic.verify_digest(pk_b, sig_b, hash_b, reason=reason)

    cmp = parse_compound_pubkey(pk_b, enforce_initial_policy=enforce_initial_policy)
    if cmp is None:
        if isinstance(reason, list):
            reason.insert(0, "invalid or unrecognized public key element")
        return False

    try:
        leg_a, leg_b = split_compound_sig_body(sig_b, cmp.scheme_a, cmp.scheme_b)
    except ValueError as e:
        if isinstance(reason, list):
            reason.insert(0, f"SIG_COMPOUND: {e}")
        return False

    # AND semantics: verify cheaper/first leg then second leg
    if not cmp.scheme_a.verify_digest(cmp.pubkey_a, leg_a, hash_b, reason=reason):
        return False
    if not cmp.scheme_b.verify_digest(cmp.pubkey_b, leg_b, hash_b, reason=reason):
        return False
    return True


def verify_datasig(pubkey: bytes, sig_body: bytes, message: bytes, *,
                   enforce_initial_policy: bool = True,
                   reason: Optional[list] = None) -> bool:
    """Verify an OP_CHECKDATASIG-style signature (raw SHA-256(message), no
    trailing sighash byte) for an atomic or compound public key."""
    digest32 = hashlib.sha256(bytes(message)).digest()
    return verify_signature(pubkey, sig_body, digest32,
                            enforce_initial_policy=enforce_initial_policy, reason=reason)


def sigcheck_cost(pubkey: bytes, *, enforce_initial_policy: bool = True) -> int:
    """CHIP-2026-06 Section 5 weighted sigcheck count for `pubkey`."""
    atomic = parse_atomic_pubkey(pubkey)
    if atomic is not None:
        if enforce_initial_policy and atomic.name != "secp256k1":
            return 1
        return atomic.sigcheck_cost
    cmp = parse_compound_pubkey(pubkey, enforce_initial_policy=enforce_initial_policy)
    if cmp is not None:
        return cmp.scheme_a.sigcheck_cost + cmp.scheme_b.sigcheck_cost
    return 1


def min_tx_sig_size(pubkey: bytes, *, enforce_initial_policy: bool = True) -> Optional[int]:
    """Minimum serialized transaction signature size (including outer hashtype
    byte) for a valid pubkey, or None if invalid/disallowed."""
    atomic = parse_atomic_pubkey(pubkey)
    if atomic is not None:
        if enforce_initial_policy and atomic.name != "secp256k1":
            return None
        return atomic.min_sig_body_len + 1
    cmp = parse_compound_pubkey(pubkey, enforce_initial_policy=enforce_initial_policy)
    if cmp is not None:
        return cmp.scheme_a.min_sig_leg_wire_size() + cmp.scheme_b.min_sig_leg_wire_size() + 1
    return None


def estimate_tx_sig_size_for_schemes(scheme_a: Union[str, SignatureScheme],
                                     scheme_b: Union[str, SignatureScheme],
                                     *, sign_schnorr: bool = False) -> int:
    """Estimated serialized compound transaction signature size (including outer
    hashtype byte) for a hybrid scheme pair."""
    a = get_scheme(scheme_a)
    b = get_scheme(scheme_b)
    return (
        a.estimated_sig_leg_wire_size(sign_schnorr=sign_schnorr)
        + b.estimated_sig_leg_wire_size(sign_schnorr=sign_schnorr)
        + 1
    )


def estimate_tx_sig_size_for_pubkey(pubkey: bytes, *, sign_schnorr: bool = False) -> int:
    """Estimated serialized transaction signature size (including outer hashtype
    byte) for an atomic or compound public key."""
    cmp = parse_compound_pubkey(pubkey, enforce_initial_policy=False)
    if cmp is not None:
        return estimate_tx_sig_size_for_schemes(cmp.scheme_a, cmp.scheme_b, sign_schnorr=sign_schnorr)
    atomic = parse_atomic_pubkey(pubkey)
    if atomic is not None:
        return atomic.estimated_sig_body_len(sign_schnorr=sign_schnorr) + 1
    return 65 if sign_schnorr else 72


def estimate_pubkey_size_for_schemes(scheme_a: Union[str, SignatureScheme],
                                     scheme_b: Union[str, SignatureScheme]) -> int:
    """Estimated serialized compound public-key element size for a hybrid pair."""
    a = get_scheme(scheme_a)
    b = get_scheme(scheme_b)
    size_a = framed_size(a.default_pubkey_len) if a.is_variable_pubkey() else a.default_pubkey_len
    size_b = framed_size(b.default_pubkey_len) if b.is_variable_pubkey() else b.default_pubkey_len
    return size_a + size_b


def estimate_p2pkh_input_size(pubkey_len: int, sig_len: int) -> int:
    """Exact serialized P2PKH input byte size given pubkey and tx-sig lengths."""
    script_sig_len = framed_size(sig_len) + framed_size(pubkey_len)
    return 36 + _var_int_len(script_sig_len) + script_sig_len + 4


def estimate_p2pkh_input_size_for_schemes(scheme_a: Union[str, SignatureScheme],
                                          scheme_b: Union[str, SignatureScheme],
                                          *, sign_schnorr: bool = False) -> int:
    """Estimated serialized P2PKH input byte size for a hybrid scheme pair."""
    pk_len = estimate_pubkey_size_for_schemes(scheme_a, scheme_b)
    sig_len = estimate_tx_sig_size_for_schemes(scheme_a, scheme_b, sign_schnorr=sign_schnorr)
    return estimate_p2pkh_input_size(pk_len, sig_len)


def is_schnorr_compound_sig(pubkey: bytes, tx_sig: bytes) -> bool:
    """Return True iff `tx_sig` (including outer hashtype byte) is a compound
    signature with a 64-byte Schnorr secp256k1 leg."""
    if not pubkey or not tx_sig or len(tx_sig) < 2:
        return False
    cmp = parse_compound_pubkey(pubkey, enforce_initial_policy=False)
    if cmp is None:
        return False
    try:
        leg_a, leg_b = split_compound_sig_body(tx_sig[:-1], cmp.scheme_a, cmp.scheme_b)
    except ValueError:
        return False
    if cmp.scheme_a.name == "secp256k1" and len(leg_a) == 64:
        return True
    if cmp.scheme_b.name == "secp256k1" and len(leg_b) == 64:
        return True
    return False


# === Seed Derivation Helper for Hybrid Wallets ===

def derive_scheme_master_seed(root_seed: bytes, scheme_name: str,
                              derivation: str = "m/44'/145'/0'") -> bytes:
    """Domain-separated 64-byte master seed derivation for a non-BIP32 hybrid
    scheme leg from a wallet's root seed (e.g. 64-byte BIP39 seed)."""
    if not isinstance(root_seed, (bytes, bytearray)) or len(root_seed) == 0:
        raise ValueError("root_seed must be non-empty bytes")
    key = f"BCH-HYBRID-SEED:{scheme_name}:{derivation}".encode("ascii")
    return hmac.digest(key, bytes(root_seed), "sha512")


# === Register built-in schemes ===

SECP256K1 = Secp256k1Scheme()
SLHDSA128S = SlhDsa128sScheme()

register_scheme(SECP256K1)
register_scheme(SLHDSA128S)
