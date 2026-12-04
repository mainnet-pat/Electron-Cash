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
NIST FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+) implementation for CHIP-2026-06.

Consensus parameters (FIPS 205 Table 2, SLH-DSA-SHA2-128s):
    n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30
    SHA-256 simple instantiation, MSB-first base_2b, pure mode (M' = 0x00 || len(ctx) || ctx || M).

Supports pure-Python execution via hashlib.sha256 (zero external dependencies)
with optional ctypes acceleration if a compatible libslhdsa shared library is
available.
"""

import ctypes
import hashlib
import hmac
import os
import struct
import sys
from typing import List, Optional, Tuple

# === Normative constants (matching BCHN src/slhdsa.h & CHIP-2026-06) ===

N = 16
H = 63
D = 7
HP = 9           # h' = H // D
A = 12           # FORS tree height
K = 14           # number of FORS trees
LG_W = 4
W = 1 << LG_W    # 16
M = 30           # digest length in bytes
LEN1 = 32        # (8 * N) // LG_W
LEN2 = 3
LEN = LEN1 + LEN2  # 35

TYPE_BYTE = 0x08
PUBKEY_SIZE = 2 * N              # 32 bytes (PK.seed || PK.root)
PREFIXED_PUBKEY_SIZE = 1 + PUBKEY_SIZE  # 33 bytes (0x08 || native pubkey)
SECKEY_SIZE = 4 * N              # 64 bytes (SK.seed || SK.prf || PK.seed || PK.root)
SEED_SIZE = 3 * N                # 48 bytes (SK.seed || SK.prf || PK.seed)
SIG_SIZE = (1 + K * (1 + A) + H + D * LEN) * N  # 7856 bytes
SIGCHECK_COST = 32

assert SIG_SIZE == 7856

# ADRS type constants (FIPS 205 Section 4.3)
_ADRS_WOTS_HASH = 0
_ADRS_WOTS_PK = 1
_ADRS_TREE = 2
_ADRS_FORS_TREE = 3
_ADRS_FORS_ROOTS = 4
_ADRS_WOTS_PRF = 5
_ADRS_FORS_PRF = 6

_KDF_DOMAIN = b"BCH-SLHDSA-128s-KEYGEN"
_ZERO_48 = b"\x00" * (64 - N)
_ZERO_8 = b"\x00" * 8
_ZERO_12 = b"\x00" * 12

_PACK_U32 = struct.Struct(">I").pack_into
_PACK_U64 = struct.Struct(">Q").pack_into
_PACK_2U32 = struct.Struct(">II").pack_into

_MD_BYTES = (K * A + 7) // 8          # 21
_TREE_BITS = H - HP                   # 54
_TREE_BYTES = (_TREE_BITS + 7) // 8   # 7
_TREE_MASK = (1 << _TREE_BITS) - 1
_LEAF_BYTES = (HP + 7) // 8           # 2
_LEAF_MASK = (1 << HP) - 1


# === Optional native C acceleration via ctypes (slhdsa-c ABI) ===

def _load_native_lib():
    """Optionally load a shared libslhdsa (compiled from slhdsa-c) if present."""
    candidates = []
    env_path = os.environ.get("ELECTRONCASH_SLHDSA_LIB")
    if env_path:
        candidates.append(env_path)
    here = os.path.dirname(__file__)
    if sys.platform == "darwin":
        candidates.extend(("libslhdsa.dylib", os.path.join(here, "libslhdsa.dylib")))
    elif sys.platform in ("windows", "win32"):
        candidates.extend(("libslhdsa.dll", os.path.join(here, "libslhdsa.dll")))
    else:
        candidates.extend((os.path.join(here, "libslhdsa.so"), "libslhdsa.so"))

    for path in candidates:
        try:
            lib = ctypes.cdll.LoadLibrary(path)
            prm = ctypes.c_void_p.in_dll(lib, "slh_dsa_sha2_128s")
            prm_ptr = ctypes.byref(prm)

            lib.slh_keygen_internal.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_void_p,
            ]
            lib.slh_keygen_internal.restype = ctypes.c_int

            lib.slh_sign.argtypes = [
                ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_char_p,
                ctypes.c_void_p,
            ]
            lib.slh_sign.restype = ctypes.c_size_t

            lib.slh_verify.argtypes = [
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p, ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.c_void_p,
            ]
            lib.slh_verify.restype = ctypes.c_int
            return (lib, prm_ptr)
        except Exception:
            continue
    return None


_NATIVE = _load_native_lib()


def has_fast_slhdsa() -> bool:
    """Returns True iff a native C libslhdsa shared library is loaded."""
    return _NATIVE is not None


# === Seed expansion (matching BCHN src/slhdsa.cpp DeriveSeed48) ===

def derive_seed48(seed: bytes) -> bytes:
    """Expand an arbitrary non-empty seed into SEED_SIZE (48) bytes via SHA-256
    counter KDF so PK.seed is never zero-padded. Exact 48-byte seeds are passed
    verbatim to allow direct reproduction of NIST FIPS 205 Algorithm 18 / ACVP
    keyGen vectors."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
        raise ValueError("seed must be non-empty bytes")
    seed_bytes = bytes(seed)
    if len(seed_bytes) == SEED_SIZE:
        return seed_bytes
    b0 = hashlib.sha256(_KDF_DOMAIN + b"\x00" + seed_bytes).digest()
    b1 = hashlib.sha256(_KDF_DOMAIN + b"\x01" + seed_bytes).digest()
    return b0 + b1[:16]


# === Pure-Python FIPS 205 SLH-DSA-SHA2-128s core ===

def _base_2b(x: bytes, b: int, out_len: int) -> List[int]:
    """FIPS 205 Algorithm 4: MSB-first base_2^b."""
    out = [0] * out_len
    j = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    for i in range(out_len):
        while bits < b:
            total = (total << 8) | x[j]
            j += 1
            bits += 8
        bits -= b
        out[i] = (total >> bits) & mask
    return out


def _wots_csum(msg16: bytes) -> List[int]:
    """Expand 16-byte message into 35 base-16 WOTS+ chain lengths (len1=32, len2=3)."""
    vm = [0] * LEN
    csum = 0
    for idx in range(N):
        byte = msg16[idx]
        hi = byte >> 4
        lo = byte & 0x0F
        vm[2 * idx] = hi
        vm[2 * idx + 1] = lo
        csum += 30 - hi - lo  # (15 - hi) + (15 - lo)
    # len2 = 3, lg_w = 4 -> 12 bits shifted left by 4 into 2 bytes
    vm[32] = (csum >> 8) & 0x0F
    vm[33] = (csum >> 4) & 0x0F
    vm[34] = csum & 0x0F
    return vm


def _split_digest(digest30: bytes) -> Tuple[bytes, int, int]:
    """Split 30-byte H_msg digest into (md[21], idx_tree[54 bits], idx_leaf[9 bits])."""
    md = digest30[:_MD_BYTES]
    idx_tree = int.from_bytes(digest30[_MD_BYTES:_MD_BYTES + _TREE_BYTES], "big") & _TREE_MASK
    idx_leaf = int.from_bytes(digest30[_MD_BYTES + _TREE_BYTES:M], "big") & _LEAF_MASK
    return md, idx_tree, idx_leaf


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes, ctx: Optional[bytes]) -> bytes:
    """FIPS 205 Section 10.2 Category 1 H_msg (SHA-256 + MGF1-SHA-256)."""
    h = hashlib.sha256()
    h.update(r)
    h.update(pk_seed)
    h.update(pk_root)
    if ctx is not None:
        h.update(bytes((0, len(ctx))))
        if ctx:
            h.update(ctx)
    h.update(msg)
    inner = h.digest()
    # M = 30 <= 32, so MGF1-SHA-256 needs only counter = 0
    return hashlib.sha256(r + pk_seed + inner + b"\x00\x00\x00\x00").digest()[:M]


def _prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes, ctx: Optional[bytes]) -> bytes:
    """FIPS 205 Section 10.2 Category 1 PRF_msg (Trunc_n(HMAC-SHA-256))."""
    if ctx is not None:
        payload = opt_rand + bytes((0, len(ctx))) + ctx + msg
    else:
        payload = opt_rand + msg
    return hmac.digest(sk_prf, payload, "sha256")[:N]


def _chain(base_hash, adrsc: bytearray, x: bytes, start: int, steps: int) -> bytes:
    """FIPS 205 Algorithm 5: WOTS+ chain(X, i, s, PK.seed, ADRS)."""
    cur = x
    pack_u32 = _PACK_U32
    base_copy = base_hash.copy
    for j in range(start, start + steps):
        pack_u32(adrsc, 18, j)
        h = base_copy()
        h.update(adrsc)
        h.update(cur)
        cur = h.digest()[:N]
    return cur


def _wots_pk_gen_leaf(base_hash, sk_seed: bytes, adrsc: bytearray, kp: int) -> bytes:
    """Compute a single WOTS+ public key leaf at key-pair address `kp`."""
    pack_u32 = _PACK_U32
    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy

    pack_u32(adrsc, 10, kp)
    parts = [None] * LEN
    for c in range(LEN):
        # PRF(PK.seed, SK.seed, ADRS_WOTS_PRF)
        adrsc[9] = _ADRS_WOTS_PRF
        pack_2u32(adrsc, 14, c, 0)
        h = base_copy()
        h.update(adrsc)
        h.update(sk_seed)
        cur = h.digest()[:N]

        # Chain 15 steps under ADRS_WOTS_HASH
        adrsc[9] = _ADRS_WOTS_HASH
        for step in range(W - 1):
            pack_u32(adrsc, 18, step)
            h = base_copy()
            h.update(adrsc)
            h.update(cur)
            cur = h.digest()[:N]
        parts[c] = cur

    # Compress WOTS+ pk: ADRS.setTypeAndClearNotKP(WOTS_PK)
    adrsc[9] = _ADRS_WOTS_PK
    adrsc[14:22] = _ZERO_8
    h = base_copy()
    h.update(adrsc)
    h.update(b"".join(parts))
    return h.digest()[:N]


def _wots_sign_and_pk(base_hash, sk_seed: bytes, adrsc: bytearray, kp: int, msg16: bytes) -> Tuple[bytes, bytes]:
    """Compute both the WOTS+ signature on `msg16` AND the WOTS+ public key leaf
    in a single pass over the 35 chains (saving a full re-evaluation)."""
    vm = _wots_csum(msg16)
    pack_u32 = _PACK_U32
    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy

    pack_u32(adrsc, 10, kp)
    sig_parts = [None] * LEN
    pk_parts = [None] * LEN
    for c in range(LEN):
        steps_sig = vm[c]
        adrsc[9] = _ADRS_WOTS_PRF
        pack_2u32(adrsc, 14, c, 0)
        h = base_copy()
        h.update(adrsc)
        h.update(sk_seed)
        cur = h.digest()[:N]

        adrsc[9] = _ADRS_WOTS_HASH
        if steps_sig == 0:
            sig_parts[c] = cur
        for step in range(W - 1):
            pack_u32(adrsc, 18, step)
            h = base_copy()
            h.update(adrsc)
            h.update(cur)
            cur = h.digest()[:N]
            if step + 1 == steps_sig:
                sig_parts[c] = cur
        pk_parts[c] = cur

    adrsc[9] = _ADRS_WOTS_PK
    adrsc[14:22] = _ZERO_8
    h = base_copy()
    h.update(adrsc)
    h.update(b"".join(pk_parts))
    return b"".join(sig_parts), h.digest()[:N]


def _xmss_root(base_hash, sk_seed: bytes, layer: int, tree_addr: int) -> bytes:
    """Compute the full XMSS Merkle tree root of height HP=9 (512 leaves)."""
    adrsc = bytearray(22)
    adrsc[0] = layer
    _PACK_U64(adrsc, 1, tree_addr)

    n_leaves = 1 << HP
    nodes = [_wots_pk_gen_leaf(base_hash, sk_seed, adrsc, leaf) for leaf in range(n_leaves)]

    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy
    adrsc[9] = _ADRS_TREE
    adrsc[10:22] = _ZERO_12

    for height in range(1, HP + 1):
        next_len = len(nodes) >> 1
        next_nodes = [None] * next_len
        for idx in range(next_len):
            pack_2u32(adrsc, 14, height, idx)
            h = base_copy()
            h.update(adrsc)
            h.update(nodes[2 * idx])
            h.update(nodes[2 * idx + 1])
            next_nodes[idx] = h.digest()[:N]
        nodes = next_nodes
    return nodes[0]


def _xmss_sign_and_root(base_hash, sk_seed: bytes, layer: int, tree_addr: int,
                        idx_leaf: int, msg16: bytes) -> Tuple[bytes, bytes]:
    """Compute an XMSS signature (WOTS+ sig || HP auth nodes) AND the layer's
    XMSS Merkle root in a single bottom-up pass."""
    adrsc = bytearray(22)
    adrsc[0] = layer
    _PACK_U64(adrsc, 1, tree_addr)

    n_leaves = 1 << HP
    nodes = [None] * n_leaves
    sig_wots = b""
    for leaf in range(n_leaves):
        if leaf == idx_leaf:
            sig_wots, nodes[leaf] = _wots_sign_and_pk(base_hash, sk_seed, adrsc, leaf, msg16)
        else:
            nodes[leaf] = _wots_pk_gen_leaf(base_hash, sk_seed, adrsc, leaf)

    auth = []
    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy
    adrsc[9] = _ADRS_TREE
    adrsc[10:22] = _ZERO_12

    for level in range(HP):
        auth.append(nodes[(idx_leaf >> level) ^ 1])
        next_len = len(nodes) >> 1
        next_nodes = [None] * next_len
        height = level + 1
        for idx in range(next_len):
            pack_2u32(adrsc, 14, height, idx)
            h = base_copy()
            h.update(adrsc)
            h.update(nodes[2 * idx])
            h.update(nodes[2 * idx + 1])
            next_nodes[idx] = h.digest()[:N]
        nodes = next_nodes

    return sig_wots + b"".join(auth), nodes[0]


def _xmss_pk_from_sig(base_hash, layer: int, tree_addr: int, idx_leaf: int,
                      sig_xmss: bytes, msg16: bytes) -> bytes:
    """FIPS 205 Algorithm 11: compute XMSS root from XMSS signature."""
    adrsc = bytearray(22)
    adrsc[0] = layer
    _PACK_U64(adrsc, 1, tree_addr)
    adrsc[9] = _ADRS_WOTS_HASH
    _PACK_U32(adrsc, 10, idx_leaf)

    # Algorithm 8: wots_PKFromSig
    vm = _wots_csum(msg16)
    parts = [None] * LEN
    off = 0
    for c in range(LEN):
        _PACK_U32(adrsc, 14, c)
        parts[c] = _chain(base_hash, adrsc, sig_xmss[off:off + N], vm[c], (W - 1) - vm[c])
        off += N

    adrsc[9] = _ADRS_WOTS_PK
    adrsc[14:22] = _ZERO_8
    h = base_hash.copy()
    h.update(adrsc)
    h.update(b"".join(parts))
    node = h.digest()[:N]

    # Climb HP=9 authentication path nodes
    adrsc[9] = _ADRS_TREE
    adrsc[10:22] = _ZERO_12
    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy
    for k in range(HP):
        auth_k = sig_xmss[off:off + N]
        off += N
        pack_2u32(adrsc, 14, k + 1, idx_leaf >> (k + 1))
        h = base_copy()
        h.update(adrsc)
        if ((idx_leaf >> k) & 1) == 0:
            h.update(node)
            h.update(auth_k)
        else:
            h.update(auth_k)
            h.update(node)
        node = h.digest()[:N]
    return node


def _fors_sign_and_pk(base_hash, sk_seed: bytes, tree_addr: int, idx_leaf: int,
                      md: bytes) -> Tuple[bytes, bytes]:
    """Compute FORS signature (k * (1 + a) * n bytes) AND FORS public key in a
    single pass over each of the k=14 FORS trees."""
    indices = _base_2b(md, A, K)
    adrsc = bytearray(22)
    adrsc[0] = 0
    _PACK_U64(adrsc, 1, tree_addr)
    _PACK_U32(adrsc, 10, idx_leaf)

    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy
    t_leaves = 1 << A  # 4096

    sig_parts = []
    roots = [None] * K

    for i in range(K):
        base_idx = i << A
        target = indices[i]
        nodes = [None] * t_leaves
        sk_target = b""
        for j in range(t_leaves):
            leaf_idx = base_idx + j
            adrsc[9] = _ADRS_FORS_PRF
            pack_2u32(adrsc, 14, 0, leaf_idx)
            h = base_copy()
            h.update(adrsc)
            h.update(sk_seed)
            sk_val = h.digest()[:N]
            if j == target:
                sk_target = sk_val
            adrsc[9] = _ADRS_FORS_TREE
            h = base_copy()
            h.update(adrsc)
            h.update(sk_val)
            nodes[j] = h.digest()[:N]

        sig_parts.append(sk_target)
        adrsc[9] = _ADRS_FORS_TREE
        for level in range(A):
            sig_parts.append(nodes[(target >> level) ^ 1])
            next_len = len(nodes) >> 1
            next_nodes = [None] * next_len
            height = level + 1
            level_base = i << (A - height)
            for j in range(next_len):
                pack_2u32(adrsc, 14, height, level_base + j)
                h = base_copy()
                h.update(adrsc)
                h.update(nodes[2 * j])
                h.update(nodes[2 * j + 1])
                next_nodes[j] = h.digest()[:N]
            nodes = next_nodes
        roots[i] = nodes[0]

    adrsc[9] = _ADRS_FORS_ROOTS
    adrsc[14:22] = _ZERO_8
    h = base_copy()
    h.update(adrsc)
    h.update(b"".join(roots))
    return b"".join(sig_parts), h.digest()[:N]


def _fors_pk_from_sig(base_hash, tree_addr: int, idx_leaf: int,
                      sig_fors: bytes, md: bytes) -> bytes:
    """FIPS 205 Algorithm 17: compute FORS public key from FORS signature."""
    indices = _base_2b(md, A, K)
    adrsc = bytearray(22)
    adrsc[0] = 0
    _PACK_U64(adrsc, 1, tree_addr)
    adrsc[9] = _ADRS_FORS_TREE
    _PACK_U32(adrsc, 10, idx_leaf)

    pack_2u32 = _PACK_2U32
    base_copy = base_hash.copy

    roots = [None] * K
    off = 0
    for i in range(K):
        idx = (i << A) + indices[i]
        pack_2u32(adrsc, 14, 0, idx)
        h = base_copy()
        h.update(adrsc)
        h.update(sig_fors[off:off + N])
        off += N
        node = h.digest()[:N]

        for j in range(A):
            auth_j = sig_fors[off:off + N]
            off += N
            pack_2u32(adrsc, 14, j + 1, idx >> (j + 1))
            h = base_copy()
            h.update(adrsc)
            if ((indices[i] >> j) & 1) == 0:
                h.update(node)
                h.update(auth_j)
            else:
                h.update(auth_j)
                h.update(node)
            node = h.digest()[:N]
        roots[i] = node

    adrsc[9] = _ADRS_FORS_ROOTS
    adrsc[14:22] = _ZERO_8
    h = base_copy()
    h.update(adrsc)
    h.update(b"".join(roots))
    return h.digest()[:N]


# === Public API ===

def keygen_seeded(seed: bytes) -> Tuple[bytes, bytes]:
    """Deterministically derive an SLH-DSA-SHA2-128s key pair `(seckey, pubkey)`
    from `seed`. Exact 48-byte seeds are passed directly as
    `SK.seed || SK.prf || PK.seed` (FIPS 205 Algorithm 18 / NIST ACVP); any
    other non-empty length is expanded via `derive_seed48`."""
    seed48 = derive_seed48(seed)
    sk_seed = seed48[0:N]
    sk_prf = seed48[N:2 * N]
    pk_seed = seed48[2 * N:3 * N]

    if _NATIVE is not None:
        lib, prm_ptr = _NATIVE
        sk_buf = ctypes.create_string_buffer(SECKEY_SIZE)
        pk_buf = ctypes.create_string_buffer(PUBKEY_SIZE)
        rc = lib.slh_keygen_internal(sk_buf, pk_buf, sk_seed, sk_prf, pk_seed, prm_ptr)
        if rc != 0:
            raise RuntimeError("native slh_keygen_internal failed")
        return sk_buf.raw, pk_buf.raw

    base_hash = hashlib.sha256(pk_seed + _ZERO_48)
    pk_root = _xmss_root(base_hash, sk_seed, D - 1, 0)
    pk = pk_seed + pk_root
    sk = sk_seed + sk_prf + pk
    return sk, pk


def keygen() -> Tuple[bytes, bytes]:
    """Generate a fresh SLH-DSA-SHA2-128s key pair using OS CSPRNG."""
    return keygen_seeded(os.urandom(SEED_SIZE))


def pubkey_from_seckey(seckey: bytes) -> bytes:
    """Extract the 32-byte native public key (`PK.seed || PK.root`) from a
    64-byte SLH-DSA-SHA2-128s secret key."""
    if not isinstance(seckey, (bytes, bytearray)) or len(seckey) != SECKEY_SIZE:
        raise ValueError(f"SLH-DSA-128s secret key must be {SECKEY_SIZE} bytes")
    return bytes(seckey[2 * N:4 * N])


def sign_message(seckey: bytes, msg: bytes, ctx: bytes = b"",
                 addrnd: Optional[bytes] = None) -> bytes:
    """Pure FIPS 205 Algorithm 22 (`slh_sign`) over an arbitrary message and
    domain-separation context (`len(ctx) <= 255`). If `addrnd` is None, signing
    is deterministic; otherwise `addrnd` must be exactly 16 bytes (hedged)."""
    if not isinstance(seckey, (bytes, bytearray)) or len(seckey) != SECKEY_SIZE:
        raise ValueError(f"seckey must be {SECKEY_SIZE} bytes")
    if not isinstance(msg, (bytes, bytearray)):
        raise ValueError("msg must be bytes")
    if not isinstance(ctx, (bytes, bytearray)) or len(ctx) > 255:
        raise ValueError("ctx must be bytes of length <= 255")
    if addrnd is not None and (not isinstance(addrnd, (bytes, bytearray)) or len(addrnd) != N):
        raise ValueError(f"addrnd must be None or {N} bytes")

    seckey_b = bytes(seckey)
    msg_b = bytes(msg)
    ctx_b = bytes(ctx)
    addrnd_b = bytes(addrnd) if addrnd is not None else None

    if _NATIVE is not None:
        lib, prm_ptr = _NATIVE
        sig_buf = ctypes.create_string_buffer(SIG_SIZE)
        siglen = lib.slh_sign(
            sig_buf,
            msg_b, len(msg_b),
            ctx_b if ctx_b else None, len(ctx_b),
            seckey_b,
            addrnd_b,
            prm_ptr,
        )
        if siglen != SIG_SIZE:
            raise RuntimeError("native slh_sign failed")
        return sig_buf.raw

    sk_seed = seckey_b[0:N]
    sk_prf = seckey_b[N:2 * N]
    pk_seed = seckey_b[2 * N:3 * N]
    pk_root = seckey_b[3 * N:4 * N]

    opt_rand = addrnd_b if addrnd_b is not None else pk_seed
    r = _prf_msg(sk_prf, opt_rand, msg_b, ctx_b)
    digest = _h_msg(r, pk_seed, pk_root, msg_b, ctx_b)
    md, idx_tree, idx_leaf = _split_digest(digest)

    base_hash = hashlib.sha256(pk_seed + _ZERO_48)
    sig_fors, pk_fors = _fors_sign_and_pk(base_hash, sk_seed, idx_tree, idx_leaf, md)

    ht_parts = [None] * D
    cur_msg = pk_fors
    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(D):
        sig_xmss, cur_msg = _xmss_sign_and_root(base_hash, sk_seed, layer, cur_tree, cur_leaf, cur_msg)
        ht_parts[layer] = sig_xmss
        cur_leaf = cur_tree & _LEAF_MASK
        cur_tree >>= HP

    sig = r + sig_fors + b"".join(ht_parts)
    assert len(sig) == SIG_SIZE
    return sig


def verify_message(pubkey: bytes, sig: bytes, msg: bytes, ctx: bytes = b"") -> bool:
    """Pure FIPS 205 Algorithm 24 (`slh_verify`) over an arbitrary message and
    domain-separation context (`len(ctx) <= 255`). `pubkey` is the 32-byte
    native key (`PK.seed || PK.root`)."""
    if (not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != PUBKEY_SIZE
            or not isinstance(sig, (bytes, bytearray)) or len(sig) != SIG_SIZE
            or not isinstance(msg, (bytes, bytearray))
            or not isinstance(ctx, (bytes, bytearray)) or len(ctx) > 255):
        return False

    pk_b = bytes(pubkey)
    sig_b = bytes(sig)
    msg_b = bytes(msg)
    ctx_b = bytes(ctx)

    if _NATIVE is not None:
        lib, prm_ptr = _NATIVE
        return lib.slh_verify(
            msg_b, len(msg_b),
            sig_b, len(sig_b),
            ctx_b if ctx_b else None, len(ctx_b),
            pk_b,
            prm_ptr,
        ) == 1

    pk_seed = pk_b[0:N]
    pk_root = pk_b[N:2 * N]
    r = sig_b[0:N]
    digest = _h_msg(r, pk_seed, pk_root, msg_b, ctx_b)
    md, idx_tree, idx_leaf = _split_digest(digest)

    fors_len = K * (1 + A) * N
    sig_fors = sig_b[N:N + fors_len]
    ht_off = N + fors_len
    xmss_len = (LEN + HP) * N

    base_hash = hashlib.sha256(pk_seed + _ZERO_48)
    node = _fors_pk_from_sig(base_hash, idx_tree, idx_leaf, sig_fors, md)

    cur_tree = idx_tree
    cur_leaf = idx_leaf
    for layer in range(D):
        sig_xmss = sig_b[ht_off:ht_off + xmss_len]
        ht_off += xmss_len
        node = _xmss_pk_from_sig(base_hash, layer, cur_tree, cur_leaf, sig_xmss, node)
        cur_leaf = cur_tree & _LEAF_MASK
        cur_tree >>= HP

    return hmac.compare_digest(node, pk_root)


def sign(seckey: bytes, digest32: bytes, *, deterministic: bool = False,
         addrnd: Optional[bytes] = None) -> bytes:
    """Pure FIPS 205 SLH-DSA-SHA2-128s signing (empty context) over a 32-byte
    BCH sighash or OP_CHECKDATASIG digest. Hedged by default using OS CSPRNG
    unless `deterministic=True` or explicit 16-byte `addrnd` is passed."""
    if not isinstance(digest32, (bytes, bytearray)) or len(digest32) != 32:
        raise ValueError("digest32 must be 32 bytes")
    if addrnd is None and not deterministic:
        addrnd = os.urandom(N)
    return sign_message(seckey, bytes(digest32), b"", addrnd)


def verify(pubkey: bytes, sig: bytes, digest32: bytes) -> bool:
    """Pure FIPS 205 SLH-DSA-SHA2-128s verification (empty context) over a
    32-byte digest. `pubkey` is the 32-byte native key."""
    if not isinstance(digest32, (bytes, bytearray)) or len(digest32) != 32:
        return False
    return verify_message(pubkey, sig, bytes(digest32), b"")
