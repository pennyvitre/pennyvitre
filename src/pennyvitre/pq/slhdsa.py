"""SLH-DSA-SHAKE-128s (FIPS 205) in the Python standard library.

Hash-based, stateless, post-quantum signatures. Public key 32 bytes, signature 7,856 bytes.
This code is plain Python and is NOT constant-time: use it for a key that lives on your own machine.
"""
from __future__ import annotations

import hashlib
import os

# parameter set SLH-DSA-SHAKE-128s
N, H, D, HP, A, K, LGW, M = 16, 63, 7, 9, 12, 14, 4, 30
W = 1 << LGW
LEN1 = 2 * N            # 8n / lg_w
LEN2 = 3
LEN = LEN1 + LEN2
SIG_BYTES = N + K * (1 + A) * N + D * (LEN + HP) * N       # 7856
PK_BYTES, SK_BYTES = 2 * N, 4 * N
NAME = "SLH-DSA-SHAKE-128s"

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Adrs:
    """The 32-byte address that keys every hash call to its place in the structure."""
    __slots__ = ("layer", "tree", "type", "w1", "w2", "w3")

    def __init__(self, layer=0, tree=0, type_=0, w1=0, w2=0, w3=0):
        self.layer, self.tree, self.type, self.w1, self.w2, self.w3 = layer, tree, type_, w1, w2, w3

    def copy(self):
        return Adrs(self.layer, self.tree, self.type, self.w1, self.w2, self.w3)

    def set_type(self, t):          # setTypeAndClear
        self.type, self.w1, self.w2, self.w3 = t, 0, 0, 0

    def bytes(self):
        return (self.layer.to_bytes(4, "big") + self.tree.to_bytes(12, "big") + self.type.to_bytes(4, "big")
                + self.w1.to_bytes(4, "big") + self.w2.to_bytes(4, "big") + self.w3.to_bytes(4, "big"))


class _Ctx:
    """Hash functions bound to one public seed. The absorbed seed is reused through copy()."""

    def __init__(self, pk_seed: bytes, sk_seed: bytes | None = None):
        self.pk_seed, self.sk_seed = pk_seed, sk_seed
        self._h = hashlib.shake_256(pk_seed)

    def F(self, adrs: Adrs, m: bytes) -> bytes:        # also H and T_l: same construction
        h = self._h.copy(); h.update(adrs.bytes()); h.update(m)
        return h.digest(N)

    def prf(self, adrs: Adrs) -> bytes:
        h = self._h.copy(); h.update(adrs.bytes()); h.update(self.sk_seed)
        return h.digest(N)


def _base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    out, i, bits, total, mask = [], 0, 0, 0, (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]; i += 1; bits += 8
        bits -= b
        out.append((total >> bits) & mask)
        total &= (1 << bits) - 1
    return out


def _chain(ctx: _Ctx, x: bytes, i: int, s: int, adrs: Adrs) -> bytes:
    for j in range(i, i + s):
        adrs.w3 = j
        x = ctx.F(adrs, x)
    return x


def _wots_msg(m: bytes) -> list[int]:
    msg = _base_2b(m, LGW, LEN1)
    csum = sum(W - 1 - v for v in msg)
    csum <<= (8 - ((LEN2 * LGW) % 8)) % 8
    return msg + _base_2b(csum.to_bytes((LEN2 * LGW + 7) // 8, "big"), LGW, LEN2)


def _wots_pkgen(ctx: _Ctx, adrs: Adrs) -> bytes:
    sk = adrs.copy(); sk.set_type(WOTS_PRF); sk.w1 = adrs.w1
    tmp = []
    for i in range(LEN):
        sk.w2 = i
        adrs.w2 = i
        tmp.append(_chain(ctx, ctx.prf(sk), 0, W - 1, adrs))
    pk = adrs.copy(); pk.set_type(WOTS_PK); pk.w1 = adrs.w1
    return ctx.F(pk, b"".join(tmp))


def _wots_sign(ctx: _Ctx, m: bytes, adrs: Adrs) -> bytes:
    msg = _wots_msg(m)
    sk = adrs.copy(); sk.set_type(WOTS_PRF); sk.w1 = adrs.w1
    out = []
    for i in range(LEN):
        sk.w2 = i
        adrs.w2 = i
        out.append(_chain(ctx, ctx.prf(sk), 0, msg[i], adrs))
    return b"".join(out)


def _wots_pk_from_sig(ctx: _Ctx, sig: bytes, m: bytes, adrs: Adrs) -> bytes:
    msg = _wots_msg(m)
    tmp = []
    for i in range(LEN):
        adrs.w2 = i
        tmp.append(_chain(ctx, sig[i * N:(i + 1) * N], msg[i], W - 1 - msg[i], adrs))
    pk = adrs.copy(); pk.set_type(WOTS_PK); pk.w1 = adrs.w1
    return ctx.F(pk, b"".join(tmp))


def _xmss_node(ctx: _Ctx, i: int, z: int, adrs: Adrs) -> bytes:
    if z == 0:
        adrs.set_type(WOTS_HASH); adrs.w1 = i
        return _wots_pkgen(ctx, adrs)
    left = _xmss_node(ctx, 2 * i, z - 1, adrs)
    right = _xmss_node(ctx, 2 * i + 1, z - 1, adrs)
    adrs.set_type(TREE); adrs.w2 = z; adrs.w3 = i
    return ctx.F(adrs, left + right)


def _xmss_tree(ctx: _Ctx, adrs: Adrs) -> list[list[bytes]]:
    """Every node of one XMSS tree, level by level. Signing needs the whole tree for the auth path."""
    level = []
    for i in range(1 << HP):
        adrs.set_type(WOTS_HASH); adrs.w1 = i
        level.append(_wots_pkgen(ctx, adrs))
    levels = [level]
    for z in range(1, HP + 1):
        adrs.set_type(TREE); adrs.w2 = z
        nxt = []
        for i in range(len(level) // 2):
            adrs.w3 = i
            nxt.append(ctx.F(adrs, level[2 * i] + level[2 * i + 1]))
        levels.append(nxt); level = nxt
    return levels


def _xmss_sign(ctx: _Ctx, m: bytes, idx: int, adrs: Adrs) -> tuple[bytes, bytes]:
    levels = _xmss_tree(ctx, adrs)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(HP))
    adrs.set_type(WOTS_HASH); adrs.w1 = idx
    return _wots_sign(ctx, m, adrs) + auth, levels[HP][0]


def _xmss_pk_from_sig(ctx: _Ctx, idx: int, sig: bytes, m: bytes, adrs: Adrs) -> bytes:
    adrs.set_type(WOTS_HASH); adrs.w1 = idx
    node = _wots_pk_from_sig(ctx, sig[:LEN * N], m, adrs)
    auth = sig[LEN * N:]
    adrs.set_type(TREE); adrs.w3 = idx
    for k in range(HP):
        adrs.w2 = k + 1
        a = auth[k * N:(k + 1) * N]
        if (idx >> k) & 1 == 0:
            adrs.w3 //= 2
            node = ctx.F(adrs, node + a)
        else:
            adrs.w3 = (adrs.w3 - 1) // 2
            node = ctx.F(adrs, a + node)
    return node


def _fors_sk(ctx: _Ctx, adrs: Adrs, idx: int) -> bytes:
    sk = adrs.copy(); sk.set_type(FORS_PRF); sk.w1 = adrs.w1; sk.w3 = idx
    return ctx.prf(sk)


def _fors_sign(ctx: _Ctx, md: bytes, adrs: Adrs) -> bytes:
    out = []
    for i, ind in enumerate(_base_2b(md, A, K)):
        base = i << A
        out.append(_fors_sk(ctx, adrs, base + ind))
        level = []
        adrs.w2 = 0
        for j in range(1 << A):                       # leaves of tree i
            adrs.w3 = base + j
            level.append(ctx.F(adrs, _fors_sk(ctx, adrs, base + j)))
        for z in range(A):
            out.append(level[(ind >> z) ^ 1])
            adrs.w2 = z + 1
            nxt = []
            off = i << (A - z - 1)
            for j in range(len(level) // 2):
                adrs.w3 = off + j
                nxt.append(ctx.F(adrs, level[2 * j] + level[2 * j + 1]))
            level = nxt
    return b"".join(out)


def _fors_pk_from_sig(ctx: _Ctx, sig: bytes, md: bytes, adrs: Adrs) -> bytes:
    roots = []
    for i, ind in enumerate(_base_2b(md, A, K)):
        p = i * (A + 1) * N
        adrs.w2 = 0; adrs.w3 = (i << A) + ind
        node = ctx.F(adrs, sig[p:p + N])
        for j in range(A):
            a = sig[p + (j + 1) * N:p + (j + 2) * N]
            adrs.w2 = j + 1
            if (ind >> j) & 1 == 0:
                adrs.w3 //= 2
                node = ctx.F(adrs, node + a)
            else:
                adrs.w3 = (adrs.w3 - 1) // 2
                node = ctx.F(adrs, a + node)
        roots.append(node)
    pk = adrs.copy(); pk.set_type(FORS_ROOTS); pk.w1 = adrs.w1
    return ctx.F(pk, b"".join(roots))


def _digest(r: bytes, pk_seed: bytes, pk_root: bytes, m: bytes) -> tuple[bytes, int, int]:
    d = hashlib.shake_256(r + pk_seed + pk_root + m).digest(M)
    md_len, tree_len, leaf_len = (K * A + 7) // 8, (H - HP + 7) // 8, (HP + 7) // 8
    md = d[:md_len]
    idx_tree = int.from_bytes(d[md_len:md_len + tree_len], "big") % (1 << (H - HP))
    idx_leaf = int.from_bytes(d[md_len + tree_len:md_len + tree_len + leaf_len], "big") % (1 << HP)
    return md, idx_tree, idx_leaf


# ---------------------------------------------------------------- internal functions (FIPS 205, section 9)

def keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    ctx = _Ctx(pk_seed, sk_seed)
    root = _xmss_node(ctx, 0, HP, Adrs(layer=D - 1))
    return pk_seed + root, sk_seed + sk_prf + pk_seed + root


def sign_internal(m: bytes, sk: bytes, addrnd: bytes | None = None) -> bytes:
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * N:(i + 1) * N] for i in range(4))
    ctx = _Ctx(pk_seed, sk_seed)
    opt = addrnd if addrnd is not None else pk_seed                    # deterministic variant
    r = hashlib.shake_256(sk_prf + opt + m).digest(N)
    md, idx_tree, idx_leaf = _digest(r, pk_seed, pk_root, m)
    adrs = Adrs(tree=idx_tree); adrs.set_type(FORS_TREE); adrs.w1 = idx_leaf
    sig_fors = _fors_sign(ctx, md, adrs)
    root = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    parts = [r, sig_fors]
    for layer in range(D):                                              # the hypertree
        if layer:
            idx_leaf = idx_tree & ((1 << HP) - 1)
            idx_tree >>= HP
        s, root = _xmss_sign(ctx, root, idx_leaf, Adrs(layer=layer, tree=idx_tree))
        parts.append(s)
    return b"".join(parts)


def verify_internal(m: bytes, sig: bytes, pk: bytes) -> bool:
    if len(sig) != SIG_BYTES or len(pk) != PK_BYTES:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    ctx = _Ctx(pk_seed)
    r = sig[:N]
    fors_len = K * (1 + A) * N
    sig_fors, sig_ht = sig[N:N + fors_len], sig[N + fors_len:]
    md, idx_tree, idx_leaf = _digest(r, pk_seed, pk_root, m)
    adrs = Adrs(tree=idx_tree); adrs.set_type(FORS_TREE); adrs.w1 = idx_leaf
    node = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    step = (LEN + HP) * N
    for layer in range(D):
        if layer:
            idx_leaf = idx_tree & ((1 << HP) - 1)
            idx_tree >>= HP
        node = _xmss_pk_from_sig(ctx, idx_leaf, sig_ht[layer * step:(layer + 1) * step], node, Adrs(layer=layer, tree=idx_tree))
    return node == pk_root


# ---------------------------------------------------------------- external functions (FIPS 205, section 10)

def keygen(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (public_key, secret_key). `seed` is 48 bytes: SK.seed, SK.prf, PK.seed."""
    seed = os.urandom(3 * N) if seed is None else seed
    if len(seed) != 3 * N:
        raise ValueError("seed must be 48 bytes")
    return keygen_internal(seed[:N], seed[N:2 * N], seed[2 * N:])


def _wrap(m: bytes, ctx: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("context is longer than 255 bytes")
    return bytes([0, len(ctx)]) + ctx + m


def sign(m: bytes, sk: bytes, ctx: bytes = b"", randomize: bool = True) -> bytes:
    return sign_internal(_wrap(m, ctx), sk, os.urandom(N) if randomize else None)


def verify(m: bytes, sig: bytes, pk: bytes, ctx: bytes = b"") -> bool:
    try:
        return verify_internal(_wrap(m, ctx), sig, pk)
    except (ValueError, IndexError):
        return False
