"""Seals and proofs.

A seal is an SLH-DSA signature over the Merkle root of every entry in the vault.
A proof is one entry, the sibling hashes that lead from it to that root, and the seal: enough for someone else
to check that line without seeing any other.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .pq import slhdsa
from .vault import Vault, VaultError, canonical

SEAL_FORMAT, PROOF_FORMAT, KEY_FORMAT = "pennyvitre-seal/1", "pennyvitre-proof/1", "pennyvitre-key/1"
CONTEXT = b"pennyvitre-seal-v1"
SITE = "https://pennyvitre.xyz"


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(entry: dict) -> bytes:
    return _h(b"\x00" + canonical(entry))


def merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    """Bottom-up levels. An odd node at the end of a level moves up unchanged."""
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur) - 1, 2):
            nxt.append(_h(b"\x01" + cur[i] + cur[i + 1]))
        if len(cur) % 2:
            nxt.append(cur[-1])
        levels.append(nxt)
    return levels


def merkle_root(leaves: list[bytes]) -> bytes:
    return merkle_levels(leaves)[-1][0] if leaves else _h(b"")


def merkle_path(levels: list[list[bytes]], index: int) -> list[dict]:
    path = []
    for level in levels[:-1]:
        sib = index ^ 1
        if sib < len(level):
            path.append({"side": "left" if sib < index else "right", "hash": level[sib].hex()})
        index //= 2
    return path


def root_from_path(leaf: bytes, path: list[dict]) -> bytes:
    node = leaf
    for step in path:
        sib = bytes.fromhex(step["hash"])
        node = _h(b"\x01" + sib + node) if step["side"] == "left" else _h(b"\x01" + node + sib)
    return node


# ---------------------------------------------------------------- keys

def _keystream(key: bytes, n: int) -> bytes:
    return hashlib.shake_256(b"pennyvitre-keywrap" + key).digest(n)


def wrap_secret(secret: bytes, passphrase: str) -> dict:
    """scrypt -> 64-byte key; SHAKE-256 keystream to encrypt, HMAC-SHA-256 over the ciphertext to authenticate."""
    salt = os.urandom(16)
    k = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=2 ** 15, r=8, p=1, maxmem=2 ** 26, dklen=64)
    ct = bytes(a ^ b for a, b in zip(secret, _keystream(k[:32], len(secret))))
    return {"kdf": "scrypt", "n": 2 ** 15, "r": 8, "p": 1, "salt": salt.hex(), "ciphertext": ct.hex(), "mac": hmac.new(k[32:], ct, "sha256").hexdigest()}


def unwrap_secret(box: dict, passphrase: str) -> bytes:
    k = hashlib.scrypt(passphrase.encode("utf-8"), salt=bytes.fromhex(box["salt"]), n=box["n"], r=box["r"], p=box["p"], maxmem=2 ** 26, dklen=64)
    ct = bytes.fromhex(box["ciphertext"])
    if not hmac.compare_digest(hmac.new(k[32:], ct, "sha256").hexdigest(), box["mac"]):
        raise VaultError("wrong passphrase")
    return bytes(a ^ b for a, b in zip(ct, _keystream(k[:32], len(ct))))


def keys_dir(vault: Vault) -> Path:
    return vault.path.parent / "keys"


def new_keys(vault: Vault, passphrase: str, force: bool = False) -> dict:
    d = keys_dir(vault); d.mkdir(parents=True, exist_ok=True)
    key_file, pub_file = d / "pennyvitre.key", d / "pennyvitre.pub"
    if key_file.exists() and not force:
        raise VaultError("a key already exists at %s" % key_file)
    pk, sk = slhdsa.keygen()
    key_file.write_text(json.dumps({"format": KEY_FORMAT, "algorithm": slhdsa.NAME, "public_key": pk.hex(), "secret": wrap_secret(sk, passphrase)}, indent=2))
    pub_file.write_text(json.dumps({"format": KEY_FORMAT, "algorithm": slhdsa.NAME, "public_key": pk.hex()}, indent=2))
    try:
        os.chmod(key_file, 0o600)
    except OSError:                                       # pragma: no cover
        pass
    return {"public_key": pk.hex(), "key_file": str(key_file), "pub_file": str(pub_file)}


def show_keys(vault: Vault) -> dict:
    f = keys_dir(vault) / "pennyvitre.pub"
    if not f.exists():
        raise VaultError("no key yet. Run `pennyvitre keys new`.")
    return json.loads(f.read_text()) | {"pub_file": str(f)}


# ---------------------------------------------------------------- seal, prove, verify

def _signed_part(seal: dict) -> bytes:
    return canonical({k: seal[k] for k in ("format", "algorithm", "created", "entries", "root")})


def make_seal(vault: Vault, passphrase: str, out: str | None = None) -> dict:
    f = keys_dir(vault) / "pennyvitre.key"
    if not f.exists():
        raise VaultError("no key yet. Run `pennyvitre keys new`.")
    key = json.loads(f.read_text())
    sk = unwrap_secret(key["secret"], passphrase)
    leaves = vault.leaves()
    if not leaves:
        raise VaultError("the vault is empty: nothing to seal")
    seal = {"format": SEAL_FORMAT, "algorithm": slhdsa.NAME, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "entries": len(leaves), "root": merkle_root([leaf_hash(e) for e in leaves]).hex()}
    seal["public_key"] = key["public_key"]
    seal["signature"] = slhdsa.sign(_signed_part(seal), sk, ctx=CONTEXT).hex()
    d = vault.path.parent / "seals"; d.mkdir(parents=True, exist_ok=True)
    target = Path(out) if out else d / ("seal-%s.json" % seal["created"].replace(":", "").replace("+0000", "Z"))
    target.write_text(json.dumps(seal, indent=2))
    return seal | {"file": str(target)}


def newest_seal(vault: Vault) -> dict:
    files = sorted((vault.path.parent / "seals").glob("seal-*.json"))
    if not files:
        raise VaultError("no seal yet. Run `pennyvitre seal`.")
    return json.loads(files[-1].read_text())


def make_proof(vault: Vault, entry_id: str, out: str | None = None) -> dict:
    seal = newest_seal(vault)
    leaves = vault.leaves()
    hashes = [leaf_hash(e) for e in leaves]
    if merkle_root(hashes).hex() != seal["root"]:
        raise VaultError("the vault changed since the newest seal. Run `pennyvitre seal` again, then prove.")
    idx = next((i for i, e in enumerate(leaves) if e["id"] == entry_id), None)
    if idx is None:
        raise VaultError("no entry %r" % entry_id)
    full = vault.entry(entry_id)
    proof = {"format": PROOF_FORMAT, "entry": leaves[idx], "raw": full["receipt"]["raw"], "file": full["receipt"]["file"],
             "path": merkle_path(merkle_levels(hashes), idx), "seal": seal}
    target = Path(out) if out else Path("%s.proof.json" % entry_id)
    target.write_text(json.dumps(proof, indent=2, ensure_ascii=False))
    return proof | {"out": str(target)}


def verify_file(file: str, pub: str | None = None, vault: Vault | None = None) -> dict:
    """Check a seal or a proof. Needs no key and nothing outside the standard library."""
    try:
        doc = json.loads(Path(file).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise VaultError("cannot read %s: %s" % (file, e)) from e
    kind = doc.get("format")
    if kind not in (SEAL_FORMAT, PROOF_FORMAT):
        raise VaultError("%s is neither a seal nor a proof" % file)
    seal = doc if kind == SEAL_FORMAT else doc.get("seal", {})
    res = {"kind": "seal" if kind == SEAL_FORMAT else "proof", "entries": seal.get("entries"), "root": seal.get("root"), "created": seal.get("created"),
           "public_key": seal.get("public_key"), "checks": {}}
    try:
        res["checks"]["signature"] = seal.get("algorithm") == slhdsa.NAME and slhdsa.verify(
            _signed_part(seal), bytes.fromhex(seal["signature"]), bytes.fromhex(seal["public_key"]), ctx=CONTEXT)
    except (KeyError, ValueError, TypeError):
        res["checks"]["signature"] = False
    if kind == PROOF_FORMAT:
        try:
            e = doc["entry"]
            res["entry"] = e
            res["checks"]["entry_in_root"] = root_from_path(leaf_hash(e), doc["path"]).hex() == seal.get("root")
            res["checks"]["raw_matches"] = hashlib.sha256(doc["raw"].encode("utf-8")).hexdigest() == e["row_sha256"]
        except (KeyError, ValueError, TypeError):
            res["checks"]["entry_in_root"] = False
    if pub:
        try:
            want = json.loads(Path(pub).read_text())["public_key"]
        except (OSError, ValueError, KeyError) as e:
            raise VaultError("cannot read public key %s" % pub) from e
        res["checks"]["signed_by_that_key"] = want == seal.get("public_key")
    if vault is not None:
        res["checks"]["vault_matches"] = merkle_root([leaf_hash(e) for e in vault.leaves()]).hex() == seal.get("root")
    res["ok"] = bool(res["checks"]) and all(res["checks"].values())
    return res


# ---------------------------------------------------------------- anchoring on Robinhood Chain

def anchor_info(file: str) -> dict:
    """What gets written on chain for a seal or proof: the root, SHA-256 of the public key, the entry count.

    Pennyvitre never goes online. This only prints the three values and a link to the anchor page,
    where your own wallet sends the transaction.
    """
    try:
        doc = json.loads(Path(file).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise VaultError("cannot read %s: %s" % (file, e)) from e
    seal = doc if doc.get("format") == SEAL_FORMAT else doc.get("seal") if doc.get("format") == PROOF_FORMAT else None
    if not seal:
        raise VaultError("%s is neither a seal nor a proof" % file)
    try:
        root, pk, n = bytes.fromhex(seal["root"]), bytes.fromhex(seal["public_key"]), int(seal["entries"])
    except (KeyError, ValueError, TypeError) as e:
        raise VaultError("%s is missing its root, public key or entry count" % file) from e
    if len(root) != 32 or len(pk) != slhdsa.PK_BYTES or n < 1:
        raise VaultError("%s does not hold a valid seal" % file)
    out = {"root": "0x" + root.hex(), "key": "0x" + hashlib.sha256(pk).hexdigest(), "entries": n}
    out["url"] = "%s/anchor#root=%s&key=%s&n=%d" % (SITE, out["root"], out["key"], n)
    return out
