"""Command line. Exit codes: 0 fine, 1 could not do it, 2 did it and found a mismatch."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import tempfile
from pathlib import Path

from . import __version__, demo as demo_data, mcp, seal
from .vault import KINDS, Vault, VaultError, money


def _passphrase(confirm: bool = False) -> str:
    env = os.environ.get("PENNYVITRE_PASSPHRASE")
    if env is not None:
        return env
    p = getpass.getpass("Passphrase: ")
    if confirm and getpass.getpass("Again: ") != p:
        raise VaultError("the two passphrases differ")
    if not p:
        raise VaultError("an empty passphrase is not accepted")
    return p


def _row(e: dict) -> str:
    r = e["receipt"]
    return "%s  %12s  %-10s  %s\n    %s  %s:%d" % (e["date"], e["amount_text"], e["account"], e["text"], e["id"], r["file"], r["line_start"])


def _show(e: dict) -> str:
    r = e["receipt"]
    lines = "line %d" % r["line_start"] if r["line_start"] == r["line_end"] else "lines %d-%d" % (r["line_start"], r["line_end"])
    out = ["entry       " + e["id"], "date        " + e["date"], "amount      " + e["amount_text"], "account     " + e["account"], "text        " + e["text"],
           "source      %s (%s)" % (r["path"], lines), "file sha256 " + r["file_sha256"], "row sha256  " + r["row_sha256"]]
    if r["ref"]:
        out.append("bank ref    " + r["ref"])
    return "\n".join(out + ["raw         " + r["raw"].replace("\n", "\n            ")])


def cmd_init(a, out):
    existed = Path(a.vault).exists() if a.vault else False
    v = Vault(a.vault, create=True)
    return {"vault": str(v.path), "created": not existed}, ("Vault already exists at %s" if existed else "Vault created at %s") % v.path, 0


def cmd_import(a, out):
    mapping = dict(m.split("=", 1) for m in a.map or [])
    v = Vault(a.vault, create=True)
    r = v.import_file(a.file, a.account, a.kind, mapping or None)
    text = ["%s: %d entries added from %s (%s)" % (r["account"], r["added"], r["file"], r["kind"]), "source sha256 %s…" % r["sha256"][:12]]
    if r["statement_balance"] is not None:
        text.append("statement balance %s as of %s" % (money(r["statement_balance"]), r["statement_date"]))
    for line, why in r["skipped"]:
        text.append("skipped line %d: %s" % (line, why))
    if r["possible_duplicates"]:
        text.append("%d entries look like ones already in the vault. Run `pennyvitre audit` to list them." % r["possible_duplicates"])
    return r, "\n".join(text), 0


def cmd_search(a, out):
    rows = Vault(a.vault).search(" ".join(a.words), a.account, a.period, a.since, a.until, a.limit)
    return rows, "\n".join(_row(e) for e in rows) if rows else "Nothing matches.", 0 if rows else 1


def cmd_show(a, out):
    e = Vault(a.vault).entry(a.id)
    if not e:
        return {"error": "no entry %r" % a.id}, "No entry %r." % a.id, 1
    return e, _show(e), 0


def cmd_accounts(a, out):
    rows = Vault(a.vault).accounts()
    return rows, "\n".join("%-12s %-7s %5d entries  net %12s  %s to %s" % (r["account"], r["kind"], r["entries"], r["net_text"], r["first"], r["last"]) for r in rows) or "No accounts yet.", 0


def cmd_periods(a, out):
    rows = Vault(a.vault).periods(a.account)
    return rows, "\n".join("%s  %-10s  in %12s  out %12s  net %12s" % (r["period"], r["account"], r["in_text"], r["out_text"], r["net_text"]) for r in rows) or "No entries yet.", 0


def cmd_audit(a, out):
    r = Vault(a.vault).audit()
    text = []
    for s in r["sources"]:
        if s["state"] == "ok":
            text.append("[ok] %s: %d entries" % (s["file"], s["entries"]))
        elif s["state"] == "missing":
            text.append("[MISSING] %s: the file is no longer at %s" % (s["file"], s["path"]))
        else:
            text.append("[CHANGED] %s: %d of %d entries differ" % (s["file"], len(s["changed"]), s["entries"]))
            for c in s["changed"]:
                text += ["  line %d  %s" % (c["line"], c["id"]), "    stored   " + c["stored"].replace("\n", " "), "    on disk  " + c["on_disk"].replace("\n", " ")]
            if not s["changed"]:
                text.append("  every stored row is still there; something else in the file changed")
    if r["possible_duplicates"]:
        text.append("%d possible duplicates across overlapping exports:" % len(r["possible_duplicates"]))
        text += ["  %s = %s  %s %s %s" % (d["id"], d["same_as"], d["date"], money(d["amount"]), d["text"]) for d in r["possible_duplicates"][:20]]
    text.append("Everything matches." if r["ok"] else "Audit found problems.")
    return r, "\n".join(text), 0 if r["ok"] else 2


def cmd_reconcile(a, out):
    opening = None
    if a.opening is not None:
        from .importers import parse_amount
        opening = parse_amount(a.opening)
    r = Vault(a.vault).reconcile(a.account, a.expect, opening, a.as_of)
    text = []
    for c in r["running"]:
        text.append("running balance in %s: %d rows, %s" % (c["file"], c["rows"], c["order"] + ", unbroken" if c["state"] == "unbroken" else "BREAKS at line %d" % c["line"]))
    if not r["running"]:
        text.append("no running balance column to check in %s" % a.account)
    if "expected" in r:
        text.append("%sentries add up to %s, expected %s, difference %s" % ("as of %s: " % r["as_of"] if r.get("as_of") else "", r["adds_up_to_text"], r["expected_text"], r["difference_text"]))
    else:
        text.append("entries sum to %s" % r["sum_text"])
    return r, "\n".join(text), 0 if r["ok"] else 2


def cmd_stats(a, out):
    r = Vault(a.vault).stats()
    return r, "vault    %s\nentries  %d in %d files, %d accounts\nrange    %s to %s" % (r["vault"], r["entries"], r["sources"], r["accounts"], r["first"], r["last"]), 0


def cmd_keys(a, out):
    v = Vault(a.vault)
    if a.action == "new":
        r = seal.new_keys(v, _passphrase(confirm=True), a.force)
        return r, "Key pair created (%s).\npublic key  %s\nsecret key  %s (encrypted with your passphrase; there is no recovery)" % (seal.slhdsa.NAME, r["public_key"], r["key_file"]), 0
    r = seal.show_keys(v)
    return r, "algorithm   %s\npublic key  %s\nfile        %s" % (r["algorithm"], r["public_key"], r["pub_file"]), 0


def cmd_seal(a, out):
    v = Vault(a.vault)
    if not a.json:
        print("Signing with %s. In plain Python this takes a few seconds…" % seal.slhdsa.NAME, file=sys.stderr)
    r = seal.make_seal(v, _passphrase(), a.out)
    return r, "Sealed %d entries.\nroot       %s\nsignature  %d bytes\nfile       %s" % (r["entries"], r["root"], len(r["signature"]) // 2, r["file"]), 0


def cmd_prove(a, out):
    r = seal.make_proof(Vault(a.vault), a.id, a.out)
    return r, "Proof written to %s\nIt holds this one entry, %d sibling hashes and the seal. No other entry is in it." % (r["out"], len(r["path"])), 0


def cmd_verify(a, out):
    r = seal.verify_file(a.file, a.pub, Vault(a.vault) if a.against_vault else None)
    names = {"signature": "signature is valid", "entry_in_root": "entry leads to the sealed root", "raw_matches": "raw line matches its hash",
             "signed_by_that_key": "signed by the given public key", "vault_matches": "vault still matches the seal"}
    text = ["%s of %s entries, created %s" % (r["kind"], r["entries"], r["created"])] + ["  [%s] %s" % ("ok" if ok else "FAIL", names[k]) for k, ok in r["checks"].items()]
    if r.get("entry"):
        e = r["entry"]; text.append("  entry  %s  %s  %s  %s" % (e["date"], money(e["amount"]), e["account"], e["text"]))
    return r, "\n".join(text + ["valid" if r["ok"] else "NOT valid"]), 0 if r["ok"] else 2


def cmd_anchor(a, out):
    r = seal.anchor_info(a.file)
    sig = seal.verify_file(a.file)["checks"].get("signature")
    if not sig:
        return r, "The signature in %s is not valid. A broken seal is not worth anchoring." % a.file, 2
    return r, "\n".join(["What goes on Robinhood Chain (hashes only, no statement data):",
                         "  root     " + r["root"], "  key      " + r["key"] + "  (SHA-256 of the public key)", "  entries  %d" % r["entries"], "",
                         "Pennyvitre does not go online. Open this link and anchor it with your own wallet:", "  " + r["url"]]), 0


def cmd_mcp(a, out):
    mcp.serve(Vault(a.vault))
    return None, None, 0


def cmd_demo(a, out):
    """A guided run on made-up statements in a throwaway folder. The real vault is never opened."""
    tmp = Path(a.keep) if a.keep else Path(tempfile.mkdtemp(prefix="pennyvitre-demo-"))
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "checking.csv").write_text(demo_data.CHECKING_CSV, encoding="utf-8", newline="\n")
    (tmp / "card.qfx").write_text(demo_data.CARD_QFX, encoding="utf-8", newline="\n")
    vault = str(tmp / "vault.db")
    if Path(vault).exists():
        Path(vault).unlink()
    code = 0

    def run(*args):
        print("$ pennyvitre " + " ".join(args))
        rc = main(list(args) + ["--vault", vault]); print(); return rc

    print("Made-up statements in %s\n" % tmp)
    run("import", str(tmp / "checking.csv"), "--account", "checking")
    run("import", str(tmp / "card.qfx"), "--account", "card", "--kind", "card")
    print("# Ask a question. Every hit points at a file and a line.")
    run("search", "streamly")
    first = Vault(vault).search("streamly", period="2026-11")[0]["id"]
    run("show", first)
    run("reconcile", "--account", "checking", "--expect", "5480.57")
    run("reconcile", "--account", "card", "--expect", "statement")
    print("# Someone edits the CSV after import: rent 1450.00 becomes 1405.00.")
    f = tmp / "checking.csv"
    f.write_text(f.read_text(encoding="utf-8").replace('"RENT NOVEMBER, FLAT 4B",-1450.00', '"RENT NOVEMBER, FLAT 4B",-1405.00'), encoding="utf-8", newline="\n")
    if run("audit") != 2:
        code = 1
    print("The audit caught it." if code == 0 else "The audit did NOT catch it. Please report this.")
    return None, None, code


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--vault", help="path of the vault file (default: ~/.pennyvitre/vault.db or $PENNYVITRE_HOME/vault.db)")
    common.add_argument("--json", action="store_true", help="print the result as JSON")
    p = argparse.ArgumentParser(prog="pennyvitre", description="A local vault for bank statements. Every answer carries the line it came from.")
    p.add_argument("--version", action="version", version="pennyvitre " + __version__)
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    def add(name, fn, help_):
        s = sub.add_parser(name, help=help_, parents=[common]); s.set_defaults(fn=fn); return s

    add("init", cmd_init, "create the vault, or report that it exists")
    s = add("import", cmd_import, "import a CSV, OFX or QFX statement")
    s.add_argument("file"); s.add_argument("--account", required=True); s.add_argument("--kind", choices=KINDS, default="bank")
    s.add_argument("--map", action="append", metavar="ROLE=COLUMN", help="name a column yourself: date, text, amount, debit, credit, balance")
    s = add("search", cmd_search, "full-text search; no words lists the latest entries")
    s.add_argument("words", nargs="*"); s.add_argument("--account"); s.add_argument("--period", metavar="YYYY-MM"); s.add_argument("--since"); s.add_argument("--until")
    s.add_argument("--limit", type=int, default=20)
    s = add("show", cmd_show, "one entry and its receipt"); s.add_argument("id")
    add("accounts", cmd_accounts, "accounts with entry count, net total and date range")
    s = add("periods", cmd_periods, "money in and out per month"); s.add_argument("--account")
    add("audit", cmd_audit, "re-hash every source file and compare each stored row with the bytes on disk")
    s = add("reconcile", cmd_reconcile, "check running balances and totals")
    s.add_argument("--account", required=True); s.add_argument("--expect", metavar="AMOUNT|statement"); s.add_argument("--opening"); s.add_argument("--as-of", dest="as_of")
    add("stats", cmd_stats, "vault path, counts and date range")
    s = add("keys", cmd_keys, "create or show your signing key pair"); s.add_argument("action", choices=("new", "show")); s.add_argument("--force", action="store_true")
    s = add("seal", cmd_seal, "sign a Merkle root of every entry with SLH-DSA"); s.add_argument("-o", "--out")
    s = add("prove", cmd_prove, "write one entry, its Merkle path and the newest seal to a proof file"); s.add_argument("id"); s.add_argument("-o", "--out")
    s = add("verify", cmd_verify, "check a seal or a proof; needs no key")
    s.add_argument("file"); s.add_argument("--pub", help="a pennyvitre.pub file: also check who signed"); s.add_argument("--against-vault", action="store_true")
    s = add("anchor", cmd_anchor, "print what a seal puts on Robinhood Chain, and the link to anchor it"); s.add_argument("file")
    add("mcp", cmd_mcp, "run the read-only MCP server on stdio")
    s = add("demo", cmd_demo, "a guided run on made-up statements in a throwaway folder"); s.add_argument("--keep", metavar="DIR")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    a = build_parser().parse_args(argv)
    try:
        data, text, code = a.fn(a, sys.stdout)
    except VaultError as e:
        if a.json:
            print(json.dumps({"error": str(e)}))
        else:
            print("pennyvitre: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:                                 # pragma: no cover
        return 130
    if data is None and text is None:
        return code
    print(json.dumps(data, ensure_ascii=False, indent=2) if a.json else text)
    return code
