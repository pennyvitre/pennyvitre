"""Run with:  python -m unittest discover -s tests -v   (from the tool folder, with src on PYTHONPATH)

The whole suite runs with the network blocked: any socket call fails the test that made it.
"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pennyvitre import demo, importers, mcp, seal  # noqa: E402
from pennyvitre.cli import main  # noqa: E402
from pennyvitre.pq import slhdsa  # noqa: E402
from pennyvitre.vault import Vault, VaultError, money  # noqa: E402

os.environ["PENNYVITRE_PASSPHRASE"] = "test passphrase"
_PK, _SK = slhdsa.keygen(bytes(range(48)))             # one key for the whole run; keygen takes about a second


def _blocked(*a, **k):
    raise AssertionError("the code tried to use the network")


socket.socket = _blocked                                # type: ignore[assignment]
socket.create_connection = _blocked                     # type: ignore[assignment]
socket.getaddrinfo = _blocked                           # type: ignore[assignment]


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="pg-test-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.vault = str(self.dir / "vault.db")
        self.csv = self.dir / "checking.csv"; self.csv.write_text(demo.CHECKING_CSV, encoding="utf-8", newline="\n")
        self.qfx = self.dir / "card.qfx"; self.qfx.write_text(demo.CARD_QFX, encoding="utf-8", newline="\n")

    def load(self):
        self.assertEqual(run("import", str(self.csv), "--account", "checking", "--vault", self.vault)[0], 0)
        self.assertEqual(run("import", str(self.qfx), "--account", "card", "--kind", "card", "--vault", self.vault)[0], 0)
        return Vault(self.vault)

    def write(self, name, text):
        p = self.dir / name; p.write_text(text, encoding="utf-8", newline="\n"); return p


class Amounts(unittest.TestCase):
    def test_formats(self):
        for s, want in {"1,234.56": 123456, "1.234,56": 123456, "(12.00)": -1200, "12.00-": -1200, "-17,99": -1799, "3200": 320000, "1,234": 123400,
                        "1.234": 123400, "+5.5": 550, "$ 10.00": 1000, "Rp 15.000,00": 1500000, "1'234.50": 123450, "\u22123.10": -310, "0,05": 5}.items():
            self.assertEqual(importers.parse_amount(s), want, s)

    def test_refused(self):
        for s in ("", "abc", "12.345.67x", "1.2.3,4,5a", "0.125", "12.3456"):
            with self.assertRaises(ValueError, msg=s):
                importers.parse_amount(s)

    def test_money(self):
        self.assertEqual(money(-123456), "-1,234.56"); self.assertEqual(money(5), "0.05"); self.assertEqual(money(0), "0.00")

    def test_exact_integers(self):
        # 0.1 + 0.2 must be exactly 0.30: amounts never pass through a float
        self.assertEqual(importers.parse_amount("0.10") + importers.parse_amount("0.20"), 30)


class Dates(unittest.TestCase):
    def test_formats(self):
        for s, want in {"2026-11-05": "2026-11-05", "20261105": "2026-11-05", "05 Nov 2026": "2026-11-05", "5 November 2026": "2026-11-05", "Nov 5, 2026": "2026-11-05",
                        "05-Des-2026": "2026-12-05", "3 März 2026": "2026-03-03", "2026/01/09": "2026-01-09", "2026-11-05T10:00:00": "2026-11-05"}.items():
            self.assertEqual(importers.parse_date(s), want, s)

    def test_day_month_order_is_decided_per_file(self):
        self.assertTrue(importers.decide_day_first(["05/11/2026", "25/11/2026"]))
        self.assertFalse(importers.decide_day_first(["11/05/2026", "11/25/2026"]))
        self.assertEqual(importers.parse_date("11/25/2026", day_first=False), "2026-11-25")

    def test_impossible_date(self):
        with self.assertRaises(ValueError):
            importers.parse_date("2026-02-31")


class Csv(Base):
    def test_demo_file(self):
        p = importers.read_csv(demo.CHECKING_CSV)
        self.assertEqual(len(p.rows), 10); self.assertEqual(p.rows[7].amount, -1799); self.assertEqual(p.rows[7].line_start, 9)
        self.assertEqual(p.rows[7].raw, '2026-11-05,"STREAMLY SUBSCRIPTION, MONTHLY",-17.99,5583.02')

    def test_semicolon_european_debit_credit(self):
        p = importers.read_csv("Buchungstag;Verwendungszweck;Soll;Haben;Saldo\n05.11.2026;Miete November;1.450,00;;3.550,00\n06.11.2026;Gehalt;;3.200,00;6.750,00\n")
        self.assertEqual([(r.date, r.amount, r.balance) for r in p.rows], [("2026-11-05", -145000, 355000), ("2026-11-06", 320000, 675000)])

    def test_indonesian_headers(self):
        p = importers.read_csv("Tanggal,Keterangan,Mutasi,Saldo\n05/11/2026,BIAYA ADMIN,-15.000,985.000\n")
        self.assertEqual((p.rows[0].date, p.rows[0].amount, p.rows[0].text), ("2026-11-05", -1500000, "BIAYA ADMIN"))

    def test_preamble_lines_before_header(self):
        p = importers.read_csv("Account 1234\nExported 2026-12-01\n\nDate,Description,Amount\n2026-11-05,COFFEE,-3.50\n")
        self.assertEqual(p.rows[0].line_start, 5)

    def test_quoted_field_spanning_lines_keeps_range(self):
        p = importers.read_csv('Date,Description,Amount\n2026-11-05,"TWO\nLINES",-3.50\n2026-11-06,NEXT,-1.00\n')
        self.assertEqual((p.rows[0].line_start, p.rows[0].line_end, p.rows[1].line_start), (2, 3, 4))
        self.assertEqual(p.rows[0].raw, '2026-11-05,"TWO\nLINES",-3.50')

    def test_bad_rows_are_listed_not_guessed(self):
        p = importers.read_csv("Date,Description,Amount\n2026-11-05,OK,-3.50\nnot a date,X,-1.00\n2026-11-07,Y,twelve\n")
        self.assertEqual(len(p.rows), 1); self.assertEqual([l for l, _ in p.skipped], [3, 4])

    def test_unsigned_amount_with_direction_column_is_refused(self):
        with self.assertRaises(importers.ImportError_):
            importers.read_csv("Datum;Naam / Omschrijving;Af Bij;Bedrag\n05-11-2026;Huur;Af;1450,00\n")

    def test_no_header(self):
        with self.assertRaises(importers.ImportError_):
            importers.read_csv("hello,world\n1,2\n")

    def test_map_option(self):
        p = importers.read_csv("When,What,How much\n2026-11-05,COFFEE,-3.50\n", {"date": "When", "text": "What", "amount": "How much"})
        self.assertEqual((p.rows[0].amount, p.rows[0].text), (-350, "COFFEE"))

    def test_pdf_is_refused_plainly(self):
        with self.assertRaises(importers.ImportError_):
            importers.read_statement("s.pdf", b"%PDF-1.7 ...")

    def test_random_bytes_never_crash(self):
        import random
        rnd = random.Random(7)
        for _ in range(300):
            data = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 400)))
            try:
                importers.read_statement("x.csv", data)
            except importers.ImportError_:
                pass


class Ofx(Base):
    def test_sgml(self):
        p = importers.read_ofx(demo.CARD_QFX)
        self.assertEqual(len(p.rows), 6); self.assertEqual(sum(r.amount for r in p.rows), -1740)
        self.assertEqual((p.statement_balance, p.statement_date, p.rows[0].ref), (-1740, "2026-11-30", "C2026110201"))
        self.assertTrue(p.rows[0].raw.startswith("<STMTTRN>") and p.rows[0].raw.endswith("</STMTTRN>"))

    def test_xml_form(self):
        x = "<OFX><BANKTRANLIST><STMTTRN><DTPOSTED>20261105120000</DTPOSTED><TRNAMT>-3.50</TRNAMT><FITID>1</FITID><NAME>COFFEE</NAME><MEMO>shop 4</MEMO></STMTTRN></BANKTRANLIST></OFX>"
        p = importers.read_ofx(x)
        self.assertEqual((p.rows[0].date, p.rows[0].amount, p.rows[0].text), ("2026-11-05", -350, "COFFEE shop 4"))


class VaultTests(Base):
    def test_import_search_show(self):
        v = self.load()
        hits = v.search("streamly")
        self.assertEqual([h["amount"] for h in hits], [-1799, -1599])
        r = hits[0]["receipt"]
        self.assertEqual((r["file"], r["line_start"]), ("checking.csv", 9))
        self.assertEqual(r["row_sha256"], hashlib.sha256(r["raw"].encode()).hexdigest())
        self.assertEqual(r["file_sha256"], hashlib.sha256(self.csv.read_bytes()).hexdigest())
        self.assertEqual(v.entry(hits[0]["id"])["text"], "STREAMLY SUBSCRIPTION, MONTHLY")
        self.assertEqual(len(v.search("", period="2026-10")), 5)
        self.assertEqual(len(v.search("rent", since="2026-11")), 1)
        self.assertEqual(v.search("nothing-like-this"), [])

    def test_same_file_twice_is_refused(self):
        self.load()
        code, _, err = run("import", str(self.csv), "--account", "checking", "--vault", self.vault)
        self.assertEqual(code, 1); self.assertIn("already in the vault", err)

    def test_accounts_periods_stats(self):
        v = self.load()
        self.assertEqual({a["account"]: (a["entries"], a["net"]) for a in v.accounts()}, {"card": (6, -1740), "checking": (10, 326827)})
        nov = [p for p in v.periods("checking") if p["period"] == "2026-11"][0]
        self.assertEqual((nov["money_in"], nov["money_out"]), (320000, -157044))
        self.assertEqual(v.stats()["entries"], 16)

    def test_audit_ok_changed_missing(self):
        v = self.load()
        self.assertTrue(v.audit()["ok"]); self.assertEqual(run("audit", "--vault", self.vault)[0], 0)
        self.csv.write_text(demo.CHECKING_CSV.replace("-1450.00,5601.01", "-1405.00,5601.01"), encoding="utf-8", newline="\n")
        a = v.audit(); src = a["sources"][0]
        self.assertFalse(a["ok"]); self.assertEqual((src["state"], [c["line"] for c in src["changed"]]), ("changed", [8]))
        self.assertEqual(run("audit", "--vault", self.vault)[0], 2)
        self.csv.unlink()
        self.assertEqual(v.audit()["sources"][0]["state"], "missing")

    def test_audit_notices_a_changed_ofx_row(self):
        v = self.load()
        self.qfx.write_text(demo.CARD_QFX.replace("<TRNAMT>-6.40", "<TRNAMT>-9.40"), encoding="utf-8", newline="\n")
        src = v.audit()["sources"][1]
        self.assertEqual((src["state"], len(src["changed"])), ("changed", 1))

    def test_reconcile(self):
        v = self.load()
        r = v.reconcile("checking", "5480.57")
        self.assertTrue(r["ok"]); self.assertEqual((r["opening"], r["difference"], r["running"][0]["state"]), (221230, 0, "unbroken"))
        self.assertEqual(v.reconcile("checking", "5000.00")["difference"], 48057)
        self.assertEqual(run("reconcile", "--account", "checking", "--expect", "5000.00", "--vault", self.vault)[0], 2)
        self.assertTrue(v.reconcile("card", "statement")["ok"])
        with self.assertRaises(VaultError):
            v.reconcile("nope")

    def test_reconcile_finds_broken_running_balance(self):
        p = self.write("b.csv", "Date,Description,Amount,Balance\n2026-11-01,A,-10.00,90.00\n2026-11-02,B,-10.00,85.00\n2026-11-03,C,-5.00,80.00\n")
        v = Vault(self.vault, create=True); v.import_file(p, "x")
        r = v.reconcile("x")
        self.assertFalse(r["ok"]); self.assertEqual((r["running"][0]["state"], r["running"][0]["line"]), ("broken", 3))

    def test_newest_first_export(self):
        p = self.write("n.csv", "Date,Description,Amount,Balance\n2026-11-03,C,-5.00,75.00\n2026-11-02,B,-10.00,80.00\n2026-11-01,A,-10.00,90.00\n")
        v = Vault(self.vault, create=True); v.import_file(p, "x")
        self.assertEqual(v.reconcile("x")["running"][0]["order"], "newest-first")

    def test_overlapping_exports_are_flagged(self):
        v = self.load()
        r = v.import_file(self.write("again.csv", "date,description,amount\n2026-11-05,\"STREAMLY SUBSCRIPTION, MONTHLY\",-17.99\n"), "checking")
        self.assertEqual(r["possible_duplicates"], 1); self.assertEqual(len(v.audit()["possible_duplicates"]), 1)

    def test_sql_is_never_built_from_input(self):
        v = self.load()
        self.assertEqual(v.search("'; DROP TABLE entries; --"), [])
        self.assertEqual(v.search("", account="x' OR '1'='1"), [])
        self.assertEqual(v.stats()["entries"], 16)

    def test_cli_json_and_missing_vault(self):
        self.load()
        code, out, _ = run("search", "rent", "--json", "--vault", self.vault)
        self.assertEqual(code, 0); self.assertEqual(len(json.loads(out)), 2)
        self.assertEqual(run("search", "zzz", "--vault", self.vault)[0], 1)
        self.assertEqual(run("stats", "--vault", str(self.dir / "none.db"))[0], 1)

    def test_demo_runs_and_catches_the_edit(self):
        code, out, _ = run("demo", "--keep", str(self.dir / "demo"))
        self.assertEqual(code, 0); self.assertIn("[CHANGED] checking.csv", out); self.assertIn("The audit caught it.", out)


class SlhDsa(unittest.TestCase):
    MSG = b"pennyvitre cross check"
    # a second, independent SLH-DSA implementation: set NOBLE_SLH_DSA to its slh-dsa.js (CI installs @noble/post-quantum)
    NOBLE = Path(os.environ.get("NOBLE_SLH_DSA") or Path(__file__).resolve().parents[3] / "AFTERSHOR/chain/node_modules/@noble/post-quantum/slh-dsa.js")

    def test_sizes_and_known_answer(self):
        self.assertEqual((slhdsa.SIG_BYTES, slhdsa.PK_BYTES, slhdsa.SK_BYTES), (7856, 32, 64))
        self.assertEqual(_PK.hex(), "202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682")
        sig = slhdsa.sign(self.MSG, _SK, randomize=False)
        # this exact signature was also produced, byte for byte, by @noble/post-quantum 0.5.4
        self.assertEqual(hashlib.sha256(sig).hexdigest(), "20ec2da8aa6f5552ec6537186eb9dbd2e4d4c64c8ad88281d7826a30d7059254")
        self.assertTrue(slhdsa.verify(self.MSG, sig, _PK))
        bad = bytearray(sig); bad[3000] ^= 1
        self.assertFalse(slhdsa.verify(self.MSG, bytes(bad), _PK))
        self.assertFalse(slhdsa.verify(self.MSG + b"!", sig, _PK))
        self.assertFalse(slhdsa.verify(self.MSG, sig, _PK, ctx=b"other"))
        self.assertFalse(slhdsa.verify(self.MSG, sig[:-1], _PK))
        self.assertFalse(slhdsa.verify(self.MSG, sig, _PK[:-1] + b"\x00"))

    @unittest.skipUnless(shutil.which("node") and NOBLE.exists(), "node or @noble/post-quantum not available")
    def test_against_noble(self):
        def node(*a):
            return subprocess.run(["node", str(Path(__file__).with_name("cross_check.mjs")), str(self.NOBLE), *a], capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(node("keygen", bytes(range(48)).hex()).split()[0], _PK.hex())
        theirs = bytes.fromhex(node("sign", self.MSG.hex(), _SK.hex()))
        self.assertTrue(slhdsa.verify(self.MSG, theirs, _PK))
        ours = slhdsa.sign(b"another message", _SK)                      # randomized
        self.assertEqual(node("verify", ours.hex(), b"another message".hex(), _PK.hex()), "ok")


class Seals(Base):
    def keyed(self):
        v = self.load()
        d = seal.keys_dir(v); d.mkdir()
        (d / "pennyvitre.key").write_text(json.dumps({"format": seal.KEY_FORMAT, "algorithm": slhdsa.NAME, "public_key": _PK.hex(), "secret": seal.wrap_secret(_SK, "test passphrase")}))
        (d / "pennyvitre.pub").write_text(json.dumps({"format": seal.KEY_FORMAT, "algorithm": slhdsa.NAME, "public_key": _PK.hex()}))
        return v

    def test_merkle(self):
        for n in (1, 2, 3, 5, 8, 13):
            leaves = [hashlib.sha256(bytes([i])).digest() for i in range(n)]
            levels = seal.merkle_levels(leaves)
            for i in range(n):
                self.assertEqual(seal.root_from_path(leaves[i], seal.merkle_path(levels, i)), levels[-1][0], (n, i))
            if n > 1:
                self.assertNotEqual(seal.root_from_path(hashlib.sha256(b"x").digest(), seal.merkle_path(levels, 0)), levels[-1][0])

    def test_key_wrapping(self):
        box = seal.wrap_secret(b"s" * 64, "right")
        self.assertEqual(seal.unwrap_secret(box, "right"), b"s" * 64)
        self.assertNotIn((b"s" * 64).hex(), json.dumps(box))
        with self.assertRaises(VaultError):
            seal.unwrap_secret(box, "wrong")

    def test_seal_prove_verify(self):
        v = self.keyed()
        self.assertEqual(run("seal", "--vault", self.vault)[0], 0)
        sfile = sorted((self.dir / "seals").glob("*.json"))[0]
        self.assertEqual(run("verify", str(sfile), "--against-vault", "--pub", str(self.dir / "keys/pennyvitre.pub"), "--vault", self.vault)[0], 0)
        eid = v.search("rent", period="2026-11")[0]["id"]
        pfile = str(self.dir / "rent.proof.json")
        self.assertEqual(run("prove", eid, "-o", pfile, "--vault", self.vault)[0], 0)
        proof = json.loads(Path(pfile).read_text(encoding="utf-8"))
        self.assertNotIn("STREAMLY", json.dumps(proof))                  # no other entry leaks into the proof
        r = seal.verify_file(pfile)
        self.assertTrue(r["ok"]); self.assertEqual(r["checks"], {"signature": True, "entry_in_root": True, "raw_matches": True})
        # a changed amount in the proof no longer leads to the sealed root
        proof["entry"]["amount"] = -140500; Path(pfile).write_text(json.dumps(proof))
        self.assertFalse(seal.verify_file(pfile)["ok"]); self.assertEqual(run("verify", pfile, "--vault", self.vault)[0], 2)
        # a changed root breaks the signature
        s = json.loads(sfile.read_text()); s["entries"] = 17; sfile.write_text(json.dumps(s))
        self.assertFalse(seal.verify_file(str(sfile))["checks"]["signature"])

    def test_anchor_prints_hashes_and_link_only(self):
        self.keyed()
        run("seal", "--vault", self.vault)
        sfile = str(sorted((self.dir / "seals").glob("*.json"))[0])
        code, out, _ = run("anchor", sfile, "--json", "--vault", self.vault)
        r = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(r["key"], "0x" + hashlib.sha256(_PK).hexdigest())
        self.assertEqual(r["entries"], 16)
        self.assertTrue(r["url"].startswith("https://pennyvitre.xyz/anchor#root=0x"))
        s = json.loads(Path(sfile).read_text()); s["entries"] = 15; Path(sfile).write_text(json.dumps(s))
        self.assertEqual(run("anchor", sfile, "--vault", self.vault)[0], 2)          # a tampered seal is refused
        with self.assertRaises(VaultError):
            seal.anchor_info(str(self.csv))

    def test_prove_refuses_after_the_vault_changed(self):
        v = self.keyed()
        run("seal", "--vault", self.vault)
        v.import_file(self.write("more.csv", "date,description,amount\n2026-12-01,NEW,-1.00\n"), "checking")
        code, _, err = run("prove", v.search("rent")[0]["id"], "--vault", self.vault)
        self.assertEqual(code, 1); self.assertIn("changed since the newest seal", err)
        sfile = sorted((self.dir / "seals").glob("*.json"))[0]
        self.assertFalse(seal.verify_file(str(sfile), vault=v)["checks"]["vault_matches"])

    def test_wrong_passphrase(self):
        self.keyed()
        os.environ["PENNYVITRE_PASSPHRASE"] = "nope"
        try:
            self.assertEqual(run("seal", "--vault", self.vault)[0], 1)
        finally:
            os.environ["PENNYVITRE_PASSPHRASE"] = "test passphrase"


class Mcp(Base):
    def ask(self, v, method, params=None, mid=1):
        return mcp.handle(v, {"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}})

    def test_handshake_and_tools(self):
        v = self.load()
        self.assertEqual(self.ask(v, "initialize")["result"]["serverInfo"]["name"], "pennyvitre")
        self.assertIsNone(mcp.handle(v, {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        names = [t["name"] for t in self.ask(v, "tools/list")["result"]["tools"]]
        self.assertEqual(names, ["search", "entry", "accounts", "periods", "audit", "reconcile", "stats"])
        self.assertEqual(self.ask(v, "nope")["error"]["code"], -32601)

    def test_no_tool_can_write(self):
        v = self.load()
        for name in ("import", "edit", "delete", "seal", "init", "write"):
            self.assertTrue(self.ask(v, "tools/call", {"name": name, "arguments": {}})["result"]["isError"])
        before = Path(self.vault).read_bytes()
        for t in mcp.TOOLS:
            args = {"id": "e_x"} if t["name"] == "entry" else {"account": "checking"} if t["name"] == "reconcile" else {}
            self.ask(v, "tools/call", {"name": t["name"], "arguments": args})
        self.assertEqual(Path(self.vault).read_bytes(), before)

    def test_search_returns_receipts_and_rejects_unknown_fields(self):
        v = self.load()
        r = self.ask(v, "tools/call", {"name": "search", "arguments": {"words": "streamly", "period": "2026-11"}})["result"]
        rows = json.loads(r["content"][0]["text"])
        self.assertEqual((rows[0]["amount_text"], rows[0]["receipt"]["file"], rows[0]["receipt"]["line_start"]), ("-17.99", "checking.csv", 9))
        self.assertTrue(self.ask(v, "tools/call", {"name": "search", "arguments": {"sql": "x"}})["result"]["isError"])
        self.assertTrue(self.ask(v, "tools/call", {"name": "search", "arguments": {"limit": "many"}})["result"]["isError"])
        big = self.ask(v, "tools/call", {"name": "search", "arguments": {"limit": 5000}})["result"]
        self.assertLessEqual(len(json.loads(big["content"][0]["text"])), mcp.MAX_RESULTS)

    def test_stdio_loop(self):
        v = self.load()
        out = io.StringIO()
        mcp.serve(v, io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\nnot json\n\n{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stats","arguments":{}}}\n'), out)
        replies = [json.loads(l) for l in out.getvalue().splitlines()]
        self.assertEqual([r.get("id") for r in replies], [1, None, 2]); self.assertEqual(replies[1]["error"]["code"], -32700)


class NoNetwork(unittest.TestCase):
    def test_no_networking_module_is_imported(self):
        src = Path(__file__).resolve().parents[1] / "src" / "pennyvitre"
        for f in src.rglob("*.py"):
            text = f.read_text(encoding="utf-8")
            for word in ("import socket", "urllib", "http.client", "import requests", "import ssl", "ftplib", "smtplib"):
                self.assertNotIn(word, text, "%s mentions %s" % (f.name, word))

    def test_no_dependencies(self):
        self.assertIn("dependencies = []", (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())


if __name__ == "__main__":
    unittest.main()
