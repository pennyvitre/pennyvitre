"""The vault: one SQLite file holding every imported line, word for word, with where it came from."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from . import importers

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sources(
  id INTEGER PRIMARY KEY, path TEXT NOT NULL, name TEXT NOT NULL, sha256 TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
  account TEXT NOT NULL, account_kind TEXT NOT NULL, imported_at TEXT NOT NULL, statement_balance INTEGER, statement_date TEXT);
CREATE TABLE IF NOT EXISTS entries(
  id TEXT PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES sources(id), account TEXT NOT NULL, date TEXT NOT NULL,
  amount INTEGER NOT NULL, balance INTEGER, text TEXT NOT NULL, raw TEXT NOT NULL, line_start INTEGER NOT NULL, line_end INTEGER NOT NULL,
  row_sha256 TEXT NOT NULL, ref TEXT, seq INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS entries_date ON entries(date);
CREATE INDEX IF NOT EXISTS entries_account ON entries(account, date);
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(id UNINDEXED, text, tokenize='unicode61 remove_diacritics 2');
"""
FORMAT = "1"
KINDS = ("bank", "card", "broker", "wallet", "cash", "other")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def money(cents: int) -> str:
    a = abs(cents)
    return ("-" if cents < 0 else "") + "{:,}.{:02d}".format(a // 100, a % 100)


def default_path() -> Path:
    home = os.environ.get("PENNYVITRE_HOME")
    return (Path(home) if home else Path.home() / ".pennyvitre") / "vault.db"


def _lines(data: bytes) -> list[str]:
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(enc).splitlines()
        except UnicodeDecodeError:
            continue
    return []


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, path: str | os.PathLike | None = None, create: bool = False, readonly: bool = False):
        self.path = Path(path) if path else default_path()
        if not self.path.exists() and not create:
            raise VaultError("no vault at %s. Run `pennyvitre init` first." % self.path)
        if readonly:
            self.db = sqlite3.connect("file:%s?mode=ro" % self.path.as_posix(), uri=True)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.path)
            self.db.executescript(SCHEMA)
            self.db.execute("INSERT OR IGNORE INTO meta VALUES('format', ?)", (FORMAT,))
            self.db.commit()
        self.db.row_factory = sqlite3.Row

    def close(self):
        self.db.close()

    # ------------------------------------------------------------ import

    def import_file(self, file: str | os.PathLike, account: str, kind: str = "bank", mapping: dict | None = None) -> dict:
        p = Path(file)
        try:
            data = p.read_bytes()
        except OSError as e:
            raise VaultError("cannot read %s: %s" % (p, e.strerror or e)) from e
        digest = sha256(data)
        if self.db.execute("SELECT 1 FROM sources WHERE sha256=?", (digest,)).fetchone():
            raise VaultError("%s is already in the vault (same file, sha256 %s…)" % (p.name, digest[:8]))
        try:
            parsed = importers.read_statement(p.name, data, mapping)
        except importers.ImportError_ as e:
            raise VaultError("%s: %s" % (p.name, e)) from e
        cur = self.db.execute("INSERT INTO sources(path,name,sha256,kind,account,account_kind,imported_at,statement_balance,statement_date) VALUES(?,?,?,?,?,?,?,?,?)",
                              (str(p.resolve()), p.name, digest, parsed.kind, account, kind, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               parsed.statement_balance, parsed.statement_date))
        sid = cur.lastrowid
        for seq, r in enumerate(parsed.rows):
            row_hash = sha256(r.raw.encode("utf-8"))
            eid = "e_" + sha256(("%s:%d:%s" % (digest, r.line_start, row_hash)).encode())[:16]
            self.db.execute("INSERT INTO entries VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (eid, sid, account, r.date, r.amount, r.balance, r.text, r.raw, r.line_start, r.line_end, row_hash, r.ref, seq))
            self.db.execute("INSERT INTO fts(id, text) VALUES(?, ?)", (eid, r.text))
        self.db.commit()
        # the same transaction arriving again in an overlapping export
        dup = self.db.execute("""SELECT COUNT(*) FROM entries a JOIN entries b ON a.account=b.account AND a.date=b.date AND a.amount=b.amount AND a.text=b.text
                                 AND a.source_id=? AND b.source_id<>?""", (sid, sid)).fetchone()[0]
        return {"file": p.name, "account": account, "kind": parsed.kind, "added": len(parsed.rows), "skipped": parsed.skipped, "sha256": digest,
                "statement_balance": parsed.statement_balance, "statement_date": parsed.statement_date, "possible_duplicates": dup}

    # ------------------------------------------------------------ read

    def _entry(self, r: sqlite3.Row) -> dict:
        return {"id": r["id"], "date": r["date"], "amount": r["amount"], "amount_text": money(r["amount"]), "account": r["account"], "text": r["text"],
                "receipt": {"file": r["name"], "path": r["path"], "line_start": r["line_start"], "line_end": r["line_end"], "file_sha256": r["sha256"],
                            "row_sha256": r["row_sha256"], "raw": r["raw"], "ref": r["ref"]}}

    _SELECT = "SELECT e.*, s.name, s.path, s.sha256 FROM entries e JOIN sources s ON s.id=e.source_id"

    def search(self, words: str = "", account: str | None = None, period: str | None = None, since: str | None = None, until: str | None = None, limit: int = 20) -> list[dict]:
        where, args = [], []
        terms = re.findall(r"[\w]+", words or "", flags=re.UNICODE)
        if terms:
            where.append("e.id IN (SELECT id FROM fts WHERE fts MATCH ?)")
            args.append(" ".join('"%s"*' % t for t in terms))
        if account:
            where.append("e.account=?"); args.append(account)
        if period:
            where.append("substr(e.date,1,7)=?"); args.append(period)
        if since:
            where.append("e.date>=?"); args.append(since if len(since) > 7 else since + "-01")
        if until:
            where.append("e.date<=?"); args.append(until if len(until) > 7 else until + "-31")
        sql = self._SELECT + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY e.date DESC, e.seq DESC LIMIT ?"
        return [self._entry(r) for r in self.db.execute(sql, args + [max(1, min(int(limit), 500))])]

    def entry(self, entry_id: str) -> dict | None:
        r = self.db.execute(self._SELECT + " WHERE e.id=?", (entry_id,)).fetchone()
        return self._entry(r) if r else None

    def accounts(self) -> list[dict]:
        return [dict(r) | {"net_text": money(r["net"])} for r in self.db.execute(
            """SELECT e.account AS account, MAX(s.account_kind) AS kind, COUNT(*) AS entries, SUM(e.amount) AS net, MIN(e.date) AS first, MAX(e.date) AS last
               FROM entries e JOIN sources s ON s.id=e.source_id GROUP BY e.account ORDER BY e.account""")]

    def periods(self, account: str | None = None) -> list[dict]:
        sql = """SELECT substr(date,1,7) AS period, account, COUNT(*) AS entries, SUM(CASE WHEN amount>0 THEN amount ELSE 0 END) AS money_in,
                 SUM(CASE WHEN amount<0 THEN amount ELSE 0 END) AS money_out, SUM(amount) AS net FROM entries"""
        args = []
        if account:
            sql += " WHERE account=?"; args.append(account)
        return [dict(r) | {"in_text": money(r["money_in"]), "out_text": money(r["money_out"]), "net_text": money(r["net"])}
                for r in self.db.execute(sql + " GROUP BY period, account ORDER BY period, account", args)]

    def stats(self) -> dict:
        r = self.db.execute("SELECT COUNT(*) AS n, MIN(date) AS first, MAX(date) AS last FROM entries").fetchone()
        return {"vault": str(self.path), "format": FORMAT, "entries": r["n"], "sources": self.db.execute("SELECT COUNT(*) FROM sources").fetchone()[0],
                "accounts": self.db.execute("SELECT COUNT(DISTINCT account) FROM entries").fetchone()[0], "first": r["first"], "last": r["last"]}

    # ------------------------------------------------------------ audit

    def audit(self) -> dict:
        """Re-read every source file and compare each stored row with the bytes on disk."""
        out = []
        for s in self.db.execute("SELECT * FROM sources ORDER BY id"):
            n = self.db.execute("SELECT COUNT(*) FROM entries WHERE source_id=?", (s["id"],)).fetchone()[0]
            item = {"file": s["name"], "path": s["path"], "entries": n, "state": "ok", "changed": []}
            try:
                data = Path(s["path"]).read_bytes()
            except OSError:
                item["state"] = "missing"; out.append(item); continue
            if sha256(data) != s["sha256"]:
                item["state"] = "changed"
                lines = _lines(data)
                for e in self.db.execute("SELECT * FROM entries WHERE source_id=? ORDER BY seq", (s["id"],)):
                    now = "\n".join(lines[e["line_start"] - 1:e["line_end"]])
                    if s["kind"] == "ofx":
                        now = now.rstrip()
                    if sha256(now.encode("utf-8")) != e["row_sha256"]:
                        item["changed"].append({"id": e["id"], "line": e["line_start"], "stored": e["raw"], "on_disk": now})
            out.append(item)
        dups = [dict(r) for r in self.db.execute(
            """SELECT a.id AS id, b.id AS same_as, a.account AS account, a.date AS date, a.amount AS amount, a.text AS text FROM entries a JOIN entries b
               ON a.account=b.account AND a.date=b.date AND a.amount=b.amount AND a.text=b.text AND a.source_id>b.source_id LIMIT 200""")]
        return {"ok": all(i["state"] == "ok" for i in out), "sources": out, "possible_duplicates": dups}

    # ------------------------------------------------------------ reconcile

    def reconcile(self, account: str, expect: str | int | None = None, opening: int | None = None, as_of: str | None = None) -> dict:
        srcs = list(self.db.execute("SELECT * FROM sources WHERE account=? ORDER BY id", (account,)))
        if not srcs:
            raise VaultError("no account named %r" % account)
        checks, ok = [], True
        for s in srcs:
            rows = list(self.db.execute("SELECT * FROM entries WHERE source_id=? AND balance IS NOT NULL ORDER BY seq", (s["id"],)))
            if len(rows) < 2:
                continue
            for order, seq in (("oldest-first", rows), ("newest-first", rows[::-1])):
                broke = next((b["line_start"] for a, b in zip(seq, seq[1:]) if a["balance"] + b["amount"] != b["balance"]), None)
                if broke is None:
                    break
            if broke is None:
                checks.append({"file": s["name"], "rows": len(rows), "order": order, "state": "unbroken", "opening": seq[0]["balance"] - seq[0]["amount"], "closing": seq[-1]["balance"]})
            else:
                ok = False
                first = next(b["line_start"] for a, b in zip(rows, rows[1:]) if a["balance"] + b["amount"] != b["balance"])
                checks.append({"file": s["name"], "rows": len(rows), "state": "broken", "line": first})
        args = [account] + ([as_of] if as_of else [])
        total = self.db.execute("SELECT COALESCE(SUM(amount),0) FROM entries WHERE account=?" + (" AND date<=?" if as_of else ""), args).fetchone()[0]
        result = {"account": account, "running": checks, "sum": total, "sum_text": money(total)}
        if expect is not None:
            if expect == "statement":
                st = self.db.execute("SELECT statement_balance, statement_date FROM sources WHERE account=? AND statement_balance IS NOT NULL ORDER BY statement_date DESC LIMIT 1", (account,)).fetchone()
                if not st:
                    raise VaultError("no statement balance is stored for %r. Pass --expect AMOUNT." % account)
                expected, result["as_of"] = st["statement_balance"], st["statement_date"]
            else:
                expected = expect if isinstance(expect, int) else importers.parse_amount(str(expect))
            if opening is None:
                opening = next((c["opening"] for c in checks if c.get("state") == "unbroken"), 0)
            got = opening + total
            result.update({"opening": opening, "expected": expected, "adds_up_to": got, "difference": got - expected,
                           "expected_text": money(expected), "adds_up_to_text": money(got), "difference_text": money(got - expected)})
            ok = ok and got == expected
        result["ok"] = ok
        return result

    # ------------------------------------------------------------ for seals

    def leaves(self) -> list[dict]:
        """Every entry in a fixed order, in the exact shape that gets hashed into a seal."""
        return [{"id": r["id"], "account": r["account"], "date": r["date"], "amount": r["amount"], "text": r["text"], "file_sha256": r["sha256"],
                 "line_start": r["line_start"], "line_end": r["line_end"], "row_sha256": r["row_sha256"]}
                for r in self.db.execute(self._SELECT + " ORDER BY e.id")]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
