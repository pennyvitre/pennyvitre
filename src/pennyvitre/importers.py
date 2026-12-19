"""Readers for bank exports. They return rows exactly as written; nothing is guessed.

Each reader yields `Row` objects and a list of `Skipped` rows with the reason, so a bad line is reported, never invented.
"""
from __future__ import annotations

import csv
import io
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation


@dataclass
class Row:
    date: str                 # ISO yyyy-mm-dd
    amount: int               # whole cents, signed
    text: str
    raw: str                  # the exact source text of this row
    line_start: int
    line_end: int
    balance: int | None = None
    ref: str | None = None


@dataclass
class Parsed:
    kind: str
    rows: list[Row] = field(default_factory=list)
    skipped: list[tuple[int, str]] = field(default_factory=list)       # (line, reason)
    statement_balance: int | None = None
    statement_date: str | None = None


class ImportError_(Exception):
    """The file cannot be read as a statement. The message says why."""


# ---------------------------------------------------------------- shared parsing

def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


# Header names in English, Indonesian, Dutch, German, French, Spanish, Italian and Portuguese.
_ALIASES = {
    "date": ["date", "posting date", "transaction date", "booking date", "value date", "posted", "tanggal", "tgl", "tanggal transaksi", "datum", "boekdatum",
             "buchungstag", "buchungsdatum", "valuta", "date operation", "date comptable", "fecha", "fecha operacion", "fecha valor", "data", "data operazione",
             "data contabile", "data lancamento", "data movimento"],
    "text": ["description", "details", "memo", "narrative", "payee", "name", "transaction", "particulars", "keterangan", "uraian", "deskripsi", "berita",
             "omschrijving", "naam omschrijving", "mededelingen", "verwendungszweck", "buchungstext", "beschreibung", "libelle", "designation", "concepto",
             "descripcion", "descrizione", "causale", "descricao", "historico"],
    "amount": ["amount", "value", "transaction amount", "jumlah", "nominal", "mutasi", "bedrag", "betrag", "umsatz", "montant", "importe", "importo", "valor", "montante"],
    "debit": ["debit", "debits", "withdrawal", "withdrawals", "paid out", "money out", "debet", "keluar", "af", "soll", "lastschrift", "sortie", "cargo", "debe",
              "addebiti", "uscite", "dare", "saidas"],
    "credit": ["credit", "credits", "deposit", "deposits", "paid in", "money in", "kredit", "masuk", "bij", "haben", "gutschrift", "entree", "abono", "haber",
               "accrediti", "entrate", "avere", "entradas"],
    "balance": ["balance", "running balance", "closing balance", "saldo", "saldo akhir", "kontostand", "solde", "saldo contabile"],
    "direction": ["af bij", "debit credit", "dc", "d c", "cr dr", "dr cr", "soll haben", "type", "jenis", "db cr"],
}
_LOOKUP = {name: role for role, names in _ALIASES.items() for name in names}

_MONTHS = {m: i + 1 for i, names in enumerate([
    "jan january januari januar janvier enero gennaio janeiro", "feb february februari februar fevrier febrero febbraio fevereiro",
    "mar march maret maart marz mars marzo marco", "apr april avril abril aprile", "may mei mai mayo maggio maio", "jun june juni juin junio giugno junho",
    "jul july juli juillet julio luglio julho", "aug august agustus augustus aout agosto", "sep sept september septembre septiembre settembre setembro",
    "oct october oktober okt octobre octubre ottobre outubro", "nov november novembre noviembre novembro", "dec december desember des dezember dez decembre diciembre dicembre dezembro"])
    for m in names.split()}


def parse_amount(s: str) -> int:
    """'1,234.56', '1.234,56', '(12.00)', '12.00-', '-17,99' -> whole cents. Raises ValueError when unsure."""
    t = s.strip().replace("\u2212", "-").replace("\u00a0", "").replace(" ", "")
    t = re.sub(r"^(rp|idr|usd|eur|gbp|[$€£])", "", t, flags=re.I)
    t = re.sub(r"(rp|idr|usd|eur|gbp|[$€£])$", "", t, flags=re.I)
    neg = False
    if t.startswith("(") and t.endswith(")"):
        neg, t = True, t[1:-1]
    if t.endswith("-"):
        neg, t = True, t[:-1]
    if t.startswith("-"):
        neg, t = not neg, t[1:]
    elif t.startswith("+"):
        t = t[1:]
    if not t or not re.fullmatch(r"[\d.,']+", t):
        raise ValueError("not an amount: %r" % s)
    t = t.replace("'", "")
    last = max(t.rfind("."), t.rfind(","))
    if last == -1:
        whole, frac = t, ""
    else:
        frac = t[last + 1:]
        if len(frac) == 3 and not (("." in t) and ("," in t)):
            # "1,234" or "1.234": a thousands separator, not three decimals. "0.125" is refused.
            if t[:last].strip("0") == "":
                raise ValueError("three decimals: %r" % s)
            whole, frac = t.replace(".", "").replace(",", ""), ""
        else:
            whole = re.sub(r"[.,]", "", t[:last])
    if len(frac.rstrip("0")) > 2:
        raise ValueError("more than two decimals: %r" % s)
    try:
        cents = int((Decimal(whole or "0") * 100 + Decimal((frac + "00")[:2])).to_integral_exact())
    except InvalidOperation as e:                                    # pragma: no cover
        raise ValueError("not an amount: %r" % s) from e
    return -cents if neg else cents


def _date_parts(s: str):
    t = s.strip()
    m = re.fullmatch(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[T ].*)?", t)
    if m:
        return ("ymd", int(m[1]), int(m[2]), int(m[3]))
    m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})", t)
    if m:
        return ("ymd", int(m[1]), int(m[2]), int(m[3]))
    m = re.fullmatch(r"(\d{1,2})[-/.](\d{1,2})[-/.](\d{2,4})", t)
    if m:
        y = int(m[3]); y += 2000 if y < 100 else 0
        return ("ab", y, int(m[1]), int(m[2]))
    m = re.fullmatch(r"(\d{1,2})[-/. ]+([A-Za-zÀ-ÿ]+)\.?[-/., ]+(\d{2,4})", t)
    if m and _norm(m[2]) in _MONTHS:
        y = int(m[3]); y += 2000 if y < 100 else 0
        return ("ymd", y, _MONTHS[_norm(m[2])], int(m[1]))
    m = re.fullmatch(r"([A-Za-zÀ-ÿ]+)\.?\s+(\d{1,2}),?\s+(\d{4})", t)
    if m and _norm(m[1]) in _MONTHS:
        return ("ymd", int(m[3]), _MONTHS[_norm(m[1])], int(m[2]))
    return None


def decide_day_first(samples: list[str]) -> bool:
    """For dates like 05/11/2026, decide once per file. Day-first unless a value proves otherwise."""
    month_first = False
    for s in samples:
        p = _date_parts(s)
        if p and p[0] == "ab":
            if p[2] > 12:
                return True
            if p[3] > 12:
                month_first = True
    return not month_first


def parse_date(s: str, day_first: bool = True) -> str:
    p = _date_parts(s)
    if not p:
        raise ValueError("not a date: %r" % s)
    if p[0] == "ymd":
        y, m, d = p[1], p[2], p[3]
    else:
        y = p[1]; d, m = (p[2], p[3]) if day_first else (p[3], p[2])
    return date(y, m, d).isoformat()                     # raises ValueError for 31 February


# ---------------------------------------------------------------- CSV

def _sniff(header: str) -> str:
    counts = {d: header.count(d) for d in (",", ";", "\t", "|")}
    best = max(counts, key=counts.get)
    if counts[best] == 0:
        raise ImportError_("no column separator found in the first line")
    return best


def read_csv(text: str, mapping: dict[str, str] | None = None) -> Parsed:
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if l.strip()), None)
    if start is None:
        raise ImportError_("the file is empty")
    # the header is the first line in which a date column and a text or amount column are recognised
    delim, header_at, cols = None, None, {}
    by_column = {col: role for role, col in (mapping or {}).items() if role in _ALIASES}       # --map role=column
    for i in range(start, min(start + 15, len(lines))):
        if not lines[i].strip():
            continue
        try:
            d = _sniff(lines[i])
        except ImportError_:
            continue
        names = next(csv.reader([lines[i]], delimiter=d))
        found = {}
        for k, name in enumerate(names):
            role = by_column.get(name.strip()) or _LOOKUP.get(_norm(name))
            if role and role not in found:
                found[role] = k
        if "date" in found and ("amount" in found or "debit" in found or "credit" in found):
            delim, header_at, cols = d, i, found
            break
    if header_at is None:
        raise ImportError_("no header line with a date column and an amount column was found. Use --map role=column to name them.")
    if "direction" in cols and "amount" in cols and "debit" not in cols:
        raise ImportError_("amounts carry no sign and a separate column gives the direction. This layout is refused so signs are never guessed.")

    out = Parsed(kind="csv")
    body = "\n".join(lines[header_at + 1:])
    reader = csv.reader(io.StringIO(body), delimiter=delim)
    records, prev = [], 0
    for rec in reader:
        first, last = header_at + 2 + prev, header_at + 1 + reader.line_num
        prev = reader.line_num
        records.append((first, last, rec))
    day_first = decide_day_first([r[cols["date"]] for _, _, r in records if len(r) > cols["date"]])

    def cell(rec, role):
        k = cols.get(role)
        return rec[k].strip() if k is not None and k < len(rec) else ""

    for first, last, rec in records:
        raw = "\n".join(lines[first - 1:last])
        if not any(c.strip() for c in rec):
            continue
        try:
            d = parse_date(cell(rec, "date"), day_first)
        except ValueError:
            out.skipped.append((first, "date not readable: %r" % cell(rec, "date"))); continue
        try:
            if cell(rec, "amount"):
                amount = parse_amount(cell(rec, "amount"))
            elif cell(rec, "debit") or cell(rec, "credit"):
                amount = (parse_amount(cell(rec, "credit")) if cell(rec, "credit") else 0) - (abs(parse_amount(cell(rec, "debit"))) if cell(rec, "debit") else 0)
            else:
                out.skipped.append((first, "no amount on this line")); continue
            balance = parse_amount(cell(rec, "balance")) if cell(rec, "balance") else None
        except ValueError as e:
            out.skipped.append((first, str(e))); continue
        out.rows.append(Row(date=d, amount=amount, text=cell(rec, "text") or "", raw=raw, line_start=first, line_end=last, balance=balance))
    if not out.rows:
        raise ImportError_("no readable transactions were found" + (": first problem on line %d, %s" % out.skipped[0] if out.skipped else ""))
    return out


# ---------------------------------------------------------------- OFX / QFX

def _tag(block: str, name: str) -> str | None:
    m = re.search(r"<%s>([^<\r\n]*)" % name, block, flags=re.I)
    return m.group(1).strip() if m and m.group(1).strip() else None


def read_ofx(text: str) -> Parsed:
    if not re.search(r"<OFX>", text, flags=re.I):
        raise ImportError_("no <OFX> element found")
    out = Parsed(kind="ofx")
    for m in re.finditer(r"<STMTTRN>(.*?)(?:</STMTTRN>|(?=<STMTTRN>)|(?=</BANKTRANLIST>))", text, flags=re.I | re.S):
        block = m.group(0)
        first = text.count("\n", 0, m.start()) + 1
        last = first + block.rstrip().count("\n")
        posted, amt = _tag(block, "DTPOSTED"), _tag(block, "TRNAMT")
        try:
            d = parse_date((posted or "")[:8])
            amount = parse_amount(amt or "")
        except ValueError as e:
            out.skipped.append((first, str(e))); continue
        name, memo = _tag(block, "NAME"), _tag(block, "MEMO")
        out.rows.append(Row(date=d, amount=amount, text=" ".join(x for x in (name, memo) if x), raw=block.rstrip(), line_start=first, line_end=last, ref=_tag(block, "FITID")))
    led = re.search(r"<LEDGERBAL>(.*?)(?:</LEDGERBAL>|<AVAILBAL>|</STMTRS>|</CCSTMTRS>)", text, flags=re.I | re.S)
    if led:
        try:
            out.statement_balance = parse_amount(_tag(led.group(1), "BALAMT") or "")
            out.statement_date = parse_date((_tag(led.group(1), "DTASOF") or "")[:8])
        except ValueError:
            pass
    if not out.rows:
        raise ImportError_("no <STMTTRN> transactions were found")
    return out


def read_statement(path: str, data: bytes, mapping: dict[str, str] | None = None) -> Parsed:
    if data[:5] == b"%PDF-":
        raise ImportError_("PDF statements are not supported yet. Export CSV, OFX or QFX from your bank.")
    for enc in ("utf-8-sig", "cp1252"):
        try:
            text = data.decode(enc); break
        except UnicodeDecodeError:
            continue
    else:                                                    # pragma: no cover
        raise ImportError_("the file is not text")
    if "\x00" in text:
        raise ImportError_("the file is not text")
    if path.lower().endswith((".ofx", ".qfx")) or re.search(r"<OFX>", text[:4000], flags=re.I):
        return read_ofx(text)
    return read_csv(text, mapping)
