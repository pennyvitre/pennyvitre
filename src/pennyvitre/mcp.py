"""A read-only MCP server on stdio.

Seven tools. None of them can import, edit or delete: there is simply no such tool to call.
Messages are JSON-RPC 2.0, one per line.
"""
from __future__ import annotations

import json
import sys

from . import __version__
from .vault import Vault, VaultError

PROTOCOL = "2025-06-18"
MAX_RESULTS = 100
NOTE = ("Pennyvitre holds the user's bank statements word for word. Look amounts up with these tools; never estimate. "
        "Quote the file and line from the receipt of every entry you use. If nothing matches, say so.")


def _schema(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


TOOLS = [
    {"name": "search", "description": "Find entries by words in the description, with optional account, month or date range. Each result carries its receipt (file, line, hashes, raw text).",
     "inputSchema": _schema({"words": {"type": "string"}, "account": {"type": "string"}, "period": {"type": "string", "pattern": r"^\d{4}-\d{2}$"},
                             "since": {"type": "string"}, "until": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": MAX_RESULTS}})},
    {"name": "entry", "description": "One entry by id, with its receipt.", "inputSchema": _schema({"id": {"type": "string"}}, ["id"])},
    {"name": "accounts", "description": "Accounts with entry count, net total and date range.", "inputSchema": _schema({})},
    {"name": "periods", "description": "Money in and money out per month, per account.", "inputSchema": _schema({"account": {"type": "string"}})},
    {"name": "audit", "description": "Re-hash every source file and report rows that no longer match what was imported.", "inputSchema": _schema({})},
    {"name": "reconcile", "description": "Check running balances for an account and, optionally, compare the total with an expected balance ('statement' or an amount).",
     "inputSchema": _schema({"account": {"type": "string"}, "expect": {"type": "string"}}, ["account"])},
    {"name": "stats", "description": "Vault path, counts and date range.", "inputSchema": _schema({})},
]
_BY_NAME = {t["name"]: t for t in TOOLS}


def _check(args: dict, schema: dict) -> None:
    if not isinstance(args, dict):
        raise ValueError("arguments must be an object")
    for k in args:
        if k not in schema["properties"]:
            raise ValueError("unknown field %r" % k)
    for k in schema["required"]:
        if k not in args:
            raise ValueError("missing field %r" % k)
    for k, v in args.items():
        want = schema["properties"][k]["type"]
        if (want == "string" and not isinstance(v, str)) or (want == "integer" and (not isinstance(v, int) or isinstance(v, bool))):
            raise ValueError("field %r must be %s" % (k, want))


def call_tool(vault: Vault, name: str, args: dict):
    if name not in _BY_NAME:
        raise ValueError("unknown tool %r" % name)
    _check(args, _BY_NAME[name]["inputSchema"])
    if name == "search":
        return vault.search(args.get("words", ""), args.get("account"), args.get("period"), args.get("since"), args.get("until"), min(args.get("limit", 20), MAX_RESULTS))
    if name == "entry":
        return vault.entry(args["id"]) or {"error": "no entry %r" % args["id"]}
    if name == "accounts":
        return vault.accounts()
    if name == "periods":
        return vault.periods(args.get("account"))
    if name == "audit":
        return vault.audit()
    if name == "reconcile":
        return vault.reconcile(args["account"], args.get("expect"))
    return vault.stats()


def handle(vault: Vault, msg: dict) -> dict | None:
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:                                           # a notification: nothing to answer
        return None
    def ok(result): return {"jsonrpc": "2.0", "id": mid, "result": result}
    def err(code, text): return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": text}}
    if method == "initialize":
        return ok({"protocolVersion": PROTOCOL, "capabilities": {"tools": {}}, "serverInfo": {"name": "pennyvitre", "version": __version__}, "instructions": NOTE})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        p = msg.get("params") or {}
        try:
            out = call_tool(vault, p.get("name"), p.get("arguments") or {})
            return ok({"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, indent=1)}], "isError": False})
        except (ValueError, VaultError) as e:
            return ok({"content": [{"type": "text", "text": str(e)}], "isError": True})
    return err(-32601, "method not found: %s" % method)


def serve(vault: Vault, stdin=None, stdout=None) -> None:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            reply = handle(vault, msg) if isinstance(msg, dict) else {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False) + "\n"); stdout.flush()
