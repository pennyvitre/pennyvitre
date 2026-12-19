# Pennyvitre

A local vault for bank statements. Every answer carries the line it came from.

Pennyvitre keeps your statements in one SQLite file on your own computer, word for word. You, or an AI assistant
through MCP, can search them, and each result names its source file, line and hashes. A post-quantum signature
(SLH-DSA, FIPS 205) can seal the vault, and one entry can be handed to someone else with a proof.

Pre-alpha. The vault format may change between releases. Keep your original statements.

## Try it

```
pennyvitre demo
```

It runs on made-up statements in a throwaway folder: imports a CSV and a QFX, searches, shows a receipt,
reconciles both accounts, then edits one line of the CSV and lets `audit` catch it. Your own vault is never opened.

## Commands

| Command | What it does | Exit code |
|---|---|---|
| `init` | Create the vault, or report that it exists | 0 |
| `import FILE --account NAME` | Import a CSV, OFX or QFX statement. `--kind`, `--map role=column` | 0, or 1 |
| `search [WORDS]` | Full-text search. `--account --period --since --until --limit` | 0, or 1 when nothing matches |
| `show ID` | One entry and its receipt | 0, or 1 |
| `accounts`, `periods`, `stats` | Summaries | 0 |
| `audit` | Re-hash every source file and compare each stored row with the bytes on disk | 0, or 2 |
| `reconcile --account NAME` | Check running balances; `--expect AMOUNT` or `--expect statement` | 0, or 2 |
| `keys new`, `keys show` | Create or show the signing key pair | 0 |
| `seal` | Sign a Merkle root of every entry with SLH-DSA-SHAKE-128s | 0 |
| `prove ID` | Write one entry, its Merkle path and the newest seal to a proof file | 0, or 1 |
| `verify FILE` | Check a seal or a proof. `--pub`, `--against-vault` | 0, or 2 |
| `mcp` | Run the read-only MCP server on stdio | |
| `demo` | The guided run above | 0 |

Every command accepts `--vault PATH` and `--json`.

## What it does not do yet

- PDF statements.
- Encrypting the vault file. Use full-disk encryption.
- An independent audit. The SLH-DSA code produces the same public key and the same deterministic signature,
  byte for byte, as @noble/post-quantum 0.5.4, and each verifies the other. No third party has reviewed it.
- Constant-time signing. The code is plain Python, meant for a key on your own machine.

## On chain

`chain/contracts/PennyvitreSeals.sol` is a free, ownerless record of seal roots on Robinhood Chain (4663).
An anchor stores three values: the seal's Merkle root, the SHA-256 of the signer's public key and the entry count.
No statement data goes on chain. `pennyvitre anchor SEAL` prints those values and a link to https://pennyvitre.xyz/anchor,
where your own wallet sends the transaction. The contract has no owner, no fee and cannot hold funds. It is not audited.

Live on Robinhood Chain: `0x307bCa7e813E488cFB058B770D2b6326ED6A70F6` (source verified on Sourcify, exact match).

```
cd chain && npm install && npx hardhat test
```

`examples/` holds a public demo seal and proof made from the made-up statements in `pennyvitre demo`.

## Tests

```
python -m unittest discover -s tests
```

45 tests. The suite replaces the socket functions, so any code that tries to go online fails.

## License

MIT
