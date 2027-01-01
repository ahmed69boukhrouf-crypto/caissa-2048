# AGENTS.md — caissa-2048

Guide for coding agents working on the CAISSA Vault PWA, landing page and browser WASM demo.

## Project summary

Static, 100% offline PWA hosted on GitHub Pages:

- `index.html` — landing page + live CAISSA-4096 SIV sandbox/KAT verifier.
- `vault.html` — CAISSA Vault: file/folder encryptor, hybrid `CHYB4` (Argon2id + CAISSA-4096 SIV +
  AES-256-GCM), pure `CSIV2`, public-key `CPUB1/CPUB2/CPUB3` (ML-KEM-768 + ECDH P-256 hybrid),
  hidden volumes (`CDEN1` legacy + headerless Argon2id blob), Shamir 2-of-3, 2FA keyfile, backups.
- `try-capsule.html` — self-decrypting offline HTML capsule demo (passphrase `CAISSA2026`).
- `caissa4096_siv.wasm` — freestanding zero-import WASM (SHA-256 pinned in HTML).
- `caissa4096_wasm.mjs` — WASM wrapper (hash, sivEncrypt/sivDecrypt, argon2id).
- `ml_kem768.mjs` — bundled `@noble/post-quantum` ML-KEM-768 (MIT, notice preserved in file).
- `sw.js`, `manifest.json`, `favicon.ico`, `icon-192.png`, `icon-512.png` — PWA service worker and assets.

## Non-negotiable invariants

- **Standalone pages only**: no CDN, no external scripts/fonts/requests. All JS must be inline or a
  local file listed in `sw.js` `ASSETS`.
- **WASM hash pin**: if `caissa4096_siv.wasm` changes, update `EXPECTED_WASM_SHA256` in both
  `index.html` and `vault.html`; CI fails otherwise.
- **Service worker**: bump `CACHE` name in `sw.js` (e.g. `caissa-vault-v28` → `v29`) on every change to
  any cached asset; keep all cached assets listed and matching files on disk.
- **Wire format compatibility**: never change `CHYB4`/`CHYB2`/`CSIV2`/`CPUB3` derivation, AAD, header
  layout, or KDF inputs. Existing files must stay decryptable. New formats get new version tags.
- **CPUB3 hybrid**: ML-KEM-768 (pk 1184, sk 2400, ct 1088) + ECDH P-256; KDF = HKDF-SHA256 with
  salt = ephemeral pubkey and info = `CAISSA-CPUB3-MLKEM768-P256[-PSK]`; AAD = `MAGIC || ephPub || kemCt`.
  Never silently downgrade to CPUB1/CPUB2 when a PQ key is expected.
- **Security hygiene**: verify tag before writing output; sanitize every decrypted filename
  (`sanitizeFilename`); never assign untrusted HTML via raw `innerHTML`; keep strict tag/protocol
  allowlists in `try-capsule.html`; wipe temporary keys/buffers in `finally`; enforce `totalChunks >= 1`
  and strict length bounds; release buffers on panic lock.
- **Provenance**: `ml_kem768.mjs` is third-party MIT (`@noble/post-quantum`), not original CAISSA code.
  Keep its license notice. Pure CAISSA core remains zero-dependency.
- **Honesty**: keep "experimental / pending external cryptanalysis" disclosures on the site.
- **English only** on the site and in docs. Never commit secrets or API keys.

## Checks before committing

```bash
# 1. JS syntax for all scripts
for f in sw.js caissa4096_wasm.mjs ml_kem768.mjs; do node --check "$f"; done
# (inline <script> blocks are checked by scripts/check_docs.py in CI)

# 2. Docs/site consistency (wasm hash pin, sw assets, stale numbers, script syntax, refs)
python3 scripts/check_docs.py
```

## Skills available to agents (see `.agents/skills/`)

`wasm-pwa-security-audit`, `pqc-hybrid-kem-audit`, `crypto-spec-audit`, `crypto-mode-review`,
`crypto-constant-time-verify`, `crypto-fair-benchmark`, `oss-release-supply-chain`,
`dev-freelance-conversion`, `crypto-licensing-ip`, and the other crypto skills in the project.

## Style

- Small targeted edits; keep single-file HTML structure and existing inline JS patterns.
- Update AGENTS.md and docs if you add a new asset or file format.
