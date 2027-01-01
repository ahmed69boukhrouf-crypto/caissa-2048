# CAISSA Vault PWA

CAISSA Vault is a 100% offline, zero-upload file encryption PWA.

## Public Demo

- Vault: https://ahmed69boukhrouf-crypto.github.io/caissa-2048/vault.html
- Interactive landing page: https://ahmed69boukhrouf-crypto.github.io/caissa-2048/
- Locked capsule demo: https://ahmed69boukhrouf-crypto.github.io/caissa-2048/try-capsule.html

## Protection Modes

- `CHYB4`: Argon2id + CAISSA-4096 SIV + AES-256-GCM
- `CSIV2`: CAISSA-4096 SIV
- `CPUB3`: ML-KEM-768 + ECDH P-256 hybrid public-key encryption
- Hidden volumes, Shamir 2-of-3 sharing, keyfiles, backups and offline capsules

## Local Use

```bash
python3 -m http.server 4173
```

Open `http://localhost:4173/vault.html`. No CDN or external runtime dependency is required.

## Security Status

This is experimental cryptographic software pending independent third-party cryptanalysis.
Do not use the pure CAISSA modes to protect regulated, life-safety or critical production
data until an independent audit is complete. Standard AES-256-GCM remains the defense-in-depth
layer for supported hybrid modes.

## Commercial License

Closed-source and commercial use requires the applicable license:
https://ko-fi.com/s/091851fd40

See `LICENSE` and `TERMS.md`.
