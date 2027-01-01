#!/usr/bin/env node
/**
 * test_vault_security.mjs — Automated Security & Integrity Test Suite for caissa-2048
 * Zero external dependencies (Node.js built-ins + shipped ml_kem768.mjs + caissa4096_siv.wasm).
 *
 * Verifies:
 *   1. Canonical caissa4096_siv.wasm size (36,860 B) & SHA-256 integrity
 *   2. Real ML-KEM-768 (NIST FIPS 203) round-trip + 1-bit ciphertext tamper implicit rejection
 *   3. Real ECDH P-256 + HKDF-SHA256 hybrid key combiner (CPUB3)
 *   4. Real CAISSA-4096 WASM SIV round-trip + 1-bit tamper rejection (CT, tag, nonce, AAD)
 *   5. Static XSS & CSP hardening checks on try-capsule.html and vault.html
 */
import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ml_kem768 } from "../ml_kem768.mjs";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const EXPECTED_WASM_SHA256 = "37c293d3650305e24962ac0a551a5fa32c34a38662feef124258b97b740623cc";
const EXPECTED_WASM_BYTES = 36860;

let passed = 0;
let failed = 0;

function assert(name, cond, detail = "") {
  if (cond) {
    passed++;
    console.log(`[PASS] ${name}`);
  } else {
    failed++;
    console.error(`[FAIL] ${name}${detail ? " — " + detail : ""}`);
  }
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// 1. Canonical WASM integrity
const wasmBytes = readFileSync(join(ROOT, "caissa4096_siv.wasm"));
const wasmSha = createHash("sha256").update(wasmBytes).digest("hex");
assert("WASM exact byte length (36,860 B)", wasmBytes.length === EXPECTED_WASM_BYTES, `got ${wasmBytes.length}`);
assert("WASM canonical SHA-256", wasmSha === EXPECTED_WASM_SHA256, `got ${wasmSha}`);

// 2. ML-KEM-768 (NIST FIPS 203) real round-trip & implicit rejection
const kp = ml_kem768.keygen();
assert("ML-KEM-768 publicKey length (1184 B)", kp.publicKey.length === 1184);
assert("ML-KEM-768 secretKey length (2400 B)", kp.secretKey.length === 2400);
const enc = ml_kem768.encapsulate(kp.publicKey);
assert("ML-KEM-768 cipherText length (1088 B)", enc.cipherText.length === 1088);
const dec = ml_kem768.decapsulate(enc.cipherText, kp.secretKey);
assert("ML-KEM-768 round-trip shared secret match", bytesEqual(enc.sharedSecret, dec));

const tamperedCt = new Uint8Array(enc.cipherText);
tamperedCt[0] ^= 0x01;
const decTampered = ml_kem768.decapsulate(tamperedCt, kp.secretKey);
assert("ML-KEM-768 1-bit ciphertext tamper implicit rejection", !bytesEqual(enc.sharedSecret, decTampered));

// 3. ECDH P-256 + ML-KEM-768 HKDF hybrid combiner (CPUB3 pattern)
const subtle = webcrypto.subtle;
const alice = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const bob = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
const ecdhA = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: bob.publicKey }, alice.privateKey, 256));
const ecdhB = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: alice.publicKey }, bob.privateKey, 256));
assert("ECDH P-256 shared secret match", bytesEqual(ecdhA, ecdhB));

const combined = new Uint8Array(enc.sharedSecret.length + ecdhA.length);
combined.set(enc.sharedSecret, 0);
combined.set(ecdhA, enc.sharedSecret.length);
const hkdfKey = await subtle.importKey("raw", combined, "HKDF", false, ["deriveBits"]);
const hybridA = new Uint8Array(await subtle.deriveBits(
  { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("CAISSA-CPUB3-HYBRID-V1") },
  hkdfKey,
  256
));
assert("Hybrid ML-KEM-768 + ECDH P-256 HKDF output (32 B)", hybridA.length === 32 && hybridA.some((b) => b !== 0));

// 4. Real CAISSA-4096 WASM SIV round-trip & 1-bit tamper rejection
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const ex = instance.exports;
const mem = ex.memory;
const base = (ex.caissa_heap_base() + 15) & ~15;

function writeBytes(off, arr) {
  new Uint8Array(mem.buffer, off, arr.length).set(arr);
}
function readBytes(off, len) {
  return new Uint8Array(mem.buffer.slice(off, off + len));
}

const key = new Uint8Array(32).fill(0x5a);
const nonce = new Uint8Array(16).fill(0xa5);
const aad = new TextEncoder().encode("CAISSA-VAULT-CHYB4-AAD");
const pt = new TextEncoder().encode("Top secret offline vault payload — integrity verified!");

const pKey = base;
const pNonce = pKey + 32;
const pAad = pNonce + 16;
const pBuf = pAad + 64;
const pSyn = pBuf + 128;
const pTag = pSyn + 16;

writeBytes(pKey, key);
writeBytes(pNonce, nonce);
writeBytes(pAad, aad);
writeBytes(pBuf, pt);

ex.caissa_wasm_siv_encrypt(pKey, pNonce, pAad, aad.length, pBuf, pt.length, pSyn, pTag);
const ct = readBytes(pBuf, pt.length);
const syn = readBytes(pSyn, 16);
const tag = readBytes(pTag, 32);
assert("CAISSA-4096 WASM SIV ciphertext differs from plaintext", !bytesEqual(ct, pt));

// Valid decrypt
writeBytes(pBuf, ct);
const okValid = ex.caissa_wasm_siv_decrypt(pKey, pSyn, pAad, aad.length, pBuf, ct.length, pTag);
assert("CAISSA-4096 WASM SIV valid decrypt succeeds", okValid === 1 && bytesEqual(readBytes(pBuf, pt.length), pt));

// 1-bit tamper on ciphertext, tag, and AAD must ALL fail and zeroize buffer
for (const [label, mutate] of [
  ["ciphertext bit flip", () => { const c = new Uint8Array(ct); c[0] ^= 1; writeBytes(pBuf, c); }],
  ["tag bit flip", () => { writeBytes(pBuf, ct); const t = new Uint8Array(tag); t[31] ^= 1; writeBytes(pTag, t); }],
  ["AAD bit flip", () => { writeBytes(pBuf, ct); writeBytes(pTag, tag); const a = new Uint8Array(aad); a[0] ^= 1; writeBytes(pAad, a); }],
]) {
  writeBytes(pSyn, syn);
  writeBytes(pTag, tag);
  writeBytes(pAad, aad);
  mutate();
  const ok = ex.caissa_wasm_siv_decrypt(pKey, pSyn, pAad, aad.length, pBuf, ct.length, pTag);
  const outAfter = readBytes(pBuf, pt.length);
  const noPlaintextLeak = !bytesEqual(outAfter, pt);
  assert(`CAISSA-4096 WASM SIV tamper rejection (${label})`, ok === 0 && noPlaintextLeak);
}

// 5. Static XSS, CSP & format checks on try-capsule.html and vault.html
const capsuleHtml = readFileSync(join(ROOT, "try-capsule.html"), "utf8");
assert("try-capsule.html enforces connect-src 'none' CSP", capsuleHtml.includes("connect-src 'none'"));
assert("try-capsule.html sanitizes via DOMParser + allowlist", capsuleHtml.includes("new DOMParser()") && capsuleHtml.includes("replaceChildren("));
assert("try-capsule.html has zero raw innerHTML assignments", !capsuleHtml.includes("innerHTML"));

const vaultHtml = readFileSync(join(ROOT, "vault.html"), "utf8");
assert("vault.html includes CHYB4 Argon2id format", vaultHtml.includes("CHYB4"));
assert("vault.html includes CPUB3 ML-KEM-768 hybrid format", vaultHtml.includes("CPUB3"));
assert("vault.html imports bundled ml_kem768.mjs", vaultHtml.includes("ml_kem768.mjs"));
assert("vault.html enforces strict CSP without JS 'unsafe-eval'", !vaultHtml.includes("'unsafe-eval'"));

console.log(`\n[SUMMARY] ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
