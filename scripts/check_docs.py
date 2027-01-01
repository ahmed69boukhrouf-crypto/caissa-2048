#!/usr/bin/env python3
"""check_docs.py — Consistency checks for caissa-2048 site/PWA assets.

Checks WASM hash pin, Service Worker asset list & cache, local refs, inline script syntax,
manifest/icons, stale claims and English-only requirement. Run: python3 scripts/check_docs.py
"""
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
errors = []
warnings = []


def err(msg):
    errors.append(msg)


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


# 1. Required files
for rel in [
    "index.html", "vault.html", "try-capsule.html", "manifest.json", "sw.js", "favicon.ico",
    "caissa4096_siv.wasm", "caissa4096_wasm.mjs", "ml_kem768.mjs",
    "icon-192.png", "icon-512.png", "AGENTS.md", "scripts/check_docs.py",
]:
    if not os.path.exists(os.path.join(ROOT, rel)):
        err(f"missing required file: {rel}")

# 2. WASM SHA-256 pin in both index.html and vault.html
wasm_path = os.path.join(ROOT, "caissa4096_siv.wasm")
if os.path.exists(wasm_path):
    actual = hashlib.sha256(open(wasm_path, "rb").read()).hexdigest()
    for doc in ("index.html", "vault.html"):
        if not os.path.exists(os.path.join(ROOT, doc)):
            continue
        m = re.search(r"EXPECTED_WASM_SHA256\s*=\s*['\"]([0-9a-fA-F]{64})['\"]", read(doc))
        if not m:
            err(f"{doc}: EXPECTED_WASM_SHA256 pin missing")
        elif m.group(1).lower() != actual:
            err(f"{doc}: EXPECTED_WASM_SHA256 mismatch (file {actual[:16]}…, pin {m.group(1)[:16]}…)")

# 3. Service Worker: valid cache, all ASSETS exist, all local files listed
if os.path.exists(os.path.join(ROOT, "sw.js")):
    sw = read("sw.js")
    m = re.search(r"const\s+CACHE\s*=\s*['\"]([^'\"]+)['\"]", sw)
    if not m or not re.match(r"caissa-vault-v\d+$", m.group(1)):
        err("sw.js: CACHE must match caissa-vault-vNN")
    am = re.search(r"const\s+ASSETS\s*=\s*\[(.*?)\]", sw, re.S)
    if not am:
        err("sw.js: ASSETS array not found")
    else:
        assets = re.findall(r"['\"]\./([^'\"]*)['\"]", am.group(1))
        for a in assets:
            target = a if a else "index.html"
            if not os.path.exists(os.path.join(ROOT, target)):
                err(f"sw.js: cached asset missing on disk: {a or './'}")
        must_cache = {
            "index.html", "vault.html", "try-capsule.html", "manifest.json",
            "caissa4096_wasm.mjs", "caissa4096_siv.wasm", "ml_kem768.mjs",
            "icon-192.png", "icon-512.png", "favicon.ico",
        }
        missing = must_cache - set(assets)
        if missing:
            err(f"sw.js: ASSETS missing: {sorted(missing)}")
    if "url.origin !== self.location.origin" not in sw:
        warn("sw.js: cross-origin fetch guard not found")

# 4. HTML local refs + inline script syntax + no external scripts
for fn in ("index.html", "vault.html", "try-capsule.html"):
    p = os.path.join(ROOT, fn)
    if not os.path.exists(p):
        continue
    s = read(fn)
    for m in re.finditer(r"(?:src|href)=\"(?!https?:|#|mailto:|data:)([^\"]+)\"", s):
        ref = m.group(1).split("?")[0].split("#")[0]
        if ref and not os.path.exists(os.path.join(ROOT, ref)):
            err(f"{fn}: local ref missing: {ref}")
    if re.search(r"<script[^>]+src=\"https?://", s):
        err(f"{fn}: external script tag found (must stay zero-CDN)")
    scripts = re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", s, re.S)
    node = shutil.which("node")
    for i, sc in enumerate(scripts):
        if not sc.strip():
            continue
        if node:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
                f.write(sc)
                tmp = f.name
            r = subprocess.run([node, "--check", tmp], capture_output=True, text=True)
            os.unlink(tmp)
            if r.returncode != 0:
                err(f"{fn}: inline script #{i} syntax error: {r.stderr.strip()[:200]}")
        else:
            warn("node not found; skipped inline script syntax check")

# 5. manifest.json + icons
if os.path.exists(os.path.join(ROOT, "manifest.json")):
    try:
        man = json.loads(read("manifest.json"))
        for icon in man.get("icons", []):
            src = icon.get("src", "").lstrip("./")
            if not os.path.exists(os.path.join(ROOT, src)):
                err(f"manifest.json: icon missing: {src}")
                continue
            data = open(os.path.join(ROOT, src), "rb").read(24)
            if data[:8] != b"\x89PNG\r\n\x1a\n":
                err(f"{src}: not a valid PNG")
            else:
                w, h = struct.unpack(">II", data[16:24])
                if f"{w}x{h}" != icon.get("sizes"):
                    err(f"{src}: actual {w}x{h} != manifest sizes {icon.get('sizes')}")
    except Exception as e:
        err(f"manifest.json invalid: {e}")

# 6. Stale claims + non-English + no accidental secrets
stale = [(r"19,047\s*B?", "old 19,047 B WASM size"), (r"\b19\s*KB\b", "old 19 KB WASM size"),
         (r"6,360\s*B?", "old gzip size"), (r"\b6\.36\s*KB", "old gzip size")]
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__")]
    for fname in filenames:
        if not fname.lower().endswith((".html", ".js", ".mjs", ".json", ".md", ".py")):
            continue
        rel = os.path.relpath(os.path.join(dirpath, fname), ROOT).replace(os.sep, "/")
        if rel == "scripts/check_docs.py":
            continue
        try:
            content = open(os.path.join(dirpath, fname), encoding="utf-8").read()
        except Exception:
            continue
        for pat, label in stale:
            if re.search(pat, content):
                err(f"{rel}: {label} found")
        if re.search(r"[\u0600-\u06FF\u0750-\u077F\uFB50-\uFDFF\uFE70-\uFEFF\u0590-\u05FF]", content):
            err(f"{rel}: non-English (Arabic/Hebrew) characters found")

# 7. Third-party provenance note kept in bundled ML-KEM module
if os.path.exists(os.path.join(ROOT, "ml_kem768.mjs")):
    ml = read("ml_kem768.mjs")
    if "noble-post-quantum" not in ml or "MIT License" not in ml:
        err("ml_kem768.mjs: bundled @noble/post-quantum license notice is missing")

# 8. Experimental warning kept
vault = read("vault.html") if os.path.exists(os.path.join(ROOT, "vault.html")) else ""
if vault and "pending external cryptanalysis" not in vault.lower() and "experimental" not in vault.lower():
    warn("vault.html: experimental/disclaimer text not found")

for w in warnings:
    print(f"[WARN] {w}")
for e in errors:
    print(f"[FAIL] {e}")
print(f"\n{'[OK]' if not errors else '[ERROR]'} site consistency: {len(errors)} errors, {len(warnings)} warnings")
sys.exit(1 if errors else 0)
