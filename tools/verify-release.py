#!/usr/bin/env python3
"""Verify an AEGIS release manifest, pinned signer identity, and every artifact."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

def fail(message):
    print("AEGIS RELEASE VERIFY FAILED: " + message, file=sys.stderr)
    raise SystemExit(1)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--aegis", default="./aegis")
    parser.add_argument("--manifest", default="./manifest.json")
    parser.add_argument("--certificate", default="./signing-cert.pem")
    parser.add_argument("--signature", default="./manifest.sig")
    parser.add_argument("--fingerprint", required=True, help="trusted SHA-256 SPKI fingerprint obtained out-of-band")
    parser.add_argument("--artifacts", default=".")
    args = parser.parse_args()
    expected = args.fingerprint.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        fail("expected fingerprint must be 64 hexadecimal characters")
    manifest_path = Path(args.manifest)
    cert_path = Path(args.certificate)
    sig_path = Path(args.signature)
    root = Path(args.artifacts)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        fail("cannot parse manifest: " + str(exc))
    if not isinstance(manifest, dict) or manifest.get("format") != "AEGIS-RELEASE" or manifest.get("version") != 1:
        fail("unsupported manifest format or version")
    if not isinstance(manifest.get("commit"), str) or not re.fullmatch(r"[0-9a-f]{40}", manifest["commit"]):
        fail("invalid source commit identifier")
    try:
        cert_output = subprocess.check_output([args.aegis, "cert-info", str(cert_path)], text=True, stderr=subprocess.PIPE)
    except subprocess.CalledProcessError:
        fail("certificate is invalid, expired, or not self-signed")
    actual = cert_output.splitlines()[0].strip().lower()
    if actual != expected:
        fail("certificate fingerprint does not match the independently trusted identity")
    try:
        subprocess.run([args.aegis, "verify", str(manifest_path), str(cert_path), str(sig_path), expected], check=True)
    except subprocess.CalledProcessError:
        fail("manifest signature or signer identity verification failed")
    entries = manifest.get("artifacts")
    if not isinstance(entries, list) or not entries:
        fail("manifest has no artifact list")
    expected_names = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"name", "sha256", "size"}:
            fail("malformed artifact entry")
        name, digest, size = entry["name"], entry["sha256"], entry["size"]
        if not isinstance(name, str) or name in ("", ".", "..") or Path(name).name != name or name in expected_names:
            fail("invalid or duplicate artifact name")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            fail("invalid artifact SHA-256")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            fail("invalid artifact size")
        expected_names.add(name)
        path = root / name
        if not path.is_file():
            fail("missing artifact: " + name)
        data = path.read_bytes()
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            fail("artifact hash or size mismatch: " + name)
    actual_names = {p.name for p in root.iterdir() if p.is_file() and p.name not in {manifest_path.name, sig_path.name}}
    if actual_names != expected_names:
        fail("release directory contains unlisted or missing artifacts")
    print("AEGIS RELEASE VERIFY PASS")
    print("Manifest signature, pinned identity, version, commit, artifact names, sizes, and SHA-256 hashes verified.")

if __name__ == "__main__":
    main()
