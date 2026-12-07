# AEGIS

Experimental modular C11 security toolkit: AES-256-GCM encryption container, scrypt password KDF, Ed25519 detached signatures, SHA-256, API request signature verification, and basic file-permission checks.

**Unaudited prototype. Do not use for production or high-value secrets.**

## Requirements
C11 compiler, Make, and OpenSSL 1.1.1+ development headers/library. OpenSSL is required on macOS Monterey; it is not supplied as a guaranteed development dependency by Command Line Tools.

## Build
Run ./build.sh --test or make clean all test.

## Usage
- build/aegis info
- build/aegis self-test
- build/aegis hash FILE
- build/aegis encrypt INPUT OUTPUT.aegis PASSWORD
- build/aegis decrypt INPUT.aegis OUTPUT PASSWORD
- build/aegis inspect FILE.aegis
- build/aegis sign FILE PRIVATE.pem FILE.sig
- build/aegis verify FILE PUBLIC.pem FILE.sig
- build/aegis security-check FILE

Generate Ed25519 keys using OpenSSL genpkey -algorithm ED25519. Protect the private key and never commit it. The release workflow requires the protected GitHub environment secret AEGIS_ED25519_PRIVATE_KEY and fails if it is absent.

Passwords currently appear in process arguments and may enter shell history. File size is limited to 64 MiB. See docs for formats and limitations.
