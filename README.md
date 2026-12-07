# AEGIS
AEGIS is a modular C11 security toolkit built around reviewed OpenSSL EVP primitives and AEGIS-defined file formats. It is an engineering project and has not undergone an independent security audit. Do not rely on it as the sole protection for high-value data until it has been audited.

## Build
Requirements: C11 compiler, Make, OpenSSL 3 development headers and libcrypto.
```sh
sh build.sh --test
```

## Signing identity
Create an Ed25519 key pair (files are created exclusively; the private key is mode 0600):
```sh
./build/aegis keygen aegis-private.pem aegis-public.pem
./build/aegis cert-create aegis-private.pem aegis-identity.pem
./build/aegis cert-info aegis-identity.pem
```
Record the 64-hex SHA-256 public-key fingerprint through a separate trusted channel. The self-signed X.509 certificate is not a CA trust chain; fingerprint pinning is required.

Sign and verify a file:
```sh
./build/aegis sign release-manifest.json aegis-private.pem release-manifest.sig
./build/aegis verify release-manifest.json aegis-identity.pem release-manifest.sig EXPECTED_SHA256_FINGERPRINT
```
AEGISSIG v1 embeds the signer fingerprint and rejects a different key or altered signature. The optional expected fingerprint argument enforces an out-of-band pin. Keep the private key offline and never commit it.

## Other commands
Encryption and decryption prompt for passwords without echoing them; passwords are not command-line arguments.
```sh
./build/aegis info
./build/aegis self-test
./build/aegis hash FILE
./build/aegis encrypt INPUT OUTPUT.aegis
./build/aegis decrypt INPUT.aegis OUTPUT
./build/aegis inspect FILE.aegis
./build/aegis security-check FILE
```

## macOS Monterey Intel
A dedicated GitHub Actions workflow builds an x86_64 package targeting macOS 12.0 and statically links a checksum-verified OpenSSL runtime so Homebrew is not needed on the target Mac. Download the `AEGIS-macos-monterey-intel` artifact from the Actions run. It is ad-hoc signed, not notarized. See [docs/BUILDING.md](docs/BUILDING.md).

## Trust and release signing
Production release signing requires the protected Actions secrets `AEGIS_ED25519_PRIVATE_KEY` and `AEGIS_ED25519_EXPECTED_SHA256` in the `production-signing` environment. Missing or mismatched values fail the release workflow. The included `verify-release.py` checks the pinned signer identity and every listed artifact hash. Never put a production private key in the repository. See [docs/TRUST_MODEL.md](docs/TRUST_MODEL.md), [docs/SIGNING_FORMAT.md](docs/SIGNING_FORMAT.md), and [docs/API_SECURITY.md](docs/API_SECURITY.md).
