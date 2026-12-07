# Cryptography
AES-256-GCM via OpenSSL EVP; scrypt N=32768, r=8, p=1, max memory 64 MiB; Ed25519 via EVP; SHA-256 via EVP; random values via RAND_bytes. No custom cryptographic mathematics or insecure fallback is used. OpenSSL 1.1.1 or newer is required. Unaudited prototype.
