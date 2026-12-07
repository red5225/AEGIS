# API security protocol
AEGIS API authentication uses Ed25519 over caller-supplied canonical request bytes. A canonical request should bind protocol version, method, authority, path, query, selected headers, timestamp, nonce, and body SHA-256 using an unambiguous length-prefixed encoding. The library signs and verifies the exact bytes; it does not parse HTTP or define a universal HTTP canonicalization scheme.

Use `aegis_api_sign` on the client to sign the canonical bytes. The server verifies the signature and timestamp with `aegis_api_verify_request`, supplying the nonce bytes that are also included in the signed canonical request. Timestamps outside the configured skew window are rejected. Nonces must be 16..64 bytes.

The current implementation stores accepted (public-key fingerprint, nonce) pairs in a bounded 2048-entry in-process cache protected by a C11 atomic lock. Expired entries are cleared; if the cache is full, new requests fail closed. Replay protection therefore applies only within one running process and is lost on restart. It does NOT protect multiple server processes or hosts. Multi-server deployments must atomically persist (key ID, nonce) in shared durable storage and reject duplicates across all instances.

The caller is responsible for cryptographically secure nonce generation, canonicalization, key distribution, key rotation, request expiration policy, and binding the nonce into the signed canonical bytes. AEGIS does not claim replay protection beyond the process-local cache.
