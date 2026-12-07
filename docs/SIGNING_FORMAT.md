# Signing format
A detached 64-byte Ed25519 signature covers the exact input bytes. Keys are PEM SubjectPublicKeyInfo and PKCS#8 private-key forms. No JSON canonicalization is implicit. Trust is established out of band by pinning the expected public key or its SHA-256 fingerprint. A valid signature alone does not establish signer identity.
