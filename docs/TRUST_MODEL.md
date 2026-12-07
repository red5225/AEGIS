# Trust model
Obtain and pin the expected Ed25519 public key through an authenticated independent channel. Never trust a key merely because it accompanies an artifact. Production private keys belong in protected GitHub environment secrets or an external signing service. No certificate hierarchy, revocation service, or key rotation protocol is implemented yet.
