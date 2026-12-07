# AEGIS key storage
Never commit private keys, certificates containing private material, recovery phrases, or signing secrets.

Generate a key pair locally:
```sh
./build/aegis keygen "$HOME/.aegis/signing-private.pem" "$HOME/.aegis/signing-public.pem"
chmod 700 "$HOME/.aegis"
chmod 600 "$HOME/.aegis/signing-private.pem"
./build/aegis cert-create "$HOME/.aegis/signing-private.pem" "$HOME/.aegis/signing-cert.pem"
./build/aegis cert-info "$HOME/.aegis/signing-cert.pem"
```
The keygen command creates new files only and refuses to overwrite existing files. The private PEM is not passphrase-encrypted; protect it using encrypted disk storage and encrypted offline backups. Do not use a development key as a production release key.

For production releases configure both protected GitHub Actions environment secrets:
- `AEGIS_ED25519_PRIVATE_KEY`: complete PEM private key.
- `AEGIS_ED25519_EXPECTED_SHA256`: 64-character lowercase SHA-256 fingerprint of the corresponding DER SubjectPublicKeyInfo.

The workflow verifies the derived certificate fingerprint against the separately configured fingerprint before publishing. Rotate by pinning a new key through a separately authenticated channel and withdrawing the previous fingerprint. A self-signed certificate does not establish a CA chain or prove real-world identity.
