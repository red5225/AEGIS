# Architecture
C11 modules: core file I/O, crypto primitives, authenticated encryption, detached signing, independent verification, API verification, and security checks. The command-line dispatcher exposes subcommands; named auxiliary tools are symlinks to that dispatcher. OpenSSL EVP performs all cryptographic primitives.
