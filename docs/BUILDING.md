# Building AEGIS
## Linux
Install a C11 compiler, Make and OpenSSL development headers/library, then run `./build.sh --test`.

## macOS Monterey Intel
The project uses OpenSSL 3 EVP for AES-GCM, scrypt, SHA-256 and Ed25519. No Homebrew is required on the user's Mac when using the packaged Intel release from the GitHub Actions `macos-intel-monterey` artifact. Extract the archive and run `./aegis-macos/bin/aegis info`. The package includes its OpenSSL runtime library. For local source builds, provide OpenSSL 3 headers and library paths using `CPPFLAGS`, `LDFLAGS` and `LDLIBS`; the source does not silently substitute Apple's different crypto implementation.

To build locally when OpenSSL 3 is already installed: `make clean all test`. The CI Intel package targets x86_64 and sets the deployment target to macOS 12.0. It is not notarized because the project has no Apple Developer ID; macOS Gatekeeper may require the user to approve or remove quarantine from the downloaded archive after verifying its published checksum/signature.
