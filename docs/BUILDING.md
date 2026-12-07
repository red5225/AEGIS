# Building AEGIS
## Linux
Install a C11 compiler, Make and OpenSSL 3 development headers/library, then run `sh build.sh --test`.

## macOS Monterey Intel
The dedicated GitHub Actions workflow builds an x86_64 package targeting macOS 12.0. It downloads OpenSSL 3.5.10 source from the upstream release and verifies its SHA-256 digest before compiling it as a static library with the Monterey deployment target. AEGIS is then statically linked to libcrypto, so the resulting archive does not require Homebrew or a separately installed OpenSSL on your Mac.

Download the `AEGIS-macos-monterey-intel` artifact from the successful Actions run, extract it, and run:
```sh
cd aegis-macos
./bin/aegis info
```
The package includes the OpenSSL license. It is ad-hoc signed, not notarized because the project has no Apple Developer ID; Gatekeeper may require approval for software downloaded from the internet. Verify the archive SHA-256 and the AEGIS production signing identity before use.

## Local source build
For a local source build, provide OpenSSL 3 headers and library paths using `CPPFLAGS`, `LDFLAGS` and `LDLIBS`; no automatic insecure fallback is used.
