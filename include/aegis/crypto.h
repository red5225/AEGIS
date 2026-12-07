#ifndef AEGIS_CRYPTO_H
#define AEGIS_CRYPTO_H
#include <stddef.h>
int aegis_sha256(const unsigned char *, size_t, unsigned char [32]);
int aegis_random(unsigned char *, size_t);
int aegis_derive_key(const char *, const unsigned char [16], unsigned char [32]);
#endif
