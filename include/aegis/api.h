#ifndef AEGIS_API_H
#define AEGIS_API_H
#include <stddef.h>
#include <stdint.h>
int aegis_api_sign(const unsigned char *, size_t, const char *, unsigned char [64]);
int aegis_api_sign_request(const unsigned char *, size_t, const unsigned char *, size_t, const char *, unsigned char [64]);
int aegis_api_verify(const unsigned char *, size_t, const unsigned char *, size_t, const char *, uint64_t, uint64_t, uint64_t);
int aegis_api_verify_request(const unsigned char *, size_t, const unsigned char *, size_t, const char *, uint64_t, uint64_t, uint64_t, const unsigned char *, size_t);
#endif
