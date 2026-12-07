#ifndef AEGIS_ENCRYPTION_H
#define AEGIS_ENCRYPTION_H
int aegis_encrypt_file(const char *, const char *, const char *);
int aegis_decrypt_file(const char *, const char *, const char *);
int aegis_inspect_file(const char *);
#endif
