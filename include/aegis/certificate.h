#ifndef AEGIS_CERTIFICATE_H
#define AEGIS_CERTIFICATE_H
int aegis_keygen(const char *, const char *);
int aegis_certificate_create(const char *, const char *);
int aegis_certificate_info(const char *);
int aegis_public_key_id(const char *, char [65]);
#endif
