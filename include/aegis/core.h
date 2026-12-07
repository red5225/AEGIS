#ifndef AEGIS_CORE_H
#define AEGIS_CORE_H
#include <stddef.h>
int aegis_read_file(const char *, unsigned char **, size_t *);
int aegis_write_file(const char *, const unsigned char *, size_t, int);
#endif
