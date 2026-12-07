#include "aegis/certificate.h"
#include "aegis/core.h"
#include "aegis/crypto.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_bio_exclusive(const char *path, BIO *bio, int private_file) {
 BUF_MEM *mem = NULL;
 int rc;
 BIO_get_mem_ptr(bio, &mem);
 if (!mem || !mem->data || !mem->length) return -1;
 rc = aegis_write_file(path, (const unsigned char *)mem->data, mem->length, 1);
 if (rc == 0 && private_file && chmod(path, 0600) != 0) { unlink(path); return -1; }
 return rc;
}
int aegis_public_key_id(const char *path, char out[65]) {
 FILE *f = NULL; EVP_PKEY *p = NULL; unsigned char *der = NULL, *q; unsigned char h[32]; int n, i, rc = -1;
 if (!path || !out || !(f = fopen(path, "rb"))) return -1;
 p = PEM_read_PUBKEY(f, NULL, NULL, NULL);
 if (!p) { rewind(f); ERR_clear_error(); { X509 *x = PEM_read_X509(f, NULL, NULL, NULL); if (x) { p = X509_get_pubkey(x); X509_free(x); } } }
 if (!p || EVP_PKEY_id(p) != EVP_PKEY_ED25519) goto done;
 n = i2d_PUBKEY(p, NULL); if (n <= 0) goto done;
 der = OPENSSL_malloc((size_t)n); if (!der) goto done; q = der;
 if (i2d_PUBKEY(p, &q) != n || aegis_sha256(der, (size_t)n, h)) goto done;
 for (i = 0; i < 32; ++i) (void)snprintf(out + i * 2, 3, "%02x", h[i]);
 out[64] = '\0'; rc = 0;
done:
 if (der) OPENSSL_free(der);
 if (p) EVP_PKEY_free(p);
 if (f) fclose(f);
 return rc;
}
int aegis_keygen(const char *priv_path, const char *pub_path) {
 EVP_PKEY_CTX *ctx = NULL; EVP_PKEY *p = NULL; BIO *priv = NULL, *pub = NULL; int rc = -1;
 if (!priv_path || !pub_path || strcmp(priv_path, pub_path) == 0) return -1;
 ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
 if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &p) <= 0) goto done;
 priv = BIO_new(BIO_s_mem()); pub = BIO_new(BIO_s_mem());
 if (!priv || !pub || PEM_write_bio_PrivateKey(priv, p, NULL, NULL, 0, NULL, NULL) != 1 || PEM_write_bio_PUBKEY(pub, p) != 1) goto done;
 if (write_bio_exclusive(priv_path, priv, 1)) goto done;
 if (write_bio_exclusive(pub_path, pub, 0)) { unlink(priv_path); goto done; }
 rc = 0;
done:
 if (priv) BIO_free(priv);
 if (pub) BIO_free(pub);
 if (p) EVP_PKEY_free(p);
 if (ctx) EVP_PKEY_CTX_free(ctx);
 return rc;
}
int aegis_certificate_create(const char *key_path, const char *cert_path) {
 FILE *f = NULL; EVP_PKEY *p = NULL; X509 *x = NULL; X509_NAME *name; BIO *out = NULL; int rc = -1;
 if (!key_path || !cert_path || !(f = fopen(key_path, "rb"))) return -1;
 p = PEM_read_PrivateKey(f, NULL, NULL, NULL); fclose(f); f = NULL;
 if (!p || EVP_PKEY_id(p) != EVP_PKEY_ED25519) goto done;
 x = X509_new(); out = BIO_new(BIO_s_mem()); if (!x || !out) goto done;
 if (X509_set_version(x, 2) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(x), 1) != 1 ||
     !X509_gmtime_adj(X509_getm_notBefore(x), 0) || !X509_gmtime_adj(X509_getm_notAfter(x), 31536000L) ||
     X509_set_pubkey(x, p) != 1) goto done;
 name = X509_get_subject_name(x);
 if (X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"AEGIS Ed25519 signing identity", -1, -1, 0) != 1 ||
     X509_set_issuer_name(x, name) != 1 || X509_sign(x, p, NULL) <= 0 || PEM_write_bio_X509(out, x) != 1) goto done;
 rc = write_bio_exclusive(cert_path, out, 0);
done:
 if (f) fclose(f);
 if (out) BIO_free(out);
 if (x) X509_free(x);
 if (p) EVP_PKEY_free(p);
 return rc;
}
int aegis_certificate_info(const char *path) {
 FILE *f; X509 *x; EVP_PKEY *p; int rc = -1;
 if (!path || !(f = fopen(path, "rb"))) return -1;
 x = PEM_read_X509(f, NULL, NULL, NULL); fclose(f); if (!x) return -1;
 p = X509_get_pubkey(x);
 if (p && EVP_PKEY_id(p) == EVP_PKEY_ED25519 && X509_verify(x, p) == 1 &&
     X509_cmp_current_time(X509_get0_notBefore(x)) < 0 && X509_cmp_current_time(X509_get0_notAfter(x)) > 0) {
   int n = i2d_PUBKEY(p, NULL); unsigned char *der = n > 0 ? OPENSSL_malloc((size_t)n) : NULL, *q = der; unsigned char h[32]; int i;
   if (der && i2d_PUBKEY(p, &q) == n && aegis_sha256(der, (size_t)n, h) == 0) {
     for (i=0;i<32;++i) (void)printf("%02x",h[i]);
     putchar('\n');
     puts("SHA-256 public-key fingerprint");
     puts("Certificate: valid self-signed Ed25519 (pin fingerprint out-of-band)");
     rc = 0;
   }
   if (der) OPENSSL_free(der);
 }
 if (p) EVP_PKEY_free(p);
 X509_free(x);
 return rc;
}
