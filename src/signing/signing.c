#include "aegis/core.h"
#include "aegis/signing.h"
#include "aegis/crypto.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#define SIG_HEADER 44U
#define SIG_SIZE 108U
int aegis_sign_file(const char*i,const char*k,const char*s){
 unsigned char*d=NULL,*envelope=NULL,*der=NULL,*q,h[32];size_t n=0,siglen=64;unsigned int hn=0;int dn,rc=-1;
 FILE*f=NULL;EVP_PKEY*p=NULL;EVP_MD_CTX*c=NULL;
 if(!i||!k||!s||aegis_read_file(i,&d,&n))goto end;
 f=fopen(k,"rb");if(!f)goto end;
 p=PEM_read_PrivateKey(f,NULL,NULL,NULL);fclose(f);f=NULL;
 if(!p||EVP_PKEY_id(p)!=EVP_PKEY_ED25519)goto end;
 dn=i2d_PUBKEY(p,NULL);if(dn<=0)goto end;
 der=OPENSSL_malloc((size_t)dn);if(!der)goto end;q=der;
 if(i2d_PUBKEY(p,&q)!=dn||EVP_Digest(der,(size_t)dn,h,&hn,EVP_sha256(),NULL)!=1||hn!=32)goto end;
 envelope=calloc(SIG_SIZE,1);c=EVP_MD_CTX_new();if(!envelope||!c)goto end;
 memcpy(envelope,"AEGISSIG",8);envelope[9]=1;envelope[11]=1;memcpy(envelope+12,h,32);
 if(EVP_DigestSignInit(c,NULL,NULL,NULL,p)!=1||EVP_DigestSign(c,envelope+SIG_HEADER,&siglen,d,n)!=1||siglen!=64)goto end;
 rc=aegis_write_file(s,envelope,SIG_SIZE,1);
end:
 if(f)fclose(f);
 if(c)EVP_MD_CTX_free(c);
 if(p)EVP_PKEY_free(p);
 if(der)OPENSSL_free(der);
 if(d){OPENSSL_cleanse(d,n);free(d);}
 if(envelope){OPENSSL_cleanse(envelope,SIG_SIZE);free(envelope);}
 return rc;
}
