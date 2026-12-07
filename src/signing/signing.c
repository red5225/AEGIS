#include "aegis/core.h"
#include "aegis/signing.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdlib.h>
int aegis_sign_file(const char*i,const char*k,const char*s){unsigned char*d=NULL,*v=NULL;size_t n=0,z=64;FILE*f=NULL;EVP_PKEY*p=NULL;EVP_MD_CTX*c=NULL;int r=-1;if(aegis_read_file(i,&d,&n))goto end;f=fopen(k,"rb");if(!f)goto end;p=PEM_read_PrivateKey(f,NULL,NULL,NULL);fclose(f);f=NULL;if(!p||EVP_PKEY_id(p)!=EVP_PKEY_ED25519)goto end;v=malloc(z);c=EVP_MD_CTX_new();if(!v||!c||EVP_DigestSignInit(c,NULL,NULL,NULL,p)!=1||EVP_DigestSign(c,v,&z,d,n)!=1||z!=64)goto end;r=aegis_write_file(s,v,z,1);end:if(f)fclose(f);if(c)EVP_MD_CTX_free(c);if(p)EVP_PKEY_free(p);free(d);free(v);return r;}
