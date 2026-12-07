#include "aegis/api.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
int aegis_api_verify(const unsigned char*d,size_t n,const unsigned char*s,size_t z,const char*k,uint64_t now,uint64_t ts,uint64_t skew){
 FILE*f;EVP_PKEY*p;EVP_MD_CTX*c;int r=-1;
 if(!d||!s||z!=64||!k)return -1;
 if((ts>now&&ts-now>skew)||(now>ts&&now-ts>skew))return -1;
 f=fopen(k,"rb");if(!f)return -1;
 p=PEM_read_PUBKEY(f,NULL,NULL,NULL);fclose(f);
 if(!p||EVP_PKEY_id(p)!=EVP_PKEY_ED25519){if(p)EVP_PKEY_free(p);return -1;}
 c=EVP_MD_CTX_new();
 if(c&&EVP_DigestVerifyInit(c,NULL,NULL,NULL,p)==1&&EVP_DigestVerify(c,s,z,d,n)==1)r=0;
 if(c)EVP_MD_CTX_free(c);
 EVP_PKEY_free(p);
 return r;
}
