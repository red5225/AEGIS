#include "aegis/crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>
int aegis_sha256(const unsigned char *d,size_t n,unsigned char o[32]){unsigned int z=0;return EVP_Digest(d,n,o,&z,EVP_sha256(),NULL)==1&&z==32U?0:-1;}
int aegis_random(unsigned char *o,size_t n){return n<=2147483647U&&RAND_bytes(o,(int)n)==1?0:-1;}
int aegis_derive_key(const char *p,const unsigned char s[16],unsigned char k[32]){if(!p||!*p)return -1;return EVP_PBE_scrypt(p,strlen(p),s,16,32768,8,1,67108864,k,32)==1?0:-1;}
