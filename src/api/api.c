#include "aegis/api.h"
#include "aegis/crypto.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/crypto.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define NONCE_CAPACITY 2048U
#define NONCE_MIN 16U
#define NONCE_MAX 64U
static const unsigned char request_domain[]="AEGIS-API-REQUEST-V1";
typedef struct { unsigned char key_id[32]; unsigned char nonce[NONCE_MAX]; size_t nonce_len; uint64_t expires; int used; } nonce_entry;
static nonce_entry nonce_cache[NONCE_CAPACITY];
static atomic_flag nonce_lock = ATOMIC_FLAG_INIT;
static void lock_cache(void){while(atomic_flag_test_and_set_explicit(&nonce_lock,memory_order_acquire)){}}
static void unlock_cache(void){atomic_flag_clear_explicit(&nonce_lock,memory_order_release);}
static int timestamp_valid(uint64_t now,uint64_t ts,uint64_t skew){
 return !((ts>now&&ts-now>skew)||(now>ts&&now-ts>skew));
}
static int load_public(const char *path,EVP_PKEY **out){
 FILE*f;EVP_PKEY*p;
 if(!path||!out||(f=fopen(path,"rb"))==NULL)return -1;
 p=PEM_read_PUBKEY(f,NULL,NULL,NULL);fclose(f);
 if(!p||EVP_PKEY_id(p)!=EVP_PKEY_ED25519){if(p)EVP_PKEY_free(p);return -1;}
 *out=p;return 0;
}
static int load_private(const char *path,EVP_PKEY **out){
 FILE*f;EVP_PKEY*p;
 if(!path||!out||(f=fopen(path,"rb"))==NULL)return -1;
 p=PEM_read_PrivateKey(f,NULL,NULL,NULL);fclose(f);
 if(!p||EVP_PKEY_id(p)!=EVP_PKEY_ED25519){if(p)EVP_PKEY_free(p);return -1;}
 *out=p;return 0;
}
static int key_fingerprint(EVP_PKEY*p,unsigned char out[32]){
 unsigned char *der,*q;unsigned int n=0;int len,rc=-1;
 len=i2d_PUBKEY(p,NULL);if(len<=0)return -1;
 der=OPENSSL_malloc((size_t)len);if(!der)return -1;q=der;
 if(i2d_PUBKEY(p,&q)==len&&EVP_Digest(der,(size_t)len,out,&n,EVP_sha256(),NULL)==1&&n==32)rc=0;
 OPENSSL_free(der);return rc;
}
static int build_request_message(const unsigned char*d,size_t n,const unsigned char*nonce,size_t nonce_len,unsigned char**out,size_t*out_len){
 size_t domain_len=sizeof(request_domain)-1U,total,off,i;unsigned char*m;
 if(!d||!nonce||nonce_len<NONCE_MIN||nonce_len>NONCE_MAX||!out||!out_len)return -1;
 if(n>SIZE_MAX-domain_len-10U-nonce_len)return -1;
 total=domain_len+8U+n+2U+nonce_len;m=OPENSSL_malloc(total);if(!m)return -1;
 memcpy(m,request_domain,domain_len);off=domain_len;
 for(i=0;i<8U;++i)m[off+7U-i]=(unsigned char)((uint64_t)n>>(i*8U));
 off+=8U;memcpy(m+off,d,n);off+=n;
 m[off]=(unsigned char)(nonce_len>>8);m[off+1U]=(unsigned char)nonce_len;off+=2U;
 memcpy(m+off,nonce,nonce_len);*out=m;*out_len=total;return 0;
}
static int sign_bytes(const unsigned char*d,size_t n,const char*k,unsigned char sig[64]){
 EVP_PKEY*p=NULL;EVP_MD_CTX*c=NULL;size_t z=64;int rc=-1;
 if(!d||!sig||load_private(k,&p))return -1;
 c=EVP_MD_CTX_new();
 if(c&&EVP_DigestSignInit(c,NULL,NULL,NULL,p)==1&&EVP_DigestSign(c,sig,&z,d,n)==1&&z==64)rc=0;
 if(c)EVP_MD_CTX_free(c);
 EVP_PKEY_free(p);
 return rc;
}
int aegis_api_sign(const unsigned char*d,size_t n,const char*k,unsigned char sig[64]){
 return sign_bytes(d,n,k,sig);
}
int aegis_api_sign_request(const unsigned char*d,size_t n,const unsigned char*nonce,size_t nonce_len,const char*k,unsigned char sig[64]){
 unsigned char*m=NULL;size_t z=0;int rc;
 if(build_request_message(d,n,nonce,nonce_len,&m,&z))return -1;
 rc=sign_bytes(m,z,k,sig);OPENSSL_cleanse(m,z);OPENSSL_free(m);return rc;
}
int aegis_api_verify(const unsigned char*d,size_t n,const unsigned char*s,size_t z,const char*k,uint64_t now,uint64_t ts,uint64_t skew){
 EVP_PKEY*p=NULL;EVP_MD_CTX*c=NULL;int r=-1;
 if(!d||!s||z!=64||!timestamp_valid(now,ts,skew)||load_public(k,&p))return -1;
 c=EVP_MD_CTX_new();
 if(c&&EVP_DigestVerifyInit(c,NULL,NULL,NULL,p)==1&&EVP_DigestVerify(c,s,z,d,n)==1)r=0;
 if(c)EVP_MD_CTX_free(c);
 EVP_PKEY_free(p);
 return r;
}
int aegis_api_verify_request(const unsigned char*d,size_t n,const unsigned char*s,size_t z,const char*k,uint64_t now,uint64_t ts,uint64_t skew,const unsigned char*nonce,size_t nonce_len){
 EVP_PKEY*p=NULL;EVP_MD_CTX*c=NULL;unsigned char kid[32],*m=NULL;size_t msg_len=0,i,slot=NONCE_CAPACITY;int rc=-1;
 if(!s||z!=64||!timestamp_valid(now,ts,skew)||ts>UINT64_MAX-skew)return -1;
 if(build_request_message(d,n,nonce,nonce_len,&m,&msg_len))return -1;
 if(load_public(k,&p))goto end;
 c=EVP_MD_CTX_new();
 if(!c||EVP_DigestVerifyInit(c,NULL,NULL,NULL,p)!=1||EVP_DigestVerify(c,s,z,m,msg_len)!=1)goto end;
 if(key_fingerprint(p,kid))goto end;
 lock_cache();
 for(i=0;i<NONCE_CAPACITY;++i){
  nonce_entry*e=&nonce_cache[i];
  if(e->used&&now>e->expires)OPENSSL_cleanse(e,sizeof(*e));
  if(e->used&&e->nonce_len==nonce_len&&CRYPTO_memcmp(e->key_id,kid,32)==0&&CRYPTO_memcmp(e->nonce,nonce,nonce_len)==0){slot=NONCE_CAPACITY;goto cache_done;}
  if(!e->used&&slot==NONCE_CAPACITY)slot=i;
 }
 if(slot<NONCE_CAPACITY){
  nonce_entry*e=&nonce_cache[slot];memcpy(e->key_id,kid,32);memcpy(e->nonce,nonce,nonce_len);e->nonce_len=nonce_len;e->expires=ts+skew;e->used=1;rc=0;
 }
cache_done:
 unlock_cache();
end:
 if(c)EVP_MD_CTX_free(c);
 if(p)EVP_PKEY_free(p);
 if(m){OPENSSL_cleanse(m,msg_len);OPENSSL_free(m);}
 OPENSSL_cleanse(kid,sizeof(kid));
 return rc;
}
