#include "aegis/core.h"
#include "aegis/verification.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#define SIG_HEADER 44U
#define SIG_SIZE 108U
static int hex_nibble(char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;}
static int decode_fingerprint(const char*s,unsigned char out[32]){
 size_t i;if(!s||strlen(s)!=64)return -1;
 for(i=0;i<32;++i){int a=hex_nibble(s[i*2]),b=hex_nibble(s[i*2+1]);if(a<0||b<0)return -1;out[i]=(unsigned char)((a<<4)|b);}
 return 0;
}
static int verify_file(const char*i,const char*k,const char*s,const char*expected){
 unsigned char*d=NULL,*v=NULL,*der=NULL,*q,h[32],pin[32];size_t n=0,z=0;unsigned int hn=0;
 FILE*f=NULL;EVP_PKEY*p=NULL;EVP_MD_CTX*c=NULL;X509*x=NULL;int dn,r=-1;
 if(!i||!k||!s||aegis_read_file(i,&d,&n)||aegis_read_file(s,&v,&z)||z!=SIG_SIZE)goto end;
 if(memcmp(v,"AEGISSIG",8)||v[8]!=0||v[9]!=1||v[10]!=0||v[11]!=1)goto end;
 if(expected&&decode_fingerprint(expected,pin))goto end;
 f=fopen(k,"rb");if(!f)goto end;
 p=PEM_read_PUBKEY(f,NULL,NULL,NULL);
 if(!p){rewind(f);ERR_clear_error();x=PEM_read_X509(f,NULL,NULL,NULL);if(x){
   int nb=X509_cmp_current_time(X509_get0_notBefore(x));
   int na=X509_cmp_current_time(X509_get0_notAfter(x));
   if(nb>=0||na<=0)goto end;
   p=X509_get_pubkey(x);if(!p||X509_verify(x,p)!=1){if(p)EVP_PKEY_free(p);p=NULL;}
 }}
 fclose(f);f=NULL;
 if(!p||EVP_PKEY_id(p)!=EVP_PKEY_ED25519)goto end;
 dn=i2d_PUBKEY(p,NULL);if(dn<=0)goto end;
 der=OPENSSL_malloc((size_t)dn);if(!der)goto end;q=der;
 if(i2d_PUBKEY(p,&q)!=dn||EVP_Digest(der,(size_t)dn,h,&hn,EVP_sha256(),NULL)!=1||hn!=32||CRYPTO_memcmp(h,v+12,32)!=0)goto end;
 if(expected&&CRYPTO_memcmp(h,pin,32)!=0)goto end;
 c=EVP_MD_CTX_new();if(c&&EVP_DigestVerifyInit(c,NULL,NULL,NULL,p)==1&&EVP_DigestVerify(c,v+SIG_HEADER,64,d,n)==1)r=0;
end:
 if(f)fclose(f);
 if(c)EVP_MD_CTX_free(c);
 if(x)X509_free(x);
 if(p)EVP_PKEY_free(p);
 if(der)OPENSSL_free(der);
 free(d);
 free(v);
 OPENSSL_cleanse(pin,sizeof(pin));
 return r;
}
int aegis_verify_file(const char*i,const char*k,const char*s){return verify_file(i,k,s,NULL);}
int aegis_verify_file_pinned(const char*i,const char*k,const char*s,const char*f){if(!f)return -1;return verify_file(i,k,s,f);}
