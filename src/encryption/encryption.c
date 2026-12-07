#include "aegis/aegis.h"
#include "aegis/core.h"
#include "aegis/crypto.h"
#include "aegis/encryption.h"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define H 56U
#define T 16U
static void p32(unsigned char*p,unsigned v){p[0]=(unsigned char)(v>>24);p[1]=(unsigned char)(v>>16);p[2]=(unsigned char)(v>>8);p[3]=(unsigned char)v;}
static unsigned g32(const unsigned char*p){return ((unsigned)p[0]<<24)|((unsigned)p[1]<<16)|((unsigned)p[2]<<8)|p[3];}
static int valid_header(const unsigned char*b,size_t n){
 return n>=H+T&&!memcmp(b,"AEGISENC",8)&&b[8]==0&&b[9]==1&&b[10]==0&&b[11]==1&&b[12]==0&&b[13]==1&&b[14]==0&&b[15]==0&&g32(b+16)==32768&&g32(b+20)==8&&g32(b+24)==1&&n-H-T<=AEGIS_MAX_FILE;
}
int aegis_encrypt_file(const char *in,const char *out,const char *pw){
 unsigned char *d=NULL,*b=NULL,k[32]={0};size_t n=0,z=0;int l=0,f=0,r=-1;EVP_CIPHER_CTX*c=NULL;
 if(aegis_read_file(in,&d,&n)||n>AEGIS_MAX_FILE-H-T)goto done;
 z=H+n+T;b=calloc(z,1);if(!b)goto done;
 memcpy(b,"AEGISENC",8);b[9]=1;b[11]=1;b[13]=1;p32(b+16,32768);p32(b+20,8);p32(b+24,1);
 if(aegis_random(b+28,16)||aegis_random(b+44,12)||aegis_derive_key(pw,b+28,k))goto done;
 c=EVP_CIPHER_CTX_new();if(!c)goto done;
 if(EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,NULL,NULL)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,NULL)!=1||EVP_EncryptInit_ex(c,NULL,NULL,k,b+44)!=1||EVP_EncryptUpdate(c,NULL,&l,b,H)!=1||EVP_EncryptUpdate(c,b+H,&l,d,(int)n)!=1||EVP_EncryptFinal_ex(c,b+H+l,&f)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,T,b+H+n)!=1)goto done;
 r=aegis_write_file(out,b,z,1);
done:
 if(c)EVP_CIPHER_CTX_free(c);
 if(d){OPENSSL_cleanse(d,n);free(d);}
 if(b){OPENSSL_cleanse(b,z);free(b);}
 OPENSSL_cleanse(k,32);
 return r;
}
int aegis_decrypt_file(const char *in,const char *out,const char *pw){
 unsigned char*b=NULL,*d=NULL,k[32]={0};size_t n=0,z=0;int l=0,f=0,r=-1;EVP_CIPHER_CTX*c=NULL;
 if(aegis_read_file(in,&b,&n)||!valid_header(b,n))goto done;
 z=n-H-T;d=malloc(z?z:1U);if(!d||aegis_derive_key(pw,b+28,k))goto done;
 c=EVP_CIPHER_CTX_new();if(!c)goto done;
 if(EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,NULL,NULL)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_IVLEN,12,NULL)!=1||EVP_DecryptInit_ex(c,NULL,NULL,k,b+44)!=1||EVP_DecryptUpdate(c,NULL,&l,b,H)!=1||EVP_DecryptUpdate(c,d,&l,b+H,(int)z)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,T,b+H+z)!=1||EVP_DecryptFinal_ex(c,d+l,&f)!=1)goto done;
 r=aegis_write_file(out,d,z,1);
done:
 if(c)EVP_CIPHER_CTX_free(c);
 if(d){OPENSSL_cleanse(d,z);free(d);}
 free(b);
 OPENSSL_cleanse(k,32);
 return r;
}
int aegis_inspect_file(const char*p){
 unsigned char*b=NULL;size_t n=0;int r=-1;
 if(aegis_read_file(p,&b,&n))return -1;
 if(valid_header(b,n)){printf("AEGISENC v1 AES-256-GCM scrypt payload=%zu bytes\n",n-H-T);r=0;}
 free(b);return r;
}
