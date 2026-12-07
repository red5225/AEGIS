#include "aegis/crypto.h"
#include "aegis/encryption.h"
#include "aegis/signing.h"
#include "aegis/verification.h"
#include "aegis/api.h"
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){
 unsigned char h[32],sig[64];const unsigned char a[]="abc",msg[]="POST\n/api/v1/items\nnonce=one\nbody-sha256=example";
 static const unsigned char e[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
 FILE*f;char b[32]={0};size_t got,sl=sizeof sig;EVP_PKEY_CTX*kc=NULL;EVP_PKEY*pk=NULL;EVP_MD_CTX*mc=NULL;
 if(aegis_sha256(a,3,h)||memcmp(h,e,32))return 1;
 f=fopen("build/plain","wb");if(!f)return 1;if(fwrite("test payload",1,12,f)!=12||fclose(f))return 1;
 if(aegis_encrypt_file("build/plain","build/data.aegis","pass"))return 1;
 if(aegis_decrypt_file("build/data.aegis","build/wrong","bad")==0)return 1;
 if(aegis_decrypt_file("build/data.aegis","build/recovered","pass"))return 1;
 f=fopen("build/recovered","rb");if(!f)return 1;got=fread(b,1,12,f);fclose(f);if(got!=12||memcmp(b,"test payload",12))return 1;
 f=fopen("build/data.aegis","r+b");if(!f)return 1;if(fseek(f,56,SEEK_SET)){fclose(f);return 1;} {int ch=fgetc(f);if(ch==EOF||fseek(f,56,SEEK_SET)||fputc(ch^1,f)==EOF){fclose(f);return 1;}}fclose(f);
 if(aegis_decrypt_file("build/data.aegis","build/tampered","pass")==0)return 1;
 kc=EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519,NULL);if(!kc||EVP_PKEY_keygen_init(kc)!=1||EVP_PKEY_keygen(kc,&pk)!=1)goto fail;
 f=fopen("build/private.pem","wb");if(!f)goto fail;if(PEM_write_PrivateKey(f,pk,NULL,NULL,0,NULL,NULL)!=1||fclose(f))goto fail;
 f=fopen("build/public.pem","wb");if(!f)goto fail;if(PEM_write_PUBKEY(f,pk)!=1||fclose(f))goto fail;
 if(aegis_sign_file("build/plain","build/private.pem","build/file.sig")||aegis_verify_file("build/plain","build/public.pem","build/file.sig"))goto fail;
 mc=EVP_MD_CTX_new();if(!mc||EVP_DigestSignInit(mc,NULL,NULL,NULL,pk)!=1||EVP_DigestSign(mc,sig,&sl,msg,sizeof msg-1)!=1)goto fail;
 if(aegis_api_verify(msg,sizeof msg-1,sig,sl,"build/public.pem",1000,1000,30))goto fail;
 if(aegis_api_verify(msg,sizeof msg-1,sig,sl,"build/public.pem",1000,900,30)==0)goto fail;
 sig[0]^=1;if(aegis_api_verify(msg,sizeof msg-1,sig,sl,"build/public.pem",1000,1000,30)==0)goto fail;
 EVP_MD_CTX_free(mc);EVP_PKEY_free(pk);EVP_PKEY_CTX_free(kc);
 puts("PASS SHA-256, AES-GCM roundtrip, wrong-password and tamper rejection, Ed25519 signing, API signature and timestamp checks");return 0;
fail:if(mc)EVP_MD_CTX_free(mc);if(pk)EVP_PKEY_free(pk);if(kc)EVP_PKEY_CTX_free(kc);fprintf(stderr,"FAIL crypto tests\n");return 1;
}
