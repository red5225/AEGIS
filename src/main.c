#include "aegis/aegis.h"
#include "aegis/core.h"
#include "aegis/crypto.h"
#include "aegis/encryption.h"
#include "aegis/signing.h"
#include "aegis/verification.h"
#include "aegis/security.h"
#include "aegis/certificate.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void help(void){puts("AEGIS " AEGIS_VERSION "\nCommands:\n  info | version | self-test\n  keygen PRIVATE.pem PUBLIC.pem\n  cert-create PRIVATE.pem CERT.pem\n  cert-info CERT.pem\n  hash FILE\n  encrypt IN OUT | decrypt IN OUT (password entered interactively)\n  sign FILE PRIVATE.pem SIG | verify FILE PUBLIC.pem-or-CERT.pem SIG [EXPECTED_SHA256_FINGERPRINT]\n  inspect FILE | security-check FILE");}
int main(int ac,char**av){
 const char*c=strrchr(av[0],'/');unsigned char*d=NULL,h[32];char password[1024]={0};size_t n=0;int r=1,i,alias=0;
 c=c?c+1:av[0];
 if(!strcmp(c,"aegis-sign")){c="sign";alias=1;}else if(!strcmp(c,"aegis-verify")){c="verify";alias=1;}else if(!strcmp(c,"aegis-encrypt")){c="encrypt";alias=1;}else if(!strcmp(c,"aegis-inspect")){c="inspect";alias=1;}else c=ac>1?av[1]:"help";
 if(!strcmp(c,"help")||!strcmp(c,"--help")){help();return 0;}
 if(!strcmp(c,"info")||!strcmp(c,"version")){printf("AEGIS %s OpenSSL %s\n",AEGIS_VERSION,OpenSSL_version(OPENSSL_VERSION));return 0;}
 if(!strcmp(c,"self-test")){const unsigned char a[]="abc";if(aegis_sha256(a,3,h))return 1;puts("SHA-256 backend operational");return 0;}
 if(!strcmp(c,"keygen")&&ac==4)r=aegis_keygen(av[2],av[3])?1:0;
 else if(!strcmp(c,"cert-create")&&ac==4)r=aegis_certificate_create(av[2],av[3])?1:0;
 else if(!strcmp(c,"cert-info")&&ac==3)r=aegis_certificate_info(av[2])?1:0;
 else if(!strcmp(c,"hash")&&ac==3){if(!aegis_read_file(av[2],&d,&n)&&!aegis_sha256(d,n,h)){for(i=0;i<32;i++)printf("%02x",h[i]);puts("");r=0;}}
 else if(!strcmp(c,"encrypt")&&((!alias&&ac==4)||(alias&&ac==3))){
   if(EVP_read_pw_string(password,(int)sizeof(password),"Encryption password: ",1)==0)r=aegis_encrypt_file(av[alias?1:2],av[alias?2:3],password)?1:0;
   OPENSSL_cleanse(password,sizeof(password));
 }
 else if(!strcmp(c,"decrypt")&&ac==4){
   if(EVP_read_pw_string(password,(int)sizeof(password),"Decryption password: ",0)==0)r=aegis_decrypt_file(av[2],av[3],password)?1:0;
   OPENSSL_cleanse(password,sizeof(password));
 }
 else if(!strcmp(c,"inspect")&&((!alias&&ac==3)||(alias&&ac==2)))r=aegis_inspect_file(av[alias?1:2])?1:0;
 else if(!strcmp(c,"sign")&&((!alias&&ac==5)||(alias&&ac==4)))r=aegis_sign_file(av[alias?1:2],av[alias?2:3],av[alias?3:4])?1:0;
 else if(!strcmp(c,"verify")&&((!alias&&(ac==5||ac==6))||(alias&&(ac==4||ac==5))))r=(alias?(ac==5?aegis_verify_file_pinned(av[1],av[2],av[3],av[4]):aegis_verify_file(av[1],av[2],av[3])):(ac==6?aegis_verify_file_pinned(av[2],av[3],av[4],av[5]):aegis_verify_file(av[2],av[3],av[4])))?1:0;
 else if(!strcmp(c,"security-check")&&ac==3)r=aegis_security_check(av[2]);
 else{help();r=64;}
 if(r==1)fprintf(stderr,"AEGIS: operation failed\n");
 free(d);
 OPENSSL_cleanse(password,sizeof(password));
 return r;
}
