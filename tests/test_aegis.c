#include "aegis/crypto.h"
#include "aegis/encryption.h"
#include "aegis/certificate.h"
#include "aegis/signing.h"
#include "aegis/verification.h"
#include "aegis/api.h"
#include "aegis/security.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
int main(void){
 unsigned char h[32],api_sig[64],nonce[16];const unsigned char a[]="abc";const unsigned char request[]="AEGIS-API/1\nGET\nexample.test\n/resource\n1700000000\nbody-sha256=demo\n";FILE*f;char b[32]={0},fingerprint[65],pubfingerprint[65];size_t got;int ch;struct stat st;size_t i;
 static const unsigned char e[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
 const char *files[]={"build/plain","build/recovered","build/wrong","build/tampered","build/data.aegis","build/metadata.aegis","build/version.aegis","build/test-private.pem","build/test-public.pem","build/test-cert.pem","build/test.sig","build/other-private.pem","build/other-public.pem","build/other-cert.pem","build/other-content"};
 size_t j;
 for(j=0;j<sizeof(files)/sizeof(files[0]);++j)(void)remove(files[j]);
 if(aegis_sha256(a,3,h)||memcmp(h,e,32))return 1;
 f=fopen("build/plain","wb");if(!f)return 1;if(fwrite("test payload",1,12,f)!=12||fclose(f))return 1;
 if(aegis_encrypt_file("build/plain","build/data.aegis","pass"))return 1;
 if(aegis_decrypt_file("build/data.aegis","build/wrong","bad")==0)return 1;
 if(aegis_decrypt_file("build/data.aegis","build/recovered","pass"))return 1;
 f=fopen("build/recovered","rb");if(!f)return 1;got=fread(b,1,12,f);fclose(f);if(got!=12||memcmp(b,"test payload",12))return 1;
 f=fopen("build/other-content","wb");if(!f)return 1;if(fwrite("different data",1,14,f)!=14||fclose(f))return 1;
 if(aegis_encrypt_file("build/plain","build/metadata.aegis","pass")||aegis_encrypt_file("build/plain","build/version.aegis","pass"))return 1;
 f=fopen("build/metadata.aegis","r+b");if(!f)return 1;if(fseek(f,16,SEEK_SET)||fputc(0,f)==EOF){fclose(f);return 1;}fclose(f);
 f=fopen("build/version.aegis","r+b");if(!f)return 1;if(fseek(f,9,SEEK_SET)||fputc(2,f)==EOF){fclose(f);return 1;}fclose(f);
 if(aegis_decrypt_file("build/metadata.aegis","build/tampered","pass")==0||aegis_decrypt_file("build/version.aegis","build/tampered","pass")==0)return 1;
 f=fopen("build/data.aegis","r+b");if(!f)return 1;if(fseek(f,56,SEEK_SET)){fclose(f);return 1;}ch=fgetc(f);if(ch==EOF||fseek(f,56,SEEK_SET)||fputc(ch^1,f)==EOF){fclose(f);return 1;}fclose(f);
 if(aegis_decrypt_file("build/data.aegis","build/tampered","pass")==0)return 1;
 if(aegis_keygen("build/test-private.pem","build/test-public.pem"))return 1;
 if(aegis_keygen("build/test-private.pem","build/overwrite-public.pem")==0)return 1;
 if(stat("build/test-private.pem",&st)||((st.st_mode&0777)!=0600))return 1;
 if(aegis_certificate_create("build/test-private.pem","build/test-cert.pem"))return 1;
 if(aegis_public_key_id("build/test-cert.pem",fingerprint)||aegis_public_key_id("build/test-public.pem",pubfingerprint)||strcmp(fingerprint,pubfingerprint))return 1;
 if(strlen(fingerprint)!=64||aegis_certificate_info("build/test-cert.pem"))return 1;
 if(aegis_sign_file("build/plain","build/test-private.pem","build/test.sig"))return 1;
 if(aegis_verify_file("build/plain","build/test-cert.pem","build/test.sig"))return 1;
 if(aegis_verify_file_pinned("build/plain","build/test-cert.pem","build/test.sig",fingerprint))return 1;
 if(aegis_verify_file_pinned("build/plain","build/test-cert.pem","build/test.sig","0000000000000000000000000000000000000000000000000000000000000000")==0)return 1;
 if(aegis_verify_file_pinned("build/plain","build/test-cert.pem","build/test.sig","not-a-fingerprint")==0)return 1;
 if(aegis_verify_file("build/other-content","build/test-cert.pem","build/test.sig")==0)return 1;
 if(aegis_keygen("build/other-private.pem","build/other-public.pem")||aegis_certificate_create("build/other-private.pem","build/other-cert.pem"))return 1;
 if(aegis_verify_file("build/plain","build/other-cert.pem","build/test.sig")==0)return 1;
 f=fopen("build/test.sig","r+b");if(!f)return 1;if(fseek(f,44,SEEK_SET)){fclose(f);return 1;}ch=fgetc(f);if(ch==EOF||fseek(f,44,SEEK_SET)||fputc(ch^1,f)==EOF){fclose(f);return 1;}fclose(f);
 if(aegis_verify_file("build/plain","build/test-cert.pem","build/test.sig")==0)return 1;
 for(i=0;i<sizeof(nonce);++i)nonce[i]=(unsigned char)(i+1U);
 if(aegis_api_sign_request(request,sizeof(request)-1U,nonce,sizeof(nonce),"build/test-private.pem",api_sig))return 1;
 if(aegis_api_verify_request(request,sizeof(request)-1U,api_sig,sizeof(api_sig),"build/test-public.pem",1700000000U,1700000000U,60U,nonce,sizeof(nonce)))return 1;
 if(aegis_api_verify_request(request,sizeof(request)-1U,api_sig,sizeof(api_sig),"build/test-public.pem",1700000000U,1700000000U,60U,nonce,sizeof(nonce))==0)return 1;
 nonce[0]^=1U;
 if(aegis_api_verify_request(request,sizeof(request)-1U,api_sig,sizeof(api_sig),"build/test-public.pem",1700000000U,1700000000U,60U,nonce,sizeof(nonce))==0)return 1;
 if(aegis_api_sign_request(request,sizeof(request)-1U,nonce,sizeof(nonce),"build/test-private.pem",api_sig))return 1;
 if(aegis_api_verify_request(request,sizeof(request)-1U,api_sig,sizeof(api_sig),"build/test-public.pem",1700000000U,1700000000U,60U,nonce,sizeof(nonce)))return 1;
 if(aegis_api_verify_request(request,sizeof(request)-1U,api_sig,sizeof(api_sig),"build/test-public.pem",1700000000U,1700001000U,60U,nonce,sizeof(nonce))==0)return 1;
 if(aegis_api_verify_request(request,sizeof(request)-1U,api_sig,sizeof(api_sig),"build/test-public.pem",1700000000U,1700000000U,60U,nonce,8U)==0)return 1;
 if(aegis_security_check("build/plain")!=0)return 1;
 puts("PASS SHA-256; AES-GCM; password, ciphertext, metadata and version rejection; Ed25519 keygen; 0600 private key; X.509 identity; pinned signatures; nonce-bound API signing; timestamp/replay checks; security permissions");
 return 0;
}
