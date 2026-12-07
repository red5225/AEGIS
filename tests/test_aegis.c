#include "aegis/crypto.h"
#include "aegis/encryption.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){
 unsigned char h[32];const unsigned char a[]="abc";
 static const unsigned char e[32]={0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
 FILE*f;char b[32]={0};size_t got;
 if(aegis_sha256(a,3,h)||memcmp(h,e,32))return 1;
 f=fopen("build/plain","wb");if(!f)return 1;if(fwrite("test payload",1,12,f)!=12||fclose(f))return 1;
 if(aegis_encrypt_file("build/plain","build/data.aegis","pass"))return 1;
 if(aegis_decrypt_file("build/data.aegis","build/wrong","bad")==0)return 1;
 if(aegis_decrypt_file("build/data.aegis","build/recovered","pass"))return 1;
 f=fopen("build/recovered","rb");if(!f)return 1;got=fread(b,1,12,f);fclose(f);if(got!=12||memcmp(b,"test payload",12))return 1;
 f=fopen("build/data.aegis","r+b");if(!f)return 1;if(fseek(f,56,SEEK_SET)){fclose(f);return 1;} {int ch=fgetc(f);if(ch==EOF||fseek(f,56,SEEK_SET)||fputc(ch^1,f)==EOF){fclose(f);return 1;}}fclose(f);
 if(aegis_decrypt_file("build/data.aegis","build/tampered","pass")==0)return 1;
 puts("PASS SHA-256 vector, AES-GCM roundtrip, wrong-password rejection, ciphertext-tamper rejection");return 0;
}
