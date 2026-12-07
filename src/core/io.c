#define _POSIX_C_SOURCE 200809L
#include "aegis/aegis.h"
#include "aegis/core.h"
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
int aegis_read_file(const char *p,unsigned char **o,size_t *n){
 FILE *f; long z; unsigned char *b;
 if(!p||!o||!n||(f=fopen(p,"rb"))==NULL)return -1;
 if(fseek(f,0,SEEK_END)||(z=ftell(f))<0||(unsigned long)z>AEGIS_MAX_FILE||fseek(f,0,SEEK_SET)){fclose(f);return -1;}
 b=malloc(z?(size_t)z:1U);if(!b){fclose(f);return -1;}
 if(fread(b,1,(size_t)z,f)!=(size_t)z||fclose(f)){free(b);return -1;}
 *o=b;*n=(size_t)z;return 0;
}
int aegis_write_file(const char *p,const unsigned char *b,size_t n,int exclusive){
 int fd;FILE *f;if(!p||(!b&&n))return -1;
 fd=open(p,O_WRONLY|O_CREAT|(exclusive?O_EXCL:O_TRUNC),S_IRUSR|S_IWUSR);if(fd<0)return -1;
 f=fdopen(fd,"wb");if(!f){close(fd);return -1;}
 if(fwrite(b,1,n,f)!=n||fflush(f)){fclose(f);return -1;}
 return fclose(f)?-1:0;
}
