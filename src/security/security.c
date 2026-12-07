#include "aegis/security.h"
#include <stdio.h>
#include <sys/stat.h>
int aegis_security_check(const char*p){struct stat s;if(!p||stat(p,&s)){fprintf(stderr,"SECURITY_FAIL: cannot stat file\n");return 2;}if(!S_ISREG(s.st_mode)){fprintf(stderr,"SECURITY_FAIL: not regular file\n");return 2;}if(s.st_mode&(S_IWGRP|S_IWOTH)){fprintf(stderr,"SECURITY_WARN: group/world writable\n");return 1;}puts("SECURITY_OK");return 0;}
