#include "integrity_db.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>

int
main(void)
{
    char template[]="/tmp/airbotz-integrity-db.XXXXXX";
    char *dir=mkdtemp(template);
    struct integrity_entry input[2],*output=NULL;
    size_t count=0;
    int dfd,fd;
    assert(dir!=NULL);
    dfd=open(dir,O_RDONLY|O_DIRECTORY);
    assert(dfd>=0);
    memset(input,0,sizeof(input));
    strcpy(input[0].path,"usr/local/bin/airbotz");
    input[0].type=INTEGRITY_OBJECT_REGULAR;
    input[0].uid=(uint64_t)getuid();
    input[0].gid=(uint64_t)getgid();
    input[0].mode=0555;
    input[0].size=1234;
    memset(input[0].sha256,0x5a,sizeof(input[0].sha256));
    strcpy(input[1].path,"etc/airbotz");
    input[1].type=INTEGRITY_OBJECT_DIRECTORY;
    assert(integrity_db_write_at(dfd,"baseline.db",getuid(),input,2)==0);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output,&count)==0);
    assert(count==2);
    assert(strcmp(output[0].path,input[0].path)==0);
    assert(output[0].mode==input[0].mode);
    assert(output[0].size==input[0].size);
    assert(memcmp(output[0].sha256,input[0].sha256,32)==0);
    integrity_db_free(output);
    output=NULL;
    strcpy(input[0].path,"../escape");
    assert(integrity_db_write_at(dfd,"baseline.db",getuid(),input,2)!=0);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output,&count)==0);
    assert(count==2);
    integrity_db_free(output);
    fd=openat(dfd,"baseline.db",O_WRONLY);
    assert(fd>=0);
    assert(pwrite(fd,"X",1,0)==1);
    close(fd);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output,&count)!=0);
    close(dfd);
    unlinkat(AT_FDCWD,dir,AT_REMOVEDIR);
    {
        char path[256];
        snprintf(path,sizeof(path),"%s/baseline.db",dir);
        unlink(path);
        rmdir(dir);
    }
    puts("PASS: integrity manifest storage, atomic replacement and validation");
    return 0;
}
