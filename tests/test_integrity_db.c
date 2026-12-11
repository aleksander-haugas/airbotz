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
    struct integrity_db_profile input_profile, output_profile;
    size_t count=0;
    int dfd,fd;
    assert(dir!=NULL);
    dfd=open(dir,O_RDONLY);
    assert(dfd>=0);
    memset(input,0,sizeof(input));
    memset(&input_profile,0,sizeof(input_profile));
    input_profile.policy_version=1;
    input_profile.root_count=16;
    memset(input_profile.policy_sha256,0xa5,sizeof(input_profile.policy_sha256));
    strcpy(input[0].path,"usr/local/bin/airbotz");
    input[0].type=INTEGRITY_OBJECT_REGULAR;
    input[0].uid=(uint64_t)getuid();
    input[0].gid=(uint64_t)getgid();
    input[0].mode=0555;
    input[0].size=1234;
    memset(input[0].sha256,0x5a,sizeof(input[0].sha256));
    strcpy(input[1].path,"etc/airbotz");
    input[1].type=INTEGRITY_OBJECT_DIRECTORY;
    assert(integrity_db_write_at(dfd,"baseline.db",getuid(),&input_profile,input,2)==0);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output_profile,&output,&count)==0);
    assert(output_profile.policy_version==input_profile.policy_version);
    assert(output_profile.root_count==input_profile.root_count);
    assert(memcmp(output_profile.policy_sha256,input_profile.policy_sha256,32)==0);
    assert(count==2);
    assert(strcmp(output[0].path,input[0].path)==0);
    assert(output[0].mode==input[0].mode);
    assert(output[0].size==input[0].size);
    assert(memcmp(output[0].sha256,input[0].sha256,32)==0);
    integrity_db_free(output);
    output=NULL;
    strcpy(input[0].path,"../escape");
    assert(integrity_db_write_at(dfd,"baseline.db",getuid(),&input_profile,input,2)!=0);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output_profile,&output,&count)==0);
    assert(count==2);
    integrity_db_free(output);
    fd=openat(dfd,"baseline.db",O_WRONLY);
    assert(fd>=0);
    assert(pwrite(fd,"X",1,0)==1);
    close(fd);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output_profile,&output,&count)!=0);
    unlinkat(dfd,"baseline.db",0);

    /* A FIFO at the manifest path must fail promptly rather than block open(). */
    assert(mkfifoat(dfd,"baseline.db",0600)==0);
    assert(integrity_db_read_at(dfd,"baseline.db",getuid(),&output_profile,&output,&count)!=0);
    unlinkat(dfd,"baseline.db",0);
    close(dfd);
    rmdir(dir);
    puts("PASS: integrity manifest storage, atomic replacement and validation");
    return 0;
}
