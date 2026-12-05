#include "integrity_baseline.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
int main(void)
{
    char base[]="/tmp/airbotz-baseline.XXXXXX", *dir=mkdtemp(base);
    char root[1024], file[1024], state[1024];
    struct integrity_root_candidate candidate;
    struct integrity_baseline_result result;
    struct integrity_change *changes=NULL;
    size_t change_count=0;
    int statefd,fd;
    assert(dir);
    assert(snprintf(root,sizeof(root),"%s/root",dir)>0);
    assert(snprintf(state,sizeof(state),"%s/state",dir)>0);
    assert(mkdir(root,0700)==0 && mkdir(state,0700)==0);
    assert(snprintf(file,sizeof(file),"%s/file",root)>0);
    fd=open(file,O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(fd>=0 && write(fd,"original",8)==8 && close(fd)==0);
    statefd=open(state,O_RDONLY|O_DIRECTORY); assert(statefd>=0);
    candidate.path=root; candidate.prefix="root"; candidate.required=1;
    errno=0;
    assert(integrity_baseline_update_at(statefd,"missing.db",getuid(),
        &candidate,1,1,&result)==-1 && errno==ENOENT);
    assert(integrity_baseline_init_at(statefd,"baseline.db",getuid(),&candidate,1,1,&result)==0);
    assert(result.generation==1);
    errno=0;
    assert(integrity_baseline_init_at(statefd,"baseline.db",getuid(),&candidate,1,1,&result)==-1 && errno==EEXIST);
    assert(integrity_baseline_verify_at(statefd,"baseline.db",getuid(),&candidate,1,1,&changes,&change_count,&result)==0);
    assert(result.generation==1);
    assert(result.changes.unchanged==2 && result.changes.added==0);
    integrity_changes_free(changes); changes=NULL;
    assert(unlink(file)==0);
    fd=open(file,O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(fd>=0 && write(fd,"changed",7)==7 && close(fd)==0);
    assert(integrity_baseline_verify_at(statefd,"baseline.db",getuid(),&candidate,1,1,&changes,&change_count,&result)==0);
    assert(result.changes.modified==1 && result.changes.unchanged==1);
    integrity_changes_free(changes); changes=NULL;
    assert(integrity_baseline_verify_at(statefd,"baseline.db",getuid(),&candidate,1,2,&changes,&change_count,&result)==-1);
    assert(errno==ESTALE && changes==NULL && change_count==0);
    assert(integrity_baseline_update_at(statefd,"baseline.db",getuid(),&candidate,1,1,&result)==0);
    assert(result.generation==2);
    assert(integrity_baseline_verify_at(statefd,"baseline.db",getuid(),&candidate,1,1,&changes,&change_count,&result)==0);
    assert(result.generation==2);
    assert(result.changes.unchanged==2 && result.changes.modified==0);
    integrity_changes_free(changes);
    unlink(file); unlinkat(statefd,"baseline.db",0); close(statefd);
    rmdir(root); rmdir(state); rmdir(dir);
    puts("PASS: baseline init is no-clobber, verify detects changes and policy drift, update is explicit");
    return 0;
}
