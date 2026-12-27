/* SPDX-License-Identifier: GPL-3.0-only */
/* Test internal descriptor/cache transitions without timing-dependent races. */
#define CW_SCALE_NO_MAIN
#include "scale.c"
#include <assert.h>

int main(void)
{
    CliInputs *fs=calloc(1,sizeof *fs);
    CliSource *file;
    unsigned char b[2];
    int fd;
    assert(fs);
    fs->count=1;
    file=&fs->sources[0];
    fd=open("original",O_RDWR|O_CREAT|O_EXCL,0600);
    assert(fd>=0 && write(fd,"A",1)==1 && pwrite(fd,"BC",2,SPage)==2);
    assert(cli_pin(file,"original"));
    assert(!rename("original","renamed"));
    assert(!link("source","original"));
    /* Neither a path replacement nor another cache fill can retarget the fd. */
    assert(cli_fetch(fs,file,0,b,1)==CW_OK && b[0]=='A');
    assert(cli_fetch(fs,file,SPage,b,2)==CW_OK && b[0]=='B' && b[1]=='C');
    assert(fs->loads==2 && fs->fetched==SPage+2);
    fs->bytes=CliReadLimit-1;
    assert(cli_fetch(fs,file,0,b,2)==CW_BOUNDS);
    fs->bytes=0;
    fs->fetched=CliReadLimit;
    fs->frames[0].source=NULL;
    assert(cli_fetch(fs,file,0,b,1)==CW_BOUNDS);
    fs->fetched=0;
    assert(ftruncate(fd,1)==0);
    assert(cli_fetch(fs,file,0,b,1)==CW_API);
    assert(fs->frames[0].source==NULL);
    assert(!close(fd));
    fd=file->fd;
    cli_release_files(fs);
    assert(fcntl(fd,F_GETFD)<0);
    return 0;
}
