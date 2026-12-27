/* SPDX-License-Identifier: GPL-3.0-only */
/* Build a parent and its helper on the matching Mac. Both workloads
 * use relative paths in a temporary working directory. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef RYZ_HELPER
int
main(int argc,char **argv)
{
    char buf[4];
    if(argc!=2 || strcmp(argv[1],"run") || getppid()==getpid())return 80;
    if(read(12,buf,1)!=-1 || errno!=EBADF)return 81;
    if(lseek(11,0,SEEK_CUR)!=6 || write(11,"child",5)!=5)return 82;
    if(mkdir("stage",0700) || chdir("stage"))return 83;
    if(close(11))return 84;
    return 37;
}
#else
static int
files(void)
{
    int fd,dir,seen=0;
    struct stat st;
    struct dirent *entry;
    DIR *list;
    char data[12];
    umask(0027);
    if(mkdir("work",0777))return 11;
    dir=open("work",O_RDONLY|O_DIRECTORY);
    if(dir<0)return 12;
    fd=openat(dir,"draft",O_CREAT|O_EXCL|O_RDWR,0666);
    if(fd<0 || write(fd,"Ryzova",6)!=6)return 13;
    if(pwrite(fd,"23",2,4095)!=2 || lseek(fd,0,SEEK_CUR)!=6)return 14;
    if(fstat(fd,&st) || st.st_size!=4097 || (st.st_mode&0777)!=0640)return 15;
    if(pread(fd,data,3,4094)!=3 || data[0] || data[1]!='2' || data[2]!='3')return 16;
    if(ftruncate(fd,6) || ftruncate(fd,4097) || pread(fd,data,1,4095)!=1 || data[0])return 17;
    if(ftruncate(fd,6) || write(fd,"23\n",3)!=3 || fsync(fd))return 18;
    if(rename("work/draft","work/item") || stat("work/item",&st) || st.st_size!=9)return 19;
    list=opendir("work");
    if(!list)return 20;
    while((entry=readdir(list))!=NULL)
        if(!strcmp(entry->d_name,"item"))seen++;
    if(seen!=1 || closedir(list))return 21;
    if(unlink("work/item") || access("work/item",F_OK)!=-1 || errno!=ENOENT)return 22;
    if(pread(fd,data,9,0)!=9 || memcmp(data,"Ryzova23\n",9))return 23;
    if(close(fd) || close(dir) || rmdir("work"))return 24;
    return write(1,data,9)!=9;
}

static int
process(void)
{
    char *args[]={"helper","run",NULL},*empty[]={NULL};
    int fd,status;
    pid_t child;
    char buf[16];
    fd=open("shared",O_RDWR|O_CREAT|O_EXCL,0600);
    if(fd<0 || write(fd,"parent",6)!=6)return 31;
    if(dup2(fd,11)!=11 || dup2(fd,12)!=12 || fcntl(12,F_SETFD,FD_CLOEXEC))return 32;
    if(posix_spawn(&child,"./helper",NULL,NULL,args,empty))return 33;
    if(waitpid(child,&status,0)!=child || !WIFEXITED(status) || WEXITSTATUS(status)!=37)return 34;
    if(waitpid(child,&status,WNOHANG)!=-1 || errno!=ECHILD)return 35;
    if(lseek(fd,0,SEEK_CUR)!=11 || write(12,"\n",1)!=1)return 36;
    if(pread(fd,buf,12,0)!=12 || memcmp(buf,"parentchild\n",12))return 37;
    if(close(11) || close(12) || close(fd) || unlink("shared") || rmdir("stage"))return 38;
    return write(1,buf,12)!=12;
}

int
main(int argc,char **argv)
{
    if(argc!=2)return 2;
    return !strcmp(argv[1],"files")?files():process();
}
#endif
