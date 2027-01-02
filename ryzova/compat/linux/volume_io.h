/* SPDX-License-Identifier: GPL-3.0-only */
/* Launcher-private descriptors. Only the prelabelled second QEMU test
 * disk qualifies. The ELF chooses neither the device nor the command. */
/* Retry only a busy lease before reading metadata or executing code. */
static unsigned int vol_delay(unsigned int waits,unsigned int attempt)
{
    if(waits<=500)return 10;
    return attempt<4?10U<<attempt:100;
}
#ifdef RYZ_PLAN9
static int vol_open(Volume *v, ResourceHost *h, int writable, unsigned int waits)
{
    char ctl[512];
    int fd, n;
    if(strcmp(h->root,"/dev/sd01"))return 0;
    /* Cooperating launchers share this volatile service name. Do not
     * rely on rawinuse being set by every devsd version. */
    for(;;){
        v->lease=create("#s/compact-linux-l21",OWRITE|OEXCL|ORCLOSE,0600);
        if(v->lease>=0)break;
        if(v->waits>=waits || host_error()!=-17)return 0;
        sleep(vol_delay(waits,v->waits));
        v->waits++;
    }
    fd=open("#S/sd01/ctl",OREAD);
    if(fd<0)return 0;
    n=read(fd,ctl,sizeof ctl-1);
    close(fd);
    if(n<=0 || n>=sizeof ctl-1)return 0;
    ctl[n]=0;
    if(v->meta==VOL_META_V8){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L28 ",27) ||
           !strstr(ctl,"\ngeometry 301992448 512\npart data 0 301992448\nbinding sd0 virtio\n"))return 0;
    }else if(v->meta==VOL_META_V7){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L27 ",27) ||
           !strstr(ctl,"\ngeometry 150996224 512\npart data 0 150996224\nbinding sd0 virtio\n"))return 0;
    }else if(v->meta==VOL_META_V6){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L26 ",27) ||
           !strstr(ctl,"\ngeometry 75498496 512\npart data 0 75498496\nbinding sd0 virtio\n"))return 0;
    }else if(v->meta==VOL_META_V5){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L25 ",27) ||
           !strstr(ctl,"\ngeometry 37749248 512\npart data 0 37749248\nbinding sd0 virtio\n"))return 0;
    }else if(v->meta==VOL_META_V4){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L24 ",27) ||
           !strstr(ctl,"\ngeometry 18874624 512\npart data 0 18874624\nbinding sd0 virtio\n"))return 0;
    }else if(v->packed){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L23 ",27) ||
           !strstr(ctl,"\ngeometry 9437312 512\npart data 0 9437312\nbinding sd0 virtio\n"))return 0;
    }else if(v->page_size==VOL_MAX_PAGE){
        if(strncmp(ctl,"inquiry QEMU    RYZOVA-L22 ",27) ||
           !strstr(ctl,"\ngeometry 2621568 512\npart data 0 2621568\nbinding sd0 virtio\n"))return 0;
    }else if(strncmp(ctl,"inquiry QEMU    RYZOVA-L21 ",27) ||
       !strstr(ctl,"\ngeometry 262272 512\npart data 0 262272\nbinding sd0 virtio\n"))return 0;
    v->raw=open("#S/sd01/raw",ORDWR);
    if(v->raw<0)return 0;
    v->fd=open("#S/sd01/data",writable?ORDWR:OREAD);
    return v->fd>=0;
}
static int vol_flush(Volume *v)
{
    unsigned char cmd[10],status[32];
    int n,i;
    memset(cmd,0,sizeof cmd);
    cmd[0]=0x35; /* SYNCHRONIZE CACHE(10), IMMED clear, whole LUN */
    if(write(v->raw,cmd,sizeof cmd)!=sizeof cmd || write(v->raw,status,0)!=0)return 0;
    n=read(v->raw,status,sizeof status);
    if(n<=0)return 0;
    for(i=0;i<n && status[i]==' ';i++);
    if(i==n || status[i++]!='0')return 0;
    for(;i<n;i++)if(status[i] && status[i]!=' ' && status[i]!='\n')return 0;
    return 1;
}
#else
static int vol_open(Volume *v, ResourceHost *h, int writable, unsigned int waits)
{
    struct stat st;
    v->fd=openat(h->root,"volume.img",(writable?O_RDWR:O_RDONLY)|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(v->fd<0)return 0;
    while(flock(v->fd,LOCK_EX|LOCK_NB)){
        if(errno!=EWOULDBLOCK || v->waits>=waits)return 0;
        usleep(1000*vol_delay(waits,v->waits));
        v->waits++;
    }
    return !fstat(v->fd,&st) && S_ISREG(st.st_mode) && st.st_nlink==1 &&
           st.st_size>=0 && (uint64_t)st.st_size==2*(v->meta+(uint64_t)VOL_FILES*v->limit);
}
static int vol_flush(Volume *v)
{
    return fsync(v->fd)==0;
}
#endif
static void vol_close(Volume *v)
{
    if(v->fd>=0)close(v->fd);
#ifdef RYZ_PLAN9
    if(v->raw>=0)close(v->raw);
    if(v->lease>=0)close(v->lease);
#endif
    free(v->cache);
    free(v);
}
