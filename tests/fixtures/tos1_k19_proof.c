/* SPDX-License-Identifier: GPL-3.0-only */
/* K19. Standalone AMD64 ELF. Verify every byte before persisting anything. */
#include <fcntl.h>
#include <sys/syscall.h>

enum { Width=96, Height=40, Bytes=Width*Height*4, Edit=4091, Offset=128*1024*1024-4096 };
static unsigned char sheet[Bytes+1], views[2*Bytes+1], saved[2*Bytes+1];
static const unsigned char edits[2][8] = {"K19-red!", "K19-ink!"};

static long
call(long op, long a, long b, long c)
{
    long result;
    __asm__ volatile("syscall":"=a"(result):"a"(op),"D"(a),"S"(b),"d"(c):
                     "rcx","r11","memory");
    return result;
}

static int
exact(const char *name, unsigned char *p, int n, long offset)
{
    long fd=call(SYS_open,(long)name,O_RDONLY,0);
    int ok=fd>=0;
    if(!ok)return 0;
    if(offset && call(SYS_lseek,fd,offset,0)!=offset)ok=0;
    while(ok && n){
        long got=call(SYS_read,fd,(long)p,n>4096?4096:n);
        if(got<=0 || got>n){ok=0;break;}
        p+=got;
        n-=got;
    }
    if(ok && call(SYS_read,fd,(long)p,1)!=0)ok=0;
    return !call(SYS_close,fd,0,0) && ok;
}

static int
valid(void)
{
    static const int points[][2] = {
        {0,0},{7,10},{15,11},{16,20},{24,30},{33,16},{38,23},
        {42,20},{52,20},{52,30},{52,10},{65,10},{79,36}
    };
    int partial=0;
    for(int i=0;i<13;i++){
        int at=4*((Height-1-points[i][1])*Width+points[i][0]);
        if(sheet[at+3]!=("0101110101101"[i]=='1'?255:0))return 0;
    }
    for(int i=0;i<Bytes;i++){
        if(i%4!=3 && sheet[i])return 0;
        if(sheet[i] && sheet[i]!=255)partial=1;
        for(int view=0;view<2;view++){
            unsigned char want=i>=Edit && i<Edit+8 ? edits[view][i-Edit] : sheet[i];
            if(views[view*Bytes+i]!=want)return 0;
        }
    }
    return partial;
}

long
app_main(long argc,char **argv)
{
    if(!exact("/home/share/sheet",sheet,Bytes,0) ||
       !exact("/home/share/views",views,2*Bytes,0))return 1;
    if(!valid())return 2;
    if(argc==1)return 0;
    if(argc!=2 || !argv[1][0] || argv[1][1])return 3;
    if(argv[1][0]=='s'){
        long fd=call(SYS_open,(long)"/data/print",O_CREAT|O_EXCL|O_WRONLY,0600);
        if(fd<0 || call(SYS_lseek,fd,Offset,0)!=Offset ||
           call(SYS_write,fd,(long)views,2*Bytes)!=2*Bytes ||
           call(SYS_fdatasync,fd,0,0) || call(SYS_close,fd,0,0))return 4;
    }else if(argv[1][0]!='v')return 3;
    if(!exact("/data/print",saved,2*Bytes,Offset))return 5;
    for(int i=0;i<2*Bytes;i++)if(saved[i]!=views[i])return 6;
    return 0;
}
