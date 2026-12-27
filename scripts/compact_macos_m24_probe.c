/* SPDX-License-Identifier: GPL-3.0-only */
/* "local" runs on macOS and in Ryzova. "broker" and "sender" run only
 * under the opt-in interpreter with the same image as the helper. */
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <spawn.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xpc/xpc.h>

typedef struct Packet Packet;
struct Packet {
    mach_msg_header_t h;
    unsigned value;
    unsigned trailer[32];
};

static int
sendword(mach_port_t dest,mach_port_t reply,unsigned value,int once)
{
    Packet p;
    memset(&p,0,sizeof p);
    p.h.msgh_bits=MACH_MSGH_BITS(once?MACH_MSG_TYPE_MOVE_SEND_ONCE:MACH_MSG_TYPE_COPY_SEND,
                                reply?MACH_MSG_TYPE_MAKE_SEND_ONCE:0);
    p.h.msgh_size=sizeof p.h+4;
    p.h.msgh_remote_port=dest;
    p.h.msgh_local_port=reply;
    p.h.msgh_id=240;
    p.value=value;
    return mach_msg(&p.h,MACH_SEND_MSG|MACH_SEND_TIMEOUT,p.h.msgh_size,0,0,0,0);
}

static int
receive(Packet *p,mach_port_t port)
{
    return mach_msg(&p->h,MACH_RCV_MSG|MACH_RCV_TIMEOUT,0,sizeof *p,port,0,0);
}

static int
local(void)
{
    mach_port_t port,reply;
    Packet p;
    xpc_object_t d,list,copy;
    const char *bytes;
    size_t n;
    if(mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&port) ||
       mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&reply))return 11;
    if(mach_port_insert_right(mach_task_self(),port,port,MACH_MSG_TYPE_MAKE_SEND))return 12;
    if(sendword(port,reply,41,0) || receive(&p,port))return 13;
    if(p.h.msgh_id!=240 || p.h.msgh_local_port!=port || !p.h.msgh_remote_port ||
       MACH_MSGH_BITS_REMOTE(p.h.msgh_bits)!=MACH_MSG_TYPE_PORT_SEND_ONCE || p.value!=41)return 14;
    if(sendword(p.h.msgh_remote_port,0,p.value+1,1) || receive(&p,reply) || p.value!=42)return 15;
    if(receive(&p,port)!=MACH_RCV_TIMED_OUT)return 16;
    if(mach_port_destroy(mach_task_self(),port) || mach_port_destroy(mach_task_self(),reply))return 17;
    d=xpc_dictionary_create(NULL,NULL,0);
    list=xpc_array_create(NULL,0);
    xpc_array_set_string(list,XPC_ARRAY_APPEND,"Ryzova");
    xpc_dictionary_set_value(d,"items",list);
    xpc_release(list);
    xpc_dictionary_set_int64(d,"delta",-42);
    xpc_dictionary_set_data(d,"data","I\0C",3);
    xpc_dictionary_set_bool(d,"ok",1);
    copy=xpc_copy(d);
    xpc_dictionary_set_int64(d,"delta",0);
    xpc_release(d);
    if(!copy || xpc_get_type(copy)!=XPC_TYPE_DICTIONARY ||
       xpc_dictionary_get_count(copy)!=4 || xpc_dictionary_get_int64(copy,"delta")!=-42 ||
       !xpc_dictionary_get_bool(copy,"ok"))return 18;
    bytes=xpc_dictionary_get_data(copy,"data",&n);
    if(!bytes || n!=3 || memcmp(bytes,"I\0C",3))return 19;
    list=xpc_dictionary_get_value(copy,"items");
    if(xpc_array_get_count(list)!=1 || strcmp(xpc_array_get_string(list,0),"Ryzova"))return 20;
    xpc_release(copy);
    return write(1,"Mach+XPC\n",9)!=9;
}

static int
broker(void)
{
    mach_port_t port;
    Packet p;
    pid_t child;
    char *args[]={"peer","sender",NULL},*empty[]={NULL};
    xpc_object_t d,r;
    xpc_connection_t c;
    int status;
    if(mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&port) ||
       mach_port_insert_right(mach_task_self(),port,port,MACH_MSG_TYPE_MAKE_SEND))return 31;
    if(bootstrap_register(bootstrap_port,"org.ryzova.peer",port))return 32;
    if(posix_spawn(&child,"./peer",NULL,NULL,args,empty))return 33;
    if(waitpid(child,&status,0)!=child || status!=0)return 34;
    if(receive(&p,port) || p.value!=1001 || p.h.msgh_id!=240)return 35;
    if(mach_port_destroy(mach_task_self(),port))return 36;
    d=xpc_dictionary_create(NULL,NULL,0);
    xpc_dictionary_set_uint64(d,"request_id",p.value);
    c=xpc_connection_create_mach_service("org.ryzova.system",NULL,0);
    xpc_connection_resume(c);
    r=xpc_connection_send_message_with_reply_sync(c,d);
    if(xpc_dictionary_get_uint64(r,"pid")!=1000 ||
       xpc_dictionary_get_uint64(r,"request_id")!=1001 ||
       strcmp(xpc_dictionary_get_string(r,"system"),"Ryzova"))return 37;
    xpc_release(r);
    xpc_connection_cancel(c);
    xpc_release(c);
    c=xpc_connection_create_mach_service("org.ryzova.echo",NULL,0);
    xpc_connection_resume(c);
    r=xpc_connection_send_message_with_reply_sync(c,d);
    xpc_dictionary_set_uint64(d,"request_id",0);
    if(xpc_dictionary_get_uint64(r,"request_id")!=1001)return 38;
    xpc_release(r);
    xpc_release(d);
    xpc_connection_cancel(c);
    xpc_release(c);
    return write(1,"RyzovaIPC\n",10)!=10;
}

int
main(int argc,char **argv)
{
    mach_port_t dest;
    if(argc!=2)return 2;
    if(!strcmp(argv[1],"local"))return local();
    if(!strcmp(argv[1],"broker"))return broker();
    if(strcmp(argv[1],"sender"))return 3;
    if(bootstrap_look_up(bootstrap_port,"org.ryzova.peer",&dest))return 41;
    if(sendword(dest,0,(unsigned)getpid(),0))return 42;
    return mach_port_deallocate(mach_task_self(),dest)!=0;
}
