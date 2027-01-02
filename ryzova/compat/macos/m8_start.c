/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef CW_PLAN9
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <time.h>
#include <pthread.h>
#endif
#include "../windows/runtime.h"
#include "m8_start.h"
#include "m8_fma.h"
#include "m21_io.h"

#ifndef CW_PLAN9
#include <string.h>
#include <stdlib.h>
#endif

enum {
    Intel64 = 0x01000007, Arm64 = 0x0100000c,
    StackBase = 0xC00000, StackBytes = Mac8StackBytes, StartBudget = 4096,
    Argv = 0x100, Envp = 0x1a0, LocaleEnv = 0x1d0, HomeEnv = 0x1e0, Args = 0x200, ArgLimit = 4096, GuardOffset = 8, StreamsOffset = 16, RuneOffset = 64, ZoneOffset = 3328, ErrnoOffset = 16, ErrorTextOffset = 32, PathOffset = 64, PathBytes = 1024
};

typedef unsigned long long Word;
#define SERVICE_BASE (MAC8_BASE+Mac8Limit)
#define HEAP_BASE (SERVICE_BASE+Mac8ServiceBytes)
#define WRITABLE_BASE (HEAP_BASE+Mac8HeapBytes)
enum { ServiceExtent = Mac8ArenaBytes-Mac8StackBytes };
#define STREAM_HANDLE 0x18000ULL
#define INPUT_HANDLE (STREAM_HANDLE+48)
#define NULL_HANDLE (STREAM_HANDLE+64)
#define MALLOC_ZONE (SERVICE_BASE+ZoneOffset)
#define MALLOC_ZONE_SIZE 0x19100ULL
#define DS_RETURN 0x19030ULL
#define DS_READ 0x1c000ULL
#define DS_WRITE 0x1c010ULL
#define DS_TIMER 0x1c020ULL
#define ERRNO_ADDRESS (WRITABLE_BASE+ErrnoOffset)

static Word
read_le(const unsigned char *data, unsigned int bytes)
{
    Word value = 0;
    unsigned int i;
    for(i=0; i<bytes; i++)
        value |= (Word)data[i] << (8*i);
    return value;
}

static void
write_le(unsigned char *data, unsigned int bytes, Word value)
{
    unsigned int i;
    for(i=0; i<bytes; i++)
        data[i] = value >> (8*i);
}

static Word
sign_extend(Word value, unsigned int bits)
{
    Word range;
    if(bits==64)
        return value;
    range = (Word)1 << bits;
    return (Word)value - ((value & (range>>1)) ? range : 0);
}

static int
stack_span(Word addr, unsigned int count)
{
    return count <= StackBytes && addr >= StackBase && addr-StackBase <= StackBytes-count;
}

#include "m8_shared.h"

static const unsigned char *
guest_read(const Mac8Image *plan, const unsigned char *arena, const unsigned char *stack,
           Word at, unsigned int bytes, int services)
{
    if(image_access(plan, at, bytes, Mac8Read) ||
       (services && mm_access(plan, at, bytes, Mac8Read)))
        return arena+(at-MAC8_BASE);
    if(stack_span(at, bytes))
        return stack+(at-StackBase);
    if(services && at>=SERVICE_BASE && bytes<=Mac8ServiceBytes &&
       at-SERVICE_BASE<=Mac8ServiceBytes-bytes)
        return arena+(at-MAC8_BASE);
    if(services && at>=HEAP_BASE && bytes<=Mac8HeapBytes+Mac8WritableBytes &&
       at-HEAP_BASE<=Mac8HeapBytes+Mac8WritableBytes-bytes)
        return arena+(at-MAC8_BASE);
    return 0;
}

static unsigned char *
guest_write(const Mac8Image *plan, unsigned char *arena, unsigned char *stack,
            Word at, unsigned int bytes, int services)
{
    if(image_access(plan, at, bytes, Mac8Write) ||
       (services && mm_access(plan, at, bytes, Mac8Write)))
        return arena+(at-MAC8_BASE);
    if(stack_span(at, bytes))
        return stack+(at-StackBase);
    if(services && at>=HEAP_BASE && bytes<=Mac8HeapBytes+Mac8WritableBytes &&
       at-HEAP_BASE<=Mac8HeapBytes+Mac8WritableBytes-bytes)
        return arena+(at-MAC8_BASE);
    return 0;
}

#include "cocoa.h"

static Word
resolve_data(const char *name)
{
    static const char *streams[] = {"___stdinp", "___stdoutp", "___stderrp"};
    unsigned int i;
    if(!strcmp(name, "___stack_chk_guard"))
        return SERVICE_BASE+GuardOffset;
    if(!strcmp(name, "__dispatch_source_type_read"))
        return DS_READ;
    if(!strcmp(name, "__dispatch_source_type_write"))
        return DS_WRITE;
    if(!strcmp(name, "__dispatch_source_type_timer"))
        return DS_TIMER;
    if(!strcmp(name, "__DefaultRuneLocale"))
        return SERVICE_BASE+RuneOffset;
    for(i=0; i<3; i++)
        if(!strcmp(name, streams[i]))
            return SERVICE_BASE+StreamsOffset+8*i;
    return 0;
}

static unsigned int
rune_type(unsigned int c)
{
    enum { Alpha = 0x100, Control = 0x200, Digit = 0x400, Graph = 0x800,
           Lower = 0x1000, Punct = 0x2000, Space = 0x4000, Upper = 0x8000,
           Hex = 0x10000, Blank = 0x20000, Print = 0x40000 };
    if(c>127)
        return 0;
    if(c<32 || c==127)
        return Control | (c>=9 && c<=13 ? Space : 0) | (c==9 ? Blank : 0);
    if(c==' ')
        return Space|Blank|Print;
    if(c>='0' && c<='9')
        return Graph|Print|Digit|Hex|(c-'0');
    if(c>='a' && c<='z')
        return Graph|Print|Alpha|Lower|(c<='f' ? Hex|(c-'a'+10) : 0);
    if(c>='A' && c<='Z')
        return Graph|Print|Alpha|Upper|(c<='F' ? Hex|(c-'A'+10) : 0);
    return Graph|Print|Punct;
}

static void
rune_locale(unsigned char *p)
{
    /* Darwin LP64 _RuneLocale has its three cached arrays at byte 60.
     * The pointer fields and uncached ranges stay zero in this C profile. */
    unsigned int c, lower, upper;
    memcpy(p, "RuneMagA", 8);
    memcpy(p+8, "NONE", 4);
    for(c=0; c<256; c++){
        lower = c>='A' && c<='Z' ? c+32 : c;
        upper = c>='a' && c<='z' ? c-32 : c;
        write_le(p+60+4*c, 4, rune_type(c));
        write_le(p+60+1024+4*c, 4, lower);
        write_le(p+60+2048+4*c, 4, upper);
    }
}

/* The only configured locale is C, including the default selected by
 * an empty string. A null pointer queries the current locale. */
static int
locale_call(const Mac8Image *plan, const unsigned char *arena, const unsigned char *stack,
            Word category, Word locale)
{
    const unsigned char *p;
    if((unsigned int)category!=0)
        return 0;
    if(!locale)
        return 1;
    p = guest_read(plan, arena, stack, locale, 1, 1);
    if(!p)
        return 0;
    if(!p[0])
        return 1;
    p = guest_read(plan, arena, stack, locale, 2, 1);
    return p && p[0]=='C' && p[1]==0;
}

static int
string_length(const Mac8Image *plan, const unsigned char *arena, const unsigned char *stack,
              Word address, unsigned int limit)
{
    unsigned int i;
    const unsigned char *p;
    for(i=0; i<limit; i++){
        p = guest_read(plan, arena, stack, address+i, 1, 1);
        if(!p)
            break;
        if(!*p)
            return i;
    }
    return -1;
}

enum { DirectArg, StackArgs, IntelVaList };

static int
format_guest(const Mac8Image *plan, const unsigned char *arena, const unsigned char *stack,
             Word format, Word arguments, int arg_kind, const Word *direct, unsigned int direct_count,
             unsigned char *buf, unsigned int room)
{
    const unsigned char *p;
    unsigned char spec, digits[10];
    unsigned int i, count = 0, used = 0, gp, value, n;
    Word at, arg;
    int negative;
    for(i=0; i<=Mac8OutputLimit; i++){
        p = guest_read(plan, arena, stack, format+i, 1, 1);
        if(!p)
            return -1;
        if(!*p)
            return count;
        spec = *p;
        if(spec=='%'){
            p = guest_read(plan, arena, stack, format+(++i), 1, 1);
            if(!p)
                return -1;
            spec = *p;
            if(spec!='%'){
                if(arg_kind==DirectArg){
                    if(used>=direct_count)
                        return -1;
                    arg = direct[used];
                }else{
                    at = arguments+8*used;
                    if(arg_kind==IntelVaList){
                        p = guest_read(plan, arena, stack, arguments, 24, 1);
                        if(!p)
                            return -1;
                        gp = read_le(p, 4);
                        if(gp>48 || gp%8)
                            return -1;
                        gp += 8*used;
                        at = gp<48 ? read_le(p+16, 8)+gp : read_le(p+8, 8)+(gp-48);
                    }
                    p = guest_read(plan, arena, stack, at, 8, 1);
                    if(!p)
                        return -1;
                    arg = read_le(p, 8);
                }
                used++;
                if(spec=='s'){
                    for(;; arg++){
                        p = guest_read(plan, arena, stack, arg, 1, 1);
                        if(!p)
                            return -1;
                        if(!*p)
                            break;
                        if(count==room)
                            return -1;
                        buf[count++] = *p;
                    }
                }else if(spec=='d' || spec=='i' || spec=='u'){
                    value = arg;
                    negative = spec!='u' && (value>>31);
                    if(negative)
                        value = 0U-value;
                    n = 0;
                    do {
                        digits[n++] = '0'+value%10;
                        value /= 10;
                    } while(value);
                    if(n+(unsigned int)negative>room-count)
                        return -1;
                    if(negative)
                        buf[count++] = '-';
                    while(n)
                        buf[count++] = digits[--n];
                }else
                    return -1;
                continue;
            }
        }
        if(count==room)
            return -1;
        buf[count++] = spec;
    }
    return -1;
}

enum { KeyLimit = 16, ExitLimit = 16, MutexLimit = 64, MutexBytes = 64, MutexAttrBytes = 16, MutexAttrTag = 0x4d385441 };
#define EXIT_RETURN 0x19010ULL
#define MAIN_RETURN 0x19020ULL
typedef struct GuestMutex GuestMutex;
struct GuestMutex {
    Word address, owner;
    unsigned int depth, recursive;
};
#include "m8_stream.h"

typedef struct MacFdTable MacFdTable;
typedef struct PtPool PtPool;
#include "m15_objc.h"
#include "m15_dispatch.h"

typedef struct Thread Thread;
struct Thread {
    MmSpace *space;
    OcRuntime *objc;
    unsigned int limit, apply_calls;
    Mac9Database *database;
    MacStreamReader *live;
    MacFdTable *fds;
    int database_open, database_writable, journal_fd;
    Word sigint;
    GuestMutex mutexes[MutexLimit];
    PtPool *pool;
    Word values[KeyLimit], destructors[KeyLimit], import_sp;
    int initializing;
    Word cleanup[ExitLimit], exit_sp;
    /* The named file and stdin are mutually exclusive. Only the former
     * participates in path lookups. Both use the per-run read cursor. */
    const unsigned char *input, *redirected;
    const char *input_name;
    unsigned int input_bytes, input_offset;
    unsigned int allocated, closed, cleanup_count, input_open, input_eof, input_error, zone, null_open, null_eof;
};

static const unsigned char *
readable_stream(Thread *thread, Word handle)
{
    if(handle==STREAM_HANDLE && !(thread->closed&1))
        return thread->redirected;
    if(handle==INPUT_HANDLE && thread->input_open)
        return thread->input;
    return 0;
}

static int
database_path(Thread *thread, const unsigned char *path)
{
    return thread->database && !strcmp((const char *)path+(*path=='/'), thread->database->name);
}

static int
journal_path(Thread *thread, const unsigned char *path)
{
    unsigned int length;
    const char *basename = (const char *)path+(*path=='/');
    if(!thread->database || !thread->database->journal)
        return 0;
    length = strlen(thread->database->name);
    return !strncmp(basename, thread->database->name, length) &&
           !strcmp(basename+length, "-journal");
}

static GuestMutex *
guest_mutex(Thread *thread, Word address, int create)
{
    GuestMutex *slot = 0;
    unsigned int i;
    for(i=0; i<MutexLimit; i++){
        if(thread->mutexes[i].address==address)
            return &thread->mutexes[i];
        if(!slot && !thread->mutexes[i].address)
            slot = &thread->mutexes[i];
    }
    if(!slot || !create)
        return 0;
    slot->address = address;
    return slot;
}

static int
write_channel(Thread *thread, Mac8Stop *out, unsigned int channel, const unsigned char *bytes, unsigned int count)
{
    unsigned char *buffer;
    unsigned int *used;
    if(channel==1){
        buffer = out->stdout_data;
        used = &out->stdout_bytes;
    }else if(channel==2){
        buffer = out->stderr_data;
        used = &out->stderr_bytes;
    }else
        return 0;
    if(thread->live)
        return stream_send(thread->live->io, channel, bytes, count);
    if(count>Mac8OutputLimit-*used)
        return 0;
    memcpy(buffer+*used, bytes, count);
    *used += count;
    return 1;
}

static int
write_stream(Thread *thread, Mac8Stop *out, Word stream, const unsigned char *bytes, unsigned int count)
{
    if(stream==STREAM_HANDLE+16 && !(thread->closed&2))
        return write_channel(thread, out, 1, bytes, count);
    if(stream==STREAM_HANDLE+32 && !(thread->closed&4))
        return write_channel(thread, out, 2, bytes, count);
    return 0;
}

#include "m8_fd.h"
#include "m8_thread.h"
#include "m8_map.h"
#include "m8_apply.h"
#include "m8_smp.h"
#include "m14_services.h"

/* Return 1 for a supported call, 0 for an unknown contract, and -1 for
 * a guest memory or allocation-ownership fault. Return 2 for guest exit,
 * 3 to run a bounded dispatch wait, PtSwitch to park/yield, PtExit to
 * finish the current worker in the same interpreter. */
static int
service_call(const Mac8Image *plan, unsigned char *arena, unsigned char *stack,
             Mac8Heap *heap, const char *name, Word a0, Word a1, Word a2, Word a3, Word a4, Word a5, Word varargs,
             Word *result, Thread *thread, Mac8Stop *out)
{
    unsigned int offset, i;
    const unsigned char *left, *right;
    unsigned char *dest, formatted[Mac8OutputLimit];
    int count, zero = !strcmp(name, "_calloc");
    *result = 0;
    if(thread->space->dyld){
        int handled=dyld_service(plan,thread->space->dyld,arena,stack,name,a0,a1,result);
        if(handled)return handled;
    }
    /* A linked Objective-C job gets only the three fixed channels. Do not
     * turn on the descriptor, mapping or pthread profiles via redirection. */
    if(thread->objc && thread->redirected){
        if(!strcmp(name,"_read") || !strcmp(name,"_write")){
            if(a0>2 || (thread->closed&(1U<<(unsigned int)a0)))return fd_fail(arena,result,FdBad);
            return fd_transfer(plan,arena,stack,thread,out,a0,name[1]=='w',a1,a2,result);
        }
    }else if(thread->redirected){
        int handled = 0;
        if(name[1]=='m' || name[1]=='g')
            handled = mm_service(thread->space, arena, name, a0, a1, a2, a3, a4, a5, result);
        if(!handled && !strncmp(name, "_dispatch_", 10))
            handled = mc_service(thread, heap, arena, stack, out, name+10, a0, a1, a2, a3, result);
        if(!handled)
            handled = fd_service(plan, arena, stack, thread, out, name, a0, a1, a2, a3, a4, a5, varargs, result);
        if(!handled && (name[1]=='p' || name[1]=='s'))
            handled = pt_service(plan, arena, stack, thread, heap, name, a0, a1, a2, a3, result);
        if(handled==PtSwitch && !strcmp(name, "_pthread_join"))
            return pt_parallel(thread, heap, arena, stack, out);
        if(handled)
            return handled;
    }
    if(!strcmp(name, "_malloc_create_zone")){
        if(a0>Mac8HeapBytes || a1 || thread->zone)
            return 1;
        thread->zone = 1;
        *result = MALLOC_ZONE;
        return 1;
    }
    if(!strcmp(name, "_malloc_set_zone_name")){
        if(a0!=MALLOC_ZONE || !thread->zone || string_length(plan, arena, stack, a1, 64)<0)
            return -1;
        return 1;
    }
    if(!strcmp(name, "_malloc_zone_size") || !strcmp(name, "_malloc_size")){
        if(!strcmp(name, "_malloc_zone_size")){
            if(a0!=MALLOC_ZONE || !thread->zone)
                return -1;
            a0 = a1;
        }
        for(i=0; i<heap->count; i++)
            if(a0==HEAP_BASE+heap->blocks[i].offset){
                *result = heap->blocks[i].bytes;
                break;
            }
        return 1;
    }
    if(!strcmp(name, "_malloc_zone_malloc") || !strcmp(name, "_malloc_zone_free") ||
       !strcmp(name, "_malloc_zone_realloc")){
        if(a0!=MALLOC_ZONE || !thread->zone)
            return -1;
        name = !strcmp(name, "_malloc_zone_malloc") ? "_malloc" :
               !strcmp(name, "_malloc_zone_free") ? "_free" : "_realloc";
        a0 = a1;
        a1 = a2;
    }
    if(thread->objc && a0==HEAP_BASE && (!strcmp(name,"_free") || !strcmp(name,"_realloc")))
        return -1;
    if(!strcmp(name, "_setlocale")){
        if(!locale_call(plan, arena, stack, a0, a1))
            return -1;
        *result = SERVICE_BASE;
        out->locale_calls++;
    }else if(!strcmp(name, "___error")){
        *result = ERRNO_ADDRESS;
    }else if(!strcmp(name, "_strerror")){
        const char *message;
        switch((unsigned int)a0){
        case 2: message = "No such file or directory"; break;
        case 13: message = "Permission denied"; break;
        default: message = "Unknown error"; break;
        }
        *result = WRITABLE_BASE+ErrorTextOffset;
        memcpy(arena+(*result-MAC8_BASE), message, strlen(message)+1);
    }else if(!strcmp(name, "_malloc") || zero){
        Word bytes = a0;
        if(zero)
            bytes = a1 && a0>Mac8HeapBytes/a1 ? Mac8HeapBytes+1 : a0*a1;
        offset = mac8_alloc(heap, bytes);
        if(offset!=Mac8HeapBytes){
            if(zero && bytes)
                memset(arena+(HEAP_BASE-MAC8_BASE)+offset, 0, bytes);
            *result = HEAP_BASE+offset;
        }else
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 12); /* ENOMEM */
        out->alloc_calls++;
    }else if(!strcmp(name, "_realloc")){
        if(!a0)
            offset = mac8_alloc(heap, a1);
        else if(a0<HEAP_BASE || a0-HEAP_BASE>=Mac8HeapBytes ||
                pt_reserved(thread->pool, a0) || !mac8_resize(heap, arena+(HEAP_BASE-MAC8_BASE), a0-HEAP_BASE, a1, &offset))
            return -1;
        if(offset!=Mac8HeapBytes)
            *result = HEAP_BASE+offset;
        else
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 12);
        out->alloc_calls++;
    }else if(!strcmp(name, "_strdup") || !strcmp(name, "_strlen")){
        count = string_length(plan, arena, stack, a0, 65536);
        if(count<0)
            return -1;
        i = count;
        if(!strcmp(name, "_strlen")){
            *result = i;
            return 1;
        }
        left = guest_read(plan, arena, stack, a0, i+1, 1);
        if(!left)
            return -1;
        offset = mac8_alloc(heap, i+1);
        if(offset!=Mac8HeapBytes){
            dest = arena+(HEAP_BASE-MAC8_BASE)+offset;
            memmove(dest, left, i+1);
            *result = HEAP_BASE+offset;
        }else
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 12);
        out->alloc_calls++;
    }else if(!strcmp(name, "_dirname")){
        dest = arena+(WRITABLE_BASE-MAC8_BASE)+PathOffset;
        count = a0 ? string_length(plan, arena, stack, a0, PathBytes) : 0;
        if(count<0)
            return -1;
        left = a0 ? guest_read(plan, arena, stack, a0, count+1, 1) : 0;
        if(a0 && !left)
            return -1;
        i = count;
        while(i>1 && left[i-1]=='/')
            i--;
        while(i && left[i-1]!='/')
            i--;
        while(i>1 && left[i-1]=='/')
            i--;
        if(i)
            memmove(dest, left, i);
        else {
            dest[0] = '.';
            i = 1;
        }
        dest[i] = 0;
        *result = WRITABLE_BASE+PathOffset;
    }else if(!strcmp(name, "_sysctlbyname")){
        count = string_length(plan, arena, stack, a0, 64);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(a3 || a4 || strcmp((const char *)left, "hw.ncpu")){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, a3 || a4 ? 1 : 2);
            *result = (unsigned int)-1;
        }else{
            unsigned char *length = guest_write(plan, arena, stack, a2, 8, 1);
            if(!length)
                return -1;
            if(a1 && read_le(length, 8)<4){
                write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 12);
                *result = (unsigned int)-1;
            }else{
                if(a1){
                    dest = guest_write(plan, arena, stack, a1, 4, 1);
                    if(!dest)
                        return -1;
                    write_le(dest, 4, 1);
                }
                write_le(length, 8, 4);
            }
        }
    }else if(!strcmp(name, "_access")){
        count = string_length(plan, arena, stack, a0, PathBytes);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(database_path(thread, left))
            i = (a1&~7ULL) ? 22 : (a1&1) ? 13 : 0;
        else if(strcmp((const char *)left, "/dev/null") &&
           (!thread->input || strcmp((const char *)left, thread->input_name)))
            i = 2;
        else if(a1&~7ULL)
            i = 22;
        else
            i = a1&3 ? 13 : 0;
        if(i){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, i);
            *result = (unsigned int)-1;
        }
    }else if((!strcmp(name, "_fstat") || !strcmp(name, "_fstat$INODE64")) && ((a0==3 && thread->database_open) || (a0==4 && thread->journal_fd>=0))){
        long size = thread->database->size(a0==4 ? thread->journal_fd : thread->database->fd);
        if(size<0){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 5);
            *result = (unsigned int)-1;
        }else{
            dest = guest_write(plan, arena, stack, a1, 144, 1);
            if(!dest)
                return -1;
            memset(dest, 0, 144);
            write_le(dest+4, 2, 0100600);
            write_le(dest+6, 2, 1);
            write_le(dest+8, 8, a0);
            write_le(dest+96, 8, size);
            write_le(dest+112, 4, 4096);
        }
    }else if(!strcmp(name, "_stat") || !strcmp(name, "_stat$INODE64") ||
             !strcmp(name, "_lstat") || !strcmp(name, "_lstat$INODE64")){
        count = string_length(plan, arena, stack, a0, PathBytes);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(database_path(thread, left)){
            long size = thread->database->size(thread->database->fd);
            if(size<0){
                write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 5);
                *result = (unsigned int)-1;
                return 1;
            }
            dest = guest_write(plan, arena, stack, a1, 144, 1);
            if(!dest)
                return -1;
            memset(dest, 0, 144);
            write_le(dest+4, 2, 0100600);
            write_le(dest+6, 2, 1);
            write_le(dest+8, 8, 3);
            write_le(dest+96, 8, size);
            write_le(dest+112, 4, 4096);
            return 1;
        }
        if(strcmp((const char *)left, "/dev/null") &&
           (!thread->input || strcmp((const char *)left, thread->input_name))){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 2);
            *result = (unsigned int)-1;
        }else{
            /* Darwin LP64 stat64, with synthetic metadata for this namespace. */
            dest = guest_write(plan, arena, stack, a1, 144, 1);
            if(!dest)
                return -1;
            memset(dest, 0, 144);
            i = !strcmp((const char *)left, "/dev/null");
            write_le(dest+4, 2, i ? 0020444 : 0100444);
            write_le(dest+6, 2, 1);
            write_le(dest+8, 8, i ? 1 : 2);
            write_le(dest+96, 8, i ? 0 : thread->input_bytes);
            write_le(dest+112, 4, 4096);
        }
    }else if(!strcmp(name, "_getcwd")){
        /* The launcher starts in the virtual root and has no chdir service. */
        if((a0 || a1) && a1<2){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, a1 ? 34 : 22);
            return 1;
        }
        if(!a0){
            if(a1>Mac8HeapBytes || (offset=mac8_alloc(heap, a1 ? (unsigned int)a1 : 2))==Mac8HeapBytes){
                write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 12);
                return 1;
            }
            a0 = HEAP_BASE+offset;
            out->alloc_calls++;
        }
        dest = guest_write(plan, arena, stack, a0, 2, 1);
        if(!dest)
            return -1;
        dest[0] = '/';
        dest[1] = 0;
        *result = a0;
    }else if(!strcmp(name, "_pathconf")){
        count = string_length(plan, arena, stack, a0, PathBytes);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(count==1 && (*left=='.' || *left=='/') && (unsigned int)a1==5)
            *result = PathBytes;
        else {
            *result = ~(Word)0;
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, (unsigned int)a1==5 ? 2 : 22);
        }
    }else if(!strcmp(name, "_realpath$DARWIN_EXTSN") || !strcmp(name, "_realpath")){
        count = string_length(plan, arena, stack, a0, PathBytes);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(count!=1 || (*left!='.' && *left!='/')){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 2);
            return 1;
        }
        if(!a1){
            offset = mac8_alloc(heap, 2);
            if(offset==Mac8HeapBytes){
                write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 12);
                return 1;
            }
            a1 = HEAP_BASE+offset;
            out->alloc_calls++;
        }
        dest = guest_write(plan, arena, stack, a1, 2, 1);
        if(!dest)
            return -1;
        dest[0] = '/';
        dest[1] = 0;
        *result = a1;
    }else if(!strcmp(name, "_pthread_mutexattr_init") || !strcmp(name, "_pthread_mutexattr_settype") ||
             !strcmp(name, "_pthread_mutexattr_destroy")){
        dest = guest_write(plan, arena, stack, a0, MutexAttrBytes, 1);
        if(!dest || a0%8)
            return -1;
        if(!strcmp(name, "_pthread_mutexattr_init")){
            memset(dest, 0, MutexAttrBytes);
            write_le(dest, 8, MutexAttrTag);
        }else if(read_le(dest, 8)!=MutexAttrTag)
            *result = 22;
        else if(!strcmp(name, "_pthread_mutexattr_destroy"))
            memset(dest, 0, MutexAttrBytes);
        else if(a1>2)
            *result = 22;
        else
            write_le(dest+8, 4, a1);
    }else if(!strcmp(name, "_pthread_mutex_init")){
        GuestMutex *mutex;
        dest = guest_write(plan, arena, stack, a0, MutexBytes, 1);
        if(!dest || a0%8)
            return -1;
        i = 0;
        if(a1){
            left = guest_read(plan, arena, stack, a1, MutexAttrBytes, 1);
            if(!left || a1%8 || read_le(left, 8)!=MutexAttrTag)
                return -1;
            i = read_le(left+8, 4);
            if(i>2)
                return -1;
        }
        if(guest_mutex(thread, a0, 0))
            *result = 16;
        else if(!(mutex=guest_mutex(thread, a0, 1)))
            *result = 35;
        else{
            memset(dest, 0, MutexBytes);
            mutex->recursive = i==2;
        }
    }else if(!strcmp(name, "_pthread_mutex_lock") || !strcmp(name, "_pthread_mutex_trylock") ||
             !strcmp(name, "_pthread_mutex_unlock") || !strcmp(name, "_pthread_mutex_destroy")){
        dest = guest_write(plan, arena, stack, a0, MutexBytes, 1);
        if(!dest || a0%8)
            return -1;
        return pt_mutex_op(thread, name, a0, dest, result);
    }else if(!strcmp(name, "_pthread_key_create")){
        dest = guest_write(plan, arena, stack, a0, 8, 1);
        if(!dest || (a1 && !ds_code(plan, a1)))
            return -1;
        for(i=0; i<KeyLimit && (thread->allocated&(1U<<i)); i++)
            ;
        if(i==KeyLimit)
            *result = 35; /* EAGAIN */
        else {
            thread->allocated |= 1U<<i;
            thread->values[i] = 0;
            thread->destructors[i] = a1;
            write_le(dest, 8, i);
        }
    }else if(!strcmp(name, "_pthread_getspecific") || !strcmp(name, "_pthread_setspecific") ||
             !strcmp(name, "_pthread_key_delete")){
        if(a0>=KeyLimit || !(thread->allocated&(1U<<(unsigned int)a0)))
            *result = strcmp(name, "_pthread_getspecific") ? 22 : 0;
        else if(!strcmp(name, "_pthread_getspecific"))
            *result = thread->values[a0];
        else if(!strcmp(name, "_pthread_setspecific"))
            thread->values[a0] = a1;
        else{
            thread->allocated &= ~(1U<<(unsigned int)a0);
            thread->values[a0] = thread->destructors[a0] = 0;
            if(thread->pool)
                for(i=0; i<PtSlots; i++)
                    thread->pool->slots[i].keys[a0] = 0;
        }
    }else if(!strcmp(name, "_atexit")){
        if(!image_access(plan, a0, 1, Mac8Execute) || (plan->cpu==Arm64 && a0%4))
            return -1;
        if(thread->cleanup_count==ExitLimit)
            *result = (unsigned int)-1;
        else
            thread->cleanup[thread->cleanup_count++] = a0;
    }else if(!strcmp(name, "_open")){
        count = string_length(plan, arena, stack, a0, PathBytes);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(thread->database && !strcmp((const char *)left+(*left=='/'), thread->database->name)){
            /* Existing file only. Darwin O_CREAT is harmless on this pinned fd. */
            if(!(a1 & ~(Word)(0x1000000|0x200|0x100|2)) && !thread->database_open){
                thread->database_open = 1;
                thread->database_writable = (a1&2)!=0;
                *result = 3;
                return 1;
            }
        }
        if(journal_path(thread, left) && thread->database_open &&
           thread->database_writable && thread->journal_fd<0 &&
           !(a1 & ~(Word)(0x1000000|0x200|0x100|2)) && (a1&2)){
            thread->journal_fd = thread->database->journal->open(thread->database->fd, (a1&0x200)!=0);
            if(thread->journal_fd>=0){
                *result = 4;
                return 1;
            }
        }
        write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4,
                 !strcmp((const char *)left, "/dev/urandom") ? 2 : 13);
        *result = (unsigned int)-1;
    }else if(!strcmp(name, "_fstatfs") || !strcmp(name, "_fstatfs$INODE64") ||
             !strcmp(name, "_statfs") || !strcmp(name, "_statfs$INODE64")){
        if(name[1]=='s'){
            count = string_length(plan, arena, stack, a0, PathBytes);
            if(count<0)
                return -1;
            left = guest_read(plan, arena, stack, a0, count+1, 1);
            if(!left)
                return -1;
            if(!thread->database || (strcmp((const char *)left, "/") &&
               strcmp((const char *)left+(*left=='/'), thread->database->name))){
                write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 2);
                *result = (unsigned int)-1;
                return 1;
            }
        }
        if(name[1]=='f' && !((a0==3 && thread->database_open) || (a0==4 && thread->journal_fd>=0))){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 9);
            *result = (unsigned int)-1;
        }else{
            /* Darwin LP64 statfs64. Report the bounded virtual volume. */
            dest = guest_write(plan, arena, stack, a1, 2168, 1);
            if(!dest)
                return -1;
            memset(dest, 0, 2168);
            write_le(dest, 4, 4096);
            write_le(dest+4, 4, 4096);
            write_le(dest+8, 8, 16);
            write_le(dest+64, 4, 0x1000); /* MNT_LOCAL */
            memcpy(dest+72, "ryzova", 7);
            dest[88] = '/';
        }
    }else if(!strcmp(name, "_fcntl") && a0==3 && thread->database_open && (a1==7 || a1==8)){
        /* Darwin F_SETLK and F_SETLKW. A stronger host lock spans the entire launch. */
        if(varargs){
            left = guest_read(plan, arena, stack, varargs, 8, 1);
            if(!left)
                return -1;
            a2 = read_le(left, 8);
        }
        left = guest_read(plan, arena, stack, a2, 24, 1);
        if(!left)
            return -1;
        i = read_le(left+20, 2);
        if(!thread->database->exclusive || (i==3 && !thread->database_writable) ||
           (i!=1 && i!=2 && i!=3) || read_le(left+22, 2)!=0 ||
           (read_le(left, 8)>>63) || (read_le(left+8, 8)>>63)){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, thread->database->exclusive ? 22 : 35);
            *result = (unsigned int)-1;
        }
    }else if(!strcmp(name, "_unlink") && thread->database && thread->database->journal){
        count = string_length(plan, arena, stack, a0, PathBytes);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(!journal_path(thread, left) || thread->journal_fd>=0 ||
           !thread->database_writable || thread->database->journal->remove(thread->database->fd)<0){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 13);
            *result = (unsigned int)-1;
        }
    }else if(!strcmp(name, "_close") && a0==4 && thread->journal_fd>=0){
        if(thread->database->journal->close(thread->journal_fd)<0){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 5);
            *result = (unsigned int)-1;
        }
        thread->journal_fd = -1;
    }else if(!strcmp(name, "_fsync") && thread->database && thread->database->journal &&
             ((a0==3 && thread->database_open) || (a0==4 && thread->journal_fd>=0))){
        if(thread->database->journal->sync(a0==3 ? thread->database->fd : thread->journal_fd)<0){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 5);
            *result = (unsigned int)-1;
        }
    }else if(!strcmp(name, "_close") && a0==3 && thread->database_open){
        thread->database_open = 0;
    }else if((!strcmp(name, "_pread") || !strcmp(name, "_pwrite")) &&
             ((a0==3 && thread->database_open) || (a0==4 && thread->journal_fd>=0))){
        int file_fd = a0==3 ? thread->database->fd : thread->journal_fd;
        long transferred = -1;
        if(a3<=65536 && a2<=65536-a3){
            if(!strcmp(name, "_pread")){
                dest = guest_write(plan, arena, stack, a1, (unsigned int)a2, 1);
                if(!dest)
                    return -1;
                transferred = thread->database->read_at(file_fd, dest, a2, a3);
            }else if(thread->database_writable){
                left = guest_read(plan, arena, stack, a1, (unsigned int)a2, 1);
                if(!left)
                    return -1;
                transferred = thread->database->write_at(file_fd, left, a2, a3);
            }
        }
        if(transferred<0)
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 5);
        *result = (Word)transferred;
    }else if(!strcmp(name, "_time")){
        *result = 946684800; /* The isolated virtual clock starts at 2000-01-01 UTC. */
        if(a0){
            dest = guest_write(plan, arena, stack, a0, 8, 1);
            if(!dest)
                return -1;
            write_le(dest, 8, *result);
        }
    }else if(!strcmp(name, "_getuid") || !strcmp(name, "_geteuid")){
        *result = 1000; /* Unprivileged identity in the guest namespace. */
    }else if(!strcmp(name, "_getpid")){
        *result = 1; /* This launch has one process. */
    }else if(!strcmp(name, "_getpwuid")){
        /* A missing account record is a normal result in this namespace. */
        write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 0);
    }else if(!strcmp(name, "_signal")){
        /* The bounded single-thread profile has no external signal source.
         * Keep the guest SIGINT disposition and validate handler addresses. */
        if(a0!=2 || (a1>1 && (!image_access(plan, a1, 1, Mac8Execute) ||
                             (plan->cpu==Arm64 && a1%4)))){
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 22);
            *result = ~(Word)0;
        }else{
            *result = thread->sigint;
            thread->sigint = a1;
        }
    }else if(!strcmp(name, "_isatty")){
        i = (unsigned int)a0;
        write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, i<3 && !(thread->closed&(1U<<i)) ? 25 : 9);
    }else if(!strcmp(name, "_getenv")){
        count = string_length(plan, arena, stack, a0, 4096);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(!strcmp((const char *)left, "LC_ALL"))
            *result = StackBase+LocaleEnv+7;
        else if(!strcmp((const char *)left, "HOME"))
            *result = StackBase+HomeEnv+5;
    }else if(!strcmp(name, "_strchr") || !strcmp(name, "_strrchr")){
        count = string_length(plan, arena, stack, a0, 65536);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        for(i=0; i<=(unsigned int)count; i++)
            if(left[i]==(unsigned char)a1){
                *result = a0+i;
                if(!strcmp(name, "_strchr"))
                    break;
            }
    }else if(!strcmp(name, "_memchr")){
        if(a2>Mac8InputLimit)
            return -1;
        if(a2){
            left = guest_read(plan, arena, stack, a0, a2, 1);
            if(!left)
                return -1;
            right = memchr(left, (unsigned char)a1, a2);
            if(right)
                *result = a0+(right-left);
        }
    }else if(!strcmp(name, "_memcpy") || !strcmp(name, "_memmove") ||
             !strcmp(name, "_memcmp") || !strcmp(name, "___memcpy_chk")){
        if(!strcmp(name, "___memcpy_chk") && a2>a3)
            return -1;
        if(a2>Mac8InputLimit)
            return -1;
        if(!strcmp(name, "_memcmp")){
            if(!a2)
                return 1;
            left = guest_read(plan, arena, stack, a0, a2, 1);
            right = guest_read(plan, arena, stack, a1, a2, 1);
            if(!left || !right)
                return -1;
            *result = (unsigned int)memcmp(left, right, a2);
        }else{
            if(a2){
                left = guest_read(plan, arena, stack, a1, a2, 1);
                dest = guest_write(plan, arena, stack, a0, a2, 1);
                if(!left || !dest)
                    return -1;
                memmove(dest, left, a2);
            }
            *result = a0;
        }
    }else if(!strcmp(name, "_memset") || !strcmp(name, "_bzero") || !strcmp(name, "___bzero")){
        if(strcmp(name, "_memset")){
            a2 = a1;
            a1 = 0;
        }
        if(a2>Mac8InputLimit)
            return -1;
        if(a2){
            dest = guest_write(plan, arena, stack, a0, a2, 1);
            if(!dest)
                return -1;
            memset(dest, (unsigned char)a1, a2);
        }
        *result = a0;
    }else if(!strcmp(name, "_strcmp") || !strcmp(name, "_strncmp")){
        Word limit = !strcmp(name, "_strcmp") ? 65536 : a2;
        if(limit>65536)
            return -1;
        for(i=0; i<limit; i++){
            left = guest_read(plan, arena, stack, a0+i, 1, 1);
            right = guest_read(plan, arena, stack, a1+i, 1, 1);
            if(!left || !right)
                return -1;
            if(*left!=*right || !*left){
                *result = (unsigned int)((int)*left-(int)*right);
                return 1;
            }
        }
        return strcmp(name, "_strcmp") ? 1 : -1;
    }else if(!strcmp(name, "_printf")){
        if(thread->closed&2)
            return -1;
        count = format_guest(plan, arena, stack, a0, varargs ? varargs : a1,
                             varargs ? StackArgs : DirectArg, &a1, 1, formatted,
                             Mac8OutputLimit-out->stdout_bytes);
        if(count<0 || !write_stream(thread, out, STREAM_HANDLE+16, formatted, count))
            return -1;
        *result = count;
    }else if(!strcmp(name, "_fprintf")){
        Word direct[3];
        direct[0] = a2;
        direct[1] = a3;
        direct[2] = a4;
        count = format_guest(plan, arena, stack, a1, varargs, varargs ? StackArgs : DirectArg,
                             direct, 3, formatted, Mac8OutputLimit);
        if(count<0 || !write_stream(thread, out, a0, formatted, count))
            return -1;
        *result = count;
    }else if(!strcmp(name, "_vfprintf")){
        count = format_guest(plan, arena, stack, a1, a2, varargs ? StackArgs : IntelVaList,
                             0, 0, formatted, Mac8OutputLimit);
        if(count<0 || !write_stream(thread, out, a0, formatted, count))
            return -1;
        *result = count;
    }else if(!strcmp(name, "_vsnprintf")){
        count = format_guest(plan, arena, stack, a2, a3, varargs ? StackArgs : IntelVaList,
                             0, 0, formatted, Mac8OutputLimit);
        if(count<0)
            return -1;
        if(a1){
            i = a1>(Word)count ? (unsigned int)count : a1-1;
            dest = guest_write(plan, arena, stack, a0, i+1, 1);
            if(!dest)
                return -1;
            memcpy(dest, formatted, i);
            dest[i] = 0;
        }
        *result = count;
    }else if(!strcmp(name, "_fopen$DARWIN_EXTSN") || !strcmp(name, "_fopen")){
        count = string_length(plan, arena, stack, a0, PathBytes);
        i = string_length(plan, arena, stack, a1, 16);
        if(count<0 || i>15)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        right = guest_read(plan, arena, stack, a1, i+1, 1);
        if(!left || !right)
            return -1;
        if(strcmp((const char *)right, "r") && strcmp((const char *)right, "rb"))
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 13); /* EACCES */
        else if(!strcmp((const char *)left, "/dev/null")){
            if(thread->null_open)
                write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 24);
            else {
                thread->null_open = 1;
                thread->null_eof = 0;
                *result = NULL_HANDLE;
            }
        }else if(!thread->input || strcmp((const char *)left, thread->input_name))
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 2);
        else if(thread->input_open)
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 24); /* EMFILE */
        else {
            thread->input_open = 1;
            thread->input_offset = thread->input_eof = thread->input_error = 0;
            out->file_opens++;
            *result = INPUT_HANDLE;
        }
    }else if(thread->live && (!strcmp(name, "_fgetc") || !strcmp(name, "_getc") ||
                              !strcmp(name, "_getchar"))){
        if(!readable_stream(thread, !strcmp(name, "_getchar") ? STREAM_HANDLE : a0))
            return -1;
        count = stream_take(thread->live, formatted, 1, 0, &thread->input_eof);
        if(count<0)
            return -1;
        *result = count ? formatted[0] : (unsigned int)-1;
    }else if(!strcmp(name, "_fread") && thread->redirected){
        /* The snapshot is byte-counted. A final partial element advances
         * the cursor but does not count as a complete element. */
        left = readable_stream(thread, a3);
        if(!left)
            return -1;
        if(!a1 || !a2)
            return 1;
        if(a1>Mac8InputLimit || a2>Mac8InputLimit/a1)
            return -1;
        i = a1*a2;
        if(thread->live){
            dest = guest_write(plan, arena, stack, a0, i, 1);
            if(!dest)
                return -1;
            count = stream_take(thread->live, dest, i, 0, &thread->input_eof);
            if(count<0)
                return -1;
            *result = count/a1;
            return 1;
        }
        offset = thread->input_offset;
        if(i>thread->input_bytes-offset){
            i = thread->input_bytes-offset;
            thread->input_eof = 1;
        }
        if(i){
            dest = guest_write(plan, arena, stack, a0, i, 1);
            if(!dest)
                return -1;
            memcpy(dest, left+offset, i);
            thread->input_offset += i;
            *result = i/a1;
        }
    }else if(!strcmp(name, "_fgets")){
        if(a2==NULL_HANDLE && thread->null_open && a1 && a1<=Mac8InputLimit){
            thread->null_eof = 1;
            return 1;
        }
        left = readable_stream(thread, a2);
        if(!left || a1==0 || a1>Mac8InputLimit)
            return -1;
        if(thread->live){
            dest = guest_write(plan, arena, stack, a0, a1, 1);
            if(!dest)
                return -1;
            count = stream_take(thread->live, dest, a1-1, 1, &thread->input_eof);
            if(count<0)
                return -1;
            if(count || a1==1){
                dest[count] = 0;
                *result = a0;
            }
            return 1;
        }
        if(thread->input_offset==thread->input_bytes){
            thread->input_eof = 1;
            return 1;
        }
        offset = thread->input_offset;
        for(i=0; i<a1-1 && offset+i<thread->input_bytes; i++)
            if(left[offset+i]=='\n'){
                i++;
                break;
            }
        dest = guest_write(plan, arena, stack, a0, i+1, 1);
        if(!dest)
            return -1;
        memcpy(dest, left+offset, i);
        dest[i] = 0;
        thread->input_offset += i;
        if(i<a1-1 && offset+i==thread->input_bytes && i && dest[i-1]!='\n')
            thread->input_eof = 1;
        if(a2==INPUT_HANDLE)
            out->file_reads += i;
        *result = a0;
    }else if(!strcmp(name, "_clearerr") && thread->redirected){
        if(!readable_stream(thread, a0))
            return -1;
        /* Clearing EOF must not rewind an exhausted pipe. */
        thread->input_eof = thread->input_error = 0;
    }else if(!strcmp(name, "_feof")){
        if(a0==NULL_HANDLE && thread->null_open){
            *result = thread->null_eof;
            return 1;
        }
        if(!readable_stream(thread, a0))
            return -1;
        *result = thread->input_eof;
    }else if(!strcmp(name, "_fwrite")){
        unsigned int limit = thread->live ? Mac9StreamLimit : Mac8OutputLimit;
        if(a1 && a2>limit/a1){
            if(thread->live)
                thread->live->io->error = "stream output exceeds 1 MiB";
            return -1;
        }
        i = a1*a2;
        if(i && readable_stream(thread, a3)){
            thread->input_error = 1;
            write_le(arena+(ERRNO_ADDRESS-MAC8_BASE), 4, 9); /* EBADF */
            return 1;
        }
        if(i){
            left = guest_read(plan, arena, stack, a0, i, 1);
            if(!left || !write_stream(thread, out, a3, left, i))
                return -1;
            *result = a2;
        }
    }else if(!strcmp(name, "_fputs") || !strcmp(name, "_puts")){
        int newline = !strcmp(name, "_puts");
        Word handle = newline ? STREAM_HANDLE+16 : a1;
        count = string_length(plan, arena, stack, a0, thread->live ? Mac9StreamLimit+1 : Mac8OutputLimit);
        if(count<0)
            return -1;
        left = guest_read(plan, arena, stack, a0, count+1, 1);
        if(!left)
            return -1;
        if(newline){
            if(thread->live){
                if((unsigned int)count>=Mac9StreamLimit-thread->live->io->delivered[0]){
                    thread->live->io->error = "stream output exceeds 1 MiB";
                    return -1;
                }
            }else if((unsigned int)count>=Mac8OutputLimit-out->stdout_bytes)
                return -1;
        }
        if(!write_stream(thread, out, handle, left, count) ||
           (newline && !write_stream(thread, out, handle, (const unsigned char *)"\n", 1)))
            return -1;
    }else if(!strcmp(name, "_fputc") || !strcmp(name, "_putchar")){
        formatted[0] = a0;
        if(!write_stream(thread, out, !strcmp(name, "_putchar") ? STREAM_HANDLE+16 : a1, formatted, 1))
            return -1;
        *result = formatted[0];
    }else if(!strcmp(name, "_setvbuf")){
        /* Captured output is already unbuffered. Accept Darwin _IONBF
         * with no caller buffer, before the first stream operation. */
        if(a1 || a2!=2 || a3 ||
           !((a0==STREAM_HANDLE+16 && !(thread->closed&2) && !out->stdout_bytes &&
              !(thread->live && thread->live->io->delivered[0])) ||
             (a0==STREAM_HANDLE+32 && !(thread->closed&4) && !out->stderr_bytes &&
              !(thread->live && thread->live->io->delivered[1]))))
            *result = (unsigned int)-1;
    }else if(!strcmp(name, "_ferror") || !strcmp(name, "_fflush") || !strcmp(name, "_fclose")){
        if(a0==NULL_HANDLE && thread->null_open){
            if(!strcmp(name, "_fclose"))
                thread->null_open = 0;
            return 1;
        }
        if(readable_stream(thread, a0)){
            if(!strcmp(name, "_fclose")){
                if(a0==STREAM_HANDLE)
                    fd_close(thread, 0);
                else
                    thread->input_open = 0;
            }else if(!strcmp(name, "_ferror"))
                *result = thread->input_error;
            return 1;
        }
        if(a0==0 && !strcmp(name, "_fflush"))
            return 1;
        if(a0<STREAM_HANDLE || a0>STREAM_HANDLE+32 || (a0-STREAM_HANDLE)%16)
            return -1;
        i = 1U<<((a0-STREAM_HANDLE)/16);
        if(thread->closed&i)
            return -1;
        if(!strcmp(name, "_fclose"))
            fd_close(thread, (a0-STREAM_HANDLE)/16);
    }else if(!strcmp(name, "_exit")){
        out->exit_code = a0&255;
        return 2;
    }else if(!strcmp(name, "_free")){
        if(a0 && (a0<HEAP_BASE || a0-HEAP_BASE>=Mac8HeapBytes ||
                  pt_reserved(thread->pool, a0) || !mac8_free(heap, a0-HEAP_BASE)))
            return -1;
    }else
        return 0;
    return 1;
}

static int
stop_at_import(const Mac8Image *plan, Mac8Stop *out, Word target, Word a0, Word a1)
{
    Word delta;
    if(target==MALLOC_ZONE_SIZE){
        out->pc = target;
        out->arg0 = a0;
        out->arg1 = a1;
        out->name = 0;
        return 1;
    }
    if(target < MAC8_UNRESOLVED)
        return 0;
    delta = target-MAC8_UNRESOLVED;
    if(delta%16 || delta/16 >= plan->imports)
        return 0;
    out->pc = target;
    out->arg0 = a0;
    out->arg1 = a1;
    out->name = plan->names[delta/16];
    return 1;
}

enum { OnceLimit = 16 };
#define ONCE_RETURN 0x19000ULL

typedef struct Once Once;
struct Once {
    Word done[OnceLimit], object, link, sp;
    unsigned int count;
};

/* Initializers run as non-yielding guest code. A separate
 * control record prevents recursive use and verifies its return frame. */
static int
once_begin(const Mac8Image *plan, unsigned char *arena, unsigned char *stack,
           Once *once, Word object, Word callback, Word link, Word sp)
{
    unsigned int i;
    if(once->object || once->count==OnceLimit || object%8 ||
       !guest_write(plan, arena, stack, object, 8, 1) ||
       !image_access(plan, callback, 1, Mac8Execute))
        return -1;
    for(i=0; i<once->count; i++)
        if(once->done[i]==object)
            return 0;
    once->object = object;
    once->link = link;
    once->sp = sp;
    return 1;
}

static Word
once_end(Once *once, Word sp)
{
    if(!once->object || once->sp!=sp)
        return 0;
    once->done[once->count++] = once->object;
    once->object = 0;
    return once->link;
}

static int
intel_start(const Mac8Image *plan, const unsigned char *image, unsigned char *arena,
            unsigned char *stack, int services, unsigned int argc, unsigned int budget, Mac8Heap *heap, Thread *thread, Mac8Stop *out)
{
    CwMachine machine;
    const Mac8Segment *text = &plan->segments[1];
    Word text_base = MAC8_BASE + text->offset;
    unsigned int launch_limit = budget;
    Once once = {0};
    unsigned int i;
    int handled;
    Word result;
    memset(&machine, 0, sizeof(machine));
    machine.image = arena;
    machine.stack = stack;
    machine.stack_base = StackBase;
    machine.plan.base = MAC8_BASE;
    machine.plan.image_bytes = plan->mapped_bytes;
    machine.plan.count = Mac8Segments-1;
    for(i=1; i<Mac8Segments; i++){
        machine.plan.sections[i-1].rva = plan->segments[i].offset;
        machine.plan.sections[i-1].size = plan->segments[i].bytes;
        machine.plan.sections[i-1].permissions = plan->segments[i].protection;
    }
    if(services){
        machine.plan.image_bytes = ServiceExtent;
        i = machine.plan.count++;
        machine.plan.sections[i].rva = Mac8Limit;
        machine.plan.sections[i].size = Mac8ServiceBytes;
        machine.plan.sections[i].permissions = Mac8Read;
        i = machine.plan.count++;
        machine.plan.sections[i].rva = HEAP_BASE-MAC8_BASE;
        machine.plan.sections[i].size = Mac8HeapBytes+Mac8WritableBytes;
        machine.plan.sections[i].permissions = Mac8Read|Mac8Write;
    }
    if(thread->space->dyld){
        Mac14Link *link=thread->space->dyld;
        unsigned int j;
        if(machine.plan.count+link->sections>CW_MAX_SECTIONS)return 0;
        for(i=1;i<=link->count;i++){
            const Mac14Object *o=&link->object[i];
            for(j=1;j<Mac8Segments;j++){
                const Mac8Segment *s=&o->plan.segments[j];
                CwSection *section;
                if(!s->bytes)continue;
                section=&machine.plan.sections[machine.plan.count++];
                section->rva=o->base+s->offset;
                section->size=s->bytes;
                section->permissions=s->protection;
            }
        }
    }
    machine.x87_control = 0x037f;
    machine.x87_tag = 0xffff;
    machine.mxcsr = 0x1f80;
    machine.ip = MAC8_BASE+plan->entry;
    machine.r[4] = StackBase+StackBytes-8;
    write_le(stack+StackBytes-8, 8, MAIN_RETURN);
    machine.r[7] = argc; /* argc in RDI */
    machine.r[6] = StackBase+Argv;
    machine.r[2] = StackBase+Envp;
    machine.r[1] = StackBase+Envp+24;
    for(out->steps=0; out->steps<launch_limit; out->steps++){
        /* Core K5 consumes budget - steps in the Intel batch path. Keep
         * the launch limit separate so a slice end cannot stop the job. */
        budget = launch_limit;
        if(thread->pool && thread->pool->serial){
            if(!pt_span(thread, machine.r[4], 0))
                return 0;
            if(pt_tick(thread, once.object, out->steps)){
                if(!pt_intel(thread, arena, stack, &machine, 0))
                    return 0;
                continue;
            }
            if(out->steps<thread->pool->until && thread->pool->until<budget)
                budget = thread->pool->until;
        }
        if(machine.ip==PT_RETURN){
            if(!pt_return(thread, machine.r[4]) || once.object || ds_busy(thread) ||
               !pt_intel(thread, arena, stack, &machine, 1))
                return 0;
            continue;
        }
        if(machine.ip==MAIN_RETURN){
            if(machine.r[4]!=StackBase+StackBytes || thread->exit_sp || ds_busy(thread))
                return 0;
            out->exit_code = machine.r[0]&255;
            if(!thread->cleanup_count)
                return 2;
            thread->exit_sp = machine.r[4];
            machine.ip = EXIT_RETURN;
            continue;
        }
        if(machine.ip==EXIT_RETURN){
            if(!thread->exit_sp || thread->exit_sp!=machine.r[4])
                return 0;
            if(!thread->cleanup_count)
                return 2;
            machine.r[4] -= 8;
            write_le(pt_cell(arena, stack, machine.r[4]), 8, EXIT_RETURN);
            machine.ip = thread->cleanup[--thread->cleanup_count];
            continue;
        }
        if(machine.ip==DS_RETURN){
            MacDispatch *d;
            if(!ds_return_ok(thread, machine.r[4]))
                return 0;
            d = thread->fds->dispatch;
            handled = ds_step(thread, out, arena, &result);
            if(handled<0)
                return 0;
            if(handled){
                /* Reuse the validated import return slot. */
                machine.r[4] -= 8;
                write_le(pt_cell(arena, stack, machine.r[4]), 8, DS_RETURN);
                machine.r[7] = d->context;
                machine.ip = d->callback;
            }else{
                machine.r[0] = result;
                machine.ip = d->link;
            }
            continue;
        }
        if(machine.ip==ONCE_RETURN){
            machine.ip = once_end(&once, machine.r[4]);
            if(!machine.ip)
                return 0;
            machine.r[0] = 0;
            continue;
        }
        if(stop_at_import(plan, out, machine.ip, machine.r[7], machine.r[6])){
            Word sp = machine.r[4], link;
            const char *name = out->pc==MALLOC_ZONE_SIZE ? "_malloc_zone_size" :
                               (const char *)image+out->name;
            if(!services || (out->pc!=MALLOC_ZONE_SIZE && !plan->system_import[(out->pc-MAC8_UNRESOLVED)/16]))
                return 1;
            if(sp%16!=8 || !pt_span(thread, sp, 8))
                return 0;
            link = read_le(pt_cell(arena, stack, sp), 8);
            out->link = link;
            out->arg2 = machine.r[2];
            out->arg3 = machine.r[1];
            thread->import_sp = sp;
            thread->initializing = once.object!=0;
            if(!image_access(plan, link, 1, Mac8Execute) &&
               !(link==PT_RETURN && pt_return(thread, sp+8)) &&
               !(link==DS_RETURN && ds_return_ok(thread, sp+8)) &&
               !(link==ONCE_RETURN && once.object && once.sp==sp+8) &&
               !(link==EXIT_RETURN && thread->exit_sp==sp+8))
                return 0;
            if(out->pc!=MALLOC_ZONE_SIZE && plan->system_import[(out->pc-MAC8_UNRESOLVED)/16]==Mac15Import){
                Word receiver=machine.r[7];
                handled=oc_call(thread->objc,plan,stack,name,&receiver,machine.r[6],
                                machine.r[2],machine.r[1],&result);
                if(handled==OcDispatch){
                    machine.r[7]=receiver;
                    machine.ip=result;
                    out->pc=out->name=0;
                    continue;
                }
            }else if(cw_present && out->pc!=MALLOC_ZONE_SIZE && plan->system_import[(out->pc-MAC8_UNRESOLVED)/16]>1){
                handled=cocoa_call(&machine,plan->system_import[(out->pc-MAC8_UNRESOLVED)/16],name,&result);
            }else if(!strcmp(name, "____chkstk_darwin")){
                if(machine.r[0]>sp+8-StackBase)
                    return 0;
                /* The fixed mapping alone cannot bound a worker stack.
                 * Heap stacks also lie below StackBase. */
                if(thread->pool && machine.r[0]>sp+8-pt_bottom(thread))
                    return 0;
                handled = 1;
                result = machine.r[0];
            }else if(!strcmp(name, "_pthread_once")){
                handled = once_begin(plan, arena, stack, &once, out->arg0, out->arg1, link, sp+8);
                if(handled<0)
                    return 0;
                if(handled){
                    write_le(pt_cell(arena, stack, sp), 8, ONCE_RETURN);
                    machine.ip = out->arg1;
                    out->pc = out->name = 0;
                    continue;
                }
                handled = 1;
                result = 0;
            }else
                handled = service_call(plan, arena, stack, heap, name,
                                       out->arg0, out->arg1, machine.r[2], machine.r[1], machine.r[8], machine.r[9], 0, &result, thread, out);
            mm_sections(thread->space, &machine);
            if(handled==PtSwitch || handled==PtExit){
                machine.r[4] += 8;
                machine.ip = link;
                machine.r[0] = result;
                out->pc = out->name = 0;
                if(!pt_intel(thread, arena, stack, &machine, handled==PtExit))
                    return 0;
                continue;
            }
            if(handled==3){
                thread->fds->dispatch->link = link;
                thread->fds->dispatch->sp = sp+8;
                machine.r[4] += 8;
                machine.ip = DS_RETURN;
                out->pc = out->name = 0;
                continue;
            }
            if(handled==2 && thread->cleanup_count){
                thread->exit_sp = sp+8;
                write_le(pt_cell(arena, stack, sp), 8, EXIT_RETURN);
                machine.ip = thread->cleanup[--thread->cleanup_count];
                out->pc = out->name = 0;
                continue;
            }
            if(handled!=1)
                return handled<0 ? 0 : handled==0 ? 1 : 2;
            machine.r[4] += 8;
            machine.r[0] = result;
            machine.ip = link;
            out->pc = out->name = 0;
            continue;
        }
        out->last_pc = machine.ip;
        /* RDTSC exposes the monotonically increasing virtual instruction count. */
        /* The validated M8 layout permits execution only in __TEXT. Check
         * the two-byte probe there without scanning unrelated segments. */
        if((text->protection & Mac8Execute) && text->bytes>=2 &&
           machine.ip>=text_base && machine.ip-text_base<=text->bytes-2 &&
           arena[machine.ip-MAC8_BASE]==0x0f && arena[machine.ip-MAC8_BASE+1]==0x31){
            machine.r[0] = out->steps;
            machine.r[2] = 0;
            machine.ip += 2;
            continue;
        }
        {
            unsigned count=budget-out->steps;
            if(cw_cpu_batch(&machine,NULL,&count) != CW_OK)
                return 0;
            out->last_pc=machine.last_guest_ip;
            out->steps+=count-1;
        }
    }
    return 0;
}

static Word
multiply_high(Word a, Word b, int is_signed)
{
    Word lo = (Word)(unsigned int)a*(unsigned int)b;
    Word cross = (a>>32)*(unsigned int)b+(lo>>32);
    Word carry = (Word)(unsigned int)a*(b>>32)+(unsigned int)cross;
    Word high = (a>>32)*(b>>32)+(cross>>32)+(carry>>32);
    if(is_signed){
        if(a>>63)
            high -= b;
        if(b>>63)
            high -= a;
    }
    return high;
}

static Word
arm_shift(Word v, unsigned int mode, unsigned int count, unsigned int width)
{
    if(width==32)
        v = (unsigned int)v;
    if(!count)
        return v;
    if(mode==0)
        return v<<count;
    if(mode==1)
        return v>>count;
    if(mode==2){
        if(width==32)
            v = sign_extend(v, 32);
        return (v>>count) | ((v>>63) ? ~(~(Word)0>>count) : 0);
    }
    return (v>>count)|(v<<(width-count));
}

static unsigned int
arm_flags(Word a, Word b, Word value, int wide, int subtract)
{
    Word mask = wide ? ~(Word)0 : 0xffffffffU;
    Word sign = (mask>>1)+1;
    a &= mask;
    b &= mask;
    value &= mask;
    return ((value&sign)!=0)*8 + (!value)*4 +
           (subtract ? a>=b : value<a)*2 +
           (((a^value)&(subtract ? a^b : ~(a^b))&sign)!=0);
}

static int
arm_cond(unsigned int flags, unsigned int cond)
{
    int n = (flags&8)!=0, z = (flags&4)!=0, c = (flags&2)!=0, v = (flags&1)!=0;
    int yes;
    switch(cond>>1){
    case 0: yes=z; break;
    case 1: yes=c; break;
    case 2: yes=n; break;
    case 3: yes=v; break;
    case 4: yes=c && !z; break;
    case 5: yes=n==v; break;
    case 6: yes=n==v && !z; break;
    default: return 1;
    }
    return yes!=(int)(cond&1);
}

static int
arm_bitmask(unsigned int op, Word *out)
{
    unsigned int tag = ((op>>16)&64) | ((~op>>10)&63);
    unsigned int len = 0, size, ones, rotate, i, width = (op>>31) ? 64 : 32;
    Word elem, mask;
    while(tag>>1){
        len++;
        tag >>= 1;
    }
    size = 1U<<len;
    ones = (op>>10)&(size-1);
    rotate = (op>>16)&(size-1);
    if(!len || size>width || ones==size-1)
        return 0;
    mask = size==64 ? ~(Word)0 : ((Word)1<<size)-1;
    elem = ((Word)1<<(ones+1))-1;
    if(rotate)
        elem = ((elem>>rotate)|(elem<<(size-rotate)))&mask;
    *out = 0;
    for(i=0; i<width; i+=size)
        *out |= elem<<i;
    return 1;
}

#include "m21_arm.h"

static int
arm_start(const Mac8Image *plan, const unsigned char *image, unsigned char *arena,
          unsigned char *stack, int services, unsigned int argc, unsigned int budget, Mac8Heap *heap, Thread *thread, Mac8Stop *out, Mac21IO *io)
{
    Word r[31] = {0}, sp = StackBase+StackBytes, result;
    Once once = {0};
    unsigned char fp[32][16] = {{0}}, vector[16];
    ArmOperand operand;
    Word pc = io?io->entry:MAC8_BASE+plan->entry, next, addr, v, imm;
    unsigned int op, rd, rn, rt2, bytes, mode, cond;
    Word access;
    unsigned int flags = 0;
    int handled, wide, sub;
    const unsigned char *p;
    unsigned char *dst;
    operand.io=io;
    operand.pending=0;
    operand.at=0;
    r[0] = argc;
    r[30] = MAIN_RETURN;
    r[1] = StackBase+Argv;
    r[2] = StackBase+Envp;
    r[3] = StackBase+Envp+24;
    if(io){
        sp=io->top;
        r[0]=io->argc;
        r[1]=io->argv;
        r[2]=io->envp;
        r[3]=io->envp?io->envp+8:0;
    }
    for(out->steps=0; out->steps<budget; out->steps++){
        if(io){
            out->last_pc=pc;
            if(pc==MAIN_RETURN){
                if(sp!=io->top || io->callback_sp)return 0;
                out->exit_code=r[0]&255;
                return 2;
            }
            if(pc>=MAC21_SERVICE){
                if(sp%16 || (pc!=MAC25_RETURN && (r[30]%4 || (r[30]!=MAIN_RETURN &&
                   !(r[30]==MAC25_RETURN && sp==io->callback_sp) &&
                   !io->transfer(io->context,r[30],0,4,Mac8Execute)))))return 0;
                io->sp=sp;
                io->link=r[30];
                if(io->framework && (pc>=M27Base || io->animation)){
                    unsigned int lane;
                    for(lane=0;lane<6;lane++)io->vector_args[lane]=read_le(fp[lane],8);
                }
                io->fp0=read_le(fp[0],8);
                io->fpresult=io->pairresult=0;
                handled=io->service(io->context,pc,r,&result);
                if(io->fpresult){
                    unsigned int lane;
                    write_le(fp[0],8,io->fp0);
                    for(lane=1;lane<io->fpresult && lane<4;lane++)write_le(fp[lane],8,io->vector_args[lane]);
                }
                if(handled==Mac22Exit){out->exit_code=result&255;return 2;}
                if(handled==Mac25Invoke){r[30]=MAC25_RETURN;pc=result;}
                else if(handled==Mac21Tail)pc=result;
                else if(handled==Mac21Return){
                    r[0]=result;
                    if(io->pairresult)r[1]=io->second;
                    r[30]=io->link;pc=r[30];
                }
                else return 0;
                continue;
            }
            if(pc%4 || !io->transfer(io->context,pc,operand.data,4,Mac8Execute))return 0;
            op=read_le(operand.data,4);
            goto decode;
        }
        if(thread->pool && thread->pool->serial){
            if(!pt_span(thread, sp, 0))
                return 0;
            if(pt_tick(thread, once.object, out->steps)){
                if(!pt_arm(thread, arena, r, fp, &sp, &pc, &flags, 0))
                    return 0;
                continue;
            }
        }
        if(pc==PT_RETURN){
            if(!pt_return(thread, sp) || once.object || ds_busy(thread) ||
               !pt_arm(thread, arena, r, fp, &sp, &pc, &flags, 1))
                return 0;
            continue;
        }
        if(pc==MAIN_RETURN){
            if(sp!=StackBase+StackBytes || thread->exit_sp || ds_busy(thread))
                return 0;
            out->exit_code = r[0]&255;
            if(!thread->cleanup_count)
                return 2;
            thread->exit_sp = sp;
            pc = EXIT_RETURN;
            continue;
        }
        if(pc==EXIT_RETURN){
            if(!thread->exit_sp || thread->exit_sp!=sp)
                return 0;
            if(!thread->cleanup_count)
                return 2;
            r[30] = EXIT_RETURN;
            pc = thread->cleanup[--thread->cleanup_count];
            continue;
        }
        if(pc==DS_RETURN){
            MacDispatch *d;
            if(!ds_return_ok(thread, sp))
                return 0;
            d = thread->fds->dispatch;
            handled = ds_step(thread, out, arena, &result);
            if(handled<0)
                return 0;
            if(handled){
                r[30] = DS_RETURN;
                r[0] = d->context;
                pc = d->callback;
            }else{
                r[0] = result;
                r[30] = pc = d->link;
            }
            continue;
        }
        if(pc==ONCE_RETURN){
            pc = once_end(&once, sp);
            if(!pc)
                return 0;
            r[0] = 0;
            r[30] = pc;
            continue;
        }
        if(stop_at_import(plan, out, pc, r[0], r[1])){
            const char *name = out->pc==MALLOC_ZONE_SIZE ? "_malloc_zone_size" :
                               (const char *)image+out->name;
            if(!services || (out->pc!=MALLOC_ZONE_SIZE && !plan->system_import[(out->pc-MAC8_UNRESOLVED)/16]))
                return 1;
            out->link = r[30];
            out->arg2 = r[2];
            out->arg3 = r[3];
            thread->import_sp = sp;
            thread->initializing = once.object!=0;
            if(sp%16 || r[30]%4 ||
               (!image_access(plan, r[30], 4, Mac8Execute) &&
                !(r[30]==PT_RETURN && pt_return(thread, sp)) &&
                !(r[30]==DS_RETURN && ds_return_ok(thread, sp)) &&
                !(r[30]==ONCE_RETURN && once.object && once.sp==sp) &&
                !(r[30]==EXIT_RETURN && thread->exit_sp==sp)))
                return 0;
            if(out->pc!=MALLOC_ZONE_SIZE && plan->system_import[(out->pc-MAC8_UNRESOLVED)/16]==Mac15Import){
                handled=oc_call(thread->objc,plan,stack,name,&r[0],r[1],r[2],r[3],&result);
                if(handled==OcDispatch){
                    pc=result;
                    out->pc=out->name=0;
                    continue;
                }
            }else if(!strcmp(name, "___chkstk_darwin")){
                if(r[9]>sp-pt_bottom(thread))
                    return 0;
                handled = 1;
                result = r[0];
            }else if(!strcmp(name, "_pthread_once")){
                if(out->arg1%4)
                    return 0;
                handled = once_begin(plan, arena, stack, &once, out->arg0, out->arg1, r[30], sp);
                if(handled<0)
                    return 0;
                if(handled){
                    r[30] = ONCE_RETURN;
                    pc = out->arg1;
                    out->pc = out->name = 0;
                    continue;
                }
                handled = 1;
                result = 0;
            }else
                handled = service_call(plan, arena, stack, heap, name,
                                       out->arg0, out->arg1, r[2], r[3], r[4], r[5], sp, &result, thread, out);
            if(handled==PtSwitch || handled==PtExit){
                pc = r[30];
                r[0] = result;
                out->pc = out->name = 0;
                if(!pt_arm(thread, arena, r, fp, &sp, &pc, &flags, handled==PtExit))
                    return 0;
                continue;
            }
            if(handled==3){
                thread->fds->dispatch->link = r[30];
                thread->fds->dispatch->sp = sp;
                pc = DS_RETURN;
                out->pc = out->name = 0;
                continue;
            }
            if(handled==2 && thread->cleanup_count){
                thread->exit_sp = sp;
                r[30] = EXIT_RETURN;
                pc = thread->cleanup[--thread->cleanup_count];
                out->pc = out->name = 0;
                continue;
            }
            if(handled!=1)
                return handled<0 ? 0 : handled==0 ? 1 : 2;
            r[0] = result;
            pc = r[30];
            out->pc = out->name = 0;
            continue;
        }
        out->last_pc = pc;
        if(pc%4 || !image_access(plan, pc, 4, Mac8Execute))
            return 0;
        op = read_le(arena+(pc-MAC8_BASE), 4);
decode:
        next = pc+4;
        rd = op&31;
        rn = (op>>5)&31;
        v = rn==31 ? sp : r[rn];
        imm = (op>>10)&0xfff;
        if((op&~31U)==0xd53be040U){ /* MRS Xt, CNTVCT_EL0 */
            if(rd!=31)
                r[rd] = out->steps;
        }else if(op==0xd503201fU){ /* NOP (including ARM64 linker relaxation). */
        }else if(op==0xd5033bbfU){ /* DMB ISH, ordered single-thread guest memory. */
        }else if((op&0x1f800000U)==0x11000000U){ /* ADD/SUB (immediate) */
            if(op&(1U<<22))
                imm <<= 12;
            wide = op>>31;
            sub = (op>>30)&1;
            addr = sub ? v-imm : v+imm;
            if(!wide)
                addr = (unsigned int)addr;
            if(op&(1U<<29))
                flags = arm_flags(v, imm, addr, wide, sub);
            if(rd!=31)
                r[rd] = addr;
            else if(!(op&(1U<<29))){
                if(addr%16 || !arm_stack(io, thread, addr))
                    return 0;
                sp = addr;
            }
        }else if((op&0x1fe00000U)==0x0b200000U){ /* ADD/SUB (extended register) */
            mode = (op>>13)&7;
            imm = (op>>10)&7;
            wide = op>>31;
            sub = (op>>30)&1;
            rt2 = (op>>16)&31;
            bytes = 8U<<(mode&3);
            if(imm>4 || (!wide && bytes==64))
                return 0;
            access = rt2==31 ? 0 : r[rt2];
            if(bytes<64){
                access &= ((Word)1<<bytes)-1;
                if(mode&4)
                    access = sign_extend(access, bytes);
            }
            access <<= imm;
            addr = sub ? v-access : v+access;
            if(!wide)
                addr = (unsigned int)addr;
            if(op&(1U<<29))
                flags = arm_flags(v, access, addr, wide, sub);
            if(rd!=31)
                r[rd] = addr;
            else if(!(op&(1U<<29))){
                if(addr%16 || !arm_stack(io, thread, addr))
                    return 0;
                sp = addr;
            }
        }else if((op&0x1f200000U)==0x0b000000U){ /* ADD/SUB (shifted register) */
            mode = (op>>22)&3;
            bytes = (op>>10)&63;
            wide = op>>31;
            sub = (op>>30)&1;
            rt2 = (op>>16)&31;
            if(mode==3 || (!wide && bytes>=32))
                return 0;
            access = arm_shift(rt2==31 ? 0 : r[rt2], mode, bytes, wide ? 64 : 32);
            v = rn==31 ? 0 : r[rn];
            addr = sub ? v-access : v+access;
            if(op&(1U<<29))
                flags = arm_flags(v, access, addr, wide, sub);
            if(rd!=31)
                r[rd] = wide ? addr : (unsigned int)addr;
        }else if(((op&0x7e000000U)==0x28000000U || (op&0xfe400000U)==0x68400000U) && (mode=(op>>23)&3)!=0){ /* STP/LDP W/X or LDPSW */
            bytes = (op>>31) ? 8 : 4;
            rt2 = (op>>10)&31;
            addr = v+sign_extend((op>>15)&0x7f, 7)*bytes;
            access = mode==1 ? v : addr;
            if(mode!=2 && rn!=31 && (rn==rd || rn==rt2))
                return 0;
            if(mode!=2 && rn==31 && (addr%16 || !arm_stack(io, thread, addr)))
                return 0;
            if(op&(1U<<22)){
                p = arm_load(&operand, plan, arena, stack, access, 2*bytes, services);
                if(!p || rd==rt2)
                    return 0;
                if(rd!=31)
                    r[rd] = (op&(1U<<30)) ? sign_extend(read_le(p, 4), 32) : read_le(p, bytes);
                if(rt2!=31)
                    r[rt2] = (op&(1U<<30)) ? sign_extend(read_le(p+4, 4), 32) : read_le(p+bytes, bytes);
            }else{
                dst = arm_store(&operand, plan, arena, stack, access, 2*bytes, services);
                if(!dst)
                    return 0;
                write_le(dst, bytes, rd==31 ? 0 : r[rd]);
                write_le(dst+bytes, bytes, rt2==31 ? 0 : r[rt2]);
            }
            if(mode!=2){
                if(rn==31)
                    sp = addr;
                else
                    r[rn] = addr;
            }
        }else if((op&0x3f200000U)==0x38000000U && (mode=(op>>10)&3)!=2){ /* LDUR/STUR or indexed */
            bytes = 1U<<(op>>30);
            addr = v+sign_extend((op>>12)&0x1ff, 9);
            access = mode==1 ? v : addr;
            if(mode && ((rn!=31 && rd==rn) ||
                        (rn==31 && (addr%16 || !arm_stack(io, thread, addr)))))
                return 0;
            cond = (op>>22)&3;
            if(cond){
                p = arm_load(&operand, plan, arena, stack, access, bytes, services);
                if(!p)
                    return 0;
                if(cond>1 && (bytes==8 || (bytes==4 && cond==3)))
                    return 0;
                v = read_le(p, bytes);
                if(cond>1)
                    v = sign_extend(v, bytes*8);
                if(rd!=31)
                    r[rd] = cond==3 ? (unsigned int)v : v;
            }else{
                dst = arm_store(&operand, plan, arena, stack, access, bytes, services);
                if(!dst)
                    return 0;
                write_le(dst, bytes, rd==31 ? 0 : r[rd]);
            }
            if(mode){
                if(rn==31)
                    sp = addr;
                else
                    r[rn] = addr;
            }
        }else if((op&0x1f000000U)==0x0a000000U){ /* Logical, shifted register */
            rt2 = (op>>16)&31;
            bytes = (op>>10)&63;
            wide = op>>31;
            if(!wide && bytes>=32)
                return 0;
            v = rn==31 ? 0 : r[rn];
            access = arm_shift(rt2==31 ? 0 : r[rt2], (op>>22)&3, bytes, wide ? 64 : 32);
            if(op&(1U<<21))
                access = ~access;
            mode = (op>>29)&3;
            if(mode==1)
                v |= access;
            else if(mode==2)
                v ^= access;
            else
                v &= access;
            if(!(op>>31))
                v = (unsigned int)v;
            if(mode==3)
                flags = ((v>>(op>>31 ? 63 : 31))!=0)*8 + (!v)*4;
            if(rd!=31)
                r[rd] = v;
        }else if((op&0x1f000000U)==0x10000000U && rd!=31){ /* ADR/ADRP */
            imm = (((op>>5)&0x7ffff)<<2) | ((op>>29)&3);
            access = sign_extend(imm, 21);
            r[rd] = op>>31 ? (pc&~(Word)4095)+(access<<12) : pc+access;
        }else if((op&0x1f800000U)==0x12800000U){ /* MOVN/MOVZ/MOVK */
            mode = (op>>29)&3;
            bytes = ((op>>21)&3)*16;
            if(mode==1 || (!(op>>31) && bytes>=32))
                return 0;
            v = (Word)((op>>5)&0xffff)<<bytes;
            if(mode==0)
                v = ~v;
            if(mode==3 && rd!=31)
                v |= r[rd]&~((Word)0xffff<<bytes);
            if(rd!=31)
                r[rd] = op>>31 ? v : (unsigned int)v;
        }else if((op&0x3f200c00U)==0x38200800U){ /* LDR/STR, register offset */
            rt2 = (op>>16)&31;
            mode = (op>>13)&7;
            bytes = 1U<<(op>>30);
            access = rt2==31 ? 0 : r[rt2];
            if(mode==2)
                access = (unsigned int)access;
            else if(mode==6)
                access = sign_extend((unsigned int)access, 32);
            else if(mode!=3 && mode!=7)
                return 0;
            if(op&(1U<<12))
                access *= bytes;
            addr = v+access;
            mode = (op>>22)&3;
            if(mode){
                p = arm_load(&operand, plan, arena, stack, addr, bytes, services);
                if(!p)
                    return 0;
                if(mode>1 && (bytes==8 || (bytes==4 && mode==3)))
                    return 0;
                v = read_le(p, bytes);
                if(mode>1)
                    v = sign_extend(v, bytes*8);
                if(rd!=31)
                    r[rd] = mode==3 ? (unsigned int)v : v;
            }else{
                dst = arm_store(&operand, plan, arena, stack, addr, bytes, services);
                if(!dst)
                    return 0;
                write_le(dst, bytes, rd==31 ? 0 : r[rd]);
            }
        }else if((op&0x7fa00000U)==0x13800000U){ /* EXTR */
            wide = op>>31;
            bytes = wide ? 64 : 32;
            mode = (op>>10)&63;
            rt2 = (op>>16)&31;
            if(mode>=bytes || ((op>>22)&1)!=(unsigned int)wide)
                return 0;
            access = rt2==31 ? 0 : r[rt2];
            if(!wide)
                access = (unsigned int)access;
            v = access;
            if(mode)
                v = (access>>mode)|((rn==31 ? 0 : r[rn])<<(bytes-mode));
            if(rd!=31)
                r[rd] = wide ? v : (unsigned int)v;
        }else if((op&0x1f800000U)==0x13000000U){ /* SBFM/BFM/UBFM */
            unsigned int first = (op>>16)&63, last = (op>>10)&63, shift;
            Word mask;
            wide = op>>31;
            bytes = wide ? 64 : 32;
            mode = (op>>29)&3;
            if(mode==3 || ((op>>22)&1)!=(unsigned int)wide || first>=bytes || last>=bytes)
                return 0;
            v = rn==31 ? 0 : r[rn];
            if(!wide)
                v = (unsigned int)v;
            if(last>=first){
                shift = last-first+1;
                mask = shift==64 ? ~(Word)0 : ((Word)1<<shift)-1;
                v >>= first;
            }else{
                shift = bytes-first;
                mask = (((Word)1<<(last+1))-1)<<shift;
                v <<= shift;
            }
            v &= mask;
            if(mode==0){
                unsigned int top = last>=first ? last-first : bytes-first+last;
                if(v&((Word)1<<top))
                    v |= ~((Word)0) << top;
            }
            if(rd!=31){
                if(mode==1)
                    v |= r[rd]&~mask;
                r[rd] = wide ? v : (unsigned int)v;
            }
        }else if((op&0x3f800000U)==0x39800000U){ /* LDRSB/LDRSH/LDRSW, unsigned offset */
            mode = (op>>22)&1;
            bytes = 1U<<(op>>30);
            if(bytes==8 || (bytes==4 && mode))
                return 0;
            addr = v+imm*bytes;
            p = arm_load(&operand, plan, arena, stack, addr, bytes, services);
            if(!p)
                return 0;
            v = sign_extend(read_le(p, bytes), bytes*8);
            if(rd!=31)
                r[rd] = mode ? (unsigned int)v : v;
        }else if((op&0x3f800000U)==0x39000000U){ /* LDR/STR, unsigned offset */
            bytes = 1U<<(op>>30);
            addr = v+imm*bytes;
            if(op&(1U<<22)){
                p = arm_load(&operand, plan, arena, stack, addr, bytes, services);
                if(!p)
                    return 0;
                if(rd!=31)
                    r[rd] = read_le(p, bytes);
            }else{
                dst = arm_store(&operand, plan, arena, stack, addr, bytes, services);
                if(!dst)
                    return 0;
                write_le(dst, bytes, rd==31 ? 0 : r[rd]);
            }
        }else if((op&0xbffffc00U)==0x0ea00800U){ /* REV64 V.2S/V.4S */
            bytes = (op&(1U<<30)) ? 16 : 8;
            memset(vector, 0, 16);
            for(mode=0; mode<bytes; mode+=4)
                memcpy(vector+mode, fp[rn]+(mode^4), 4);
            memcpy(fp[rd], vector, 16);
        }else if((op&0xffe08400U)==0x6e000400U){ /* INS, vector element */
            imm = (op>>16)&31;
            mode = (op>>11)&15;
            if(!(imm&15))
                return 0;
            for(cond=0; !(imm&(1U<<cond)); cond++)
                ;
            bytes = 1U<<cond;
            if(mode&(bytes-1))
                return 0;
            memmove(fp[rd]+(imm>>(cond+1))*bytes, fp[rn]+mode, bytes);
        }else if((op&0xbfffe000U)==0x0d400000U){ /* LD1 byte lane, no writeback */
            mode = ((op>>30)&1)*8+((op>>12)&1)*4+((op>>10)&3);
            p = arm_load(&operand, plan, arena, stack, v, 1, services);
            if(!p)
                return 0;
            fp[rd][mode] = *p;
        }else if((op&0xbfffe400U)==0x0d404000U){ /* LD1 halfword lane, no writeback */
            mode = ((op>>30)&1)*8+((op>>12)&1)*4+((op>>11)&1)*2;
            p = arm_load(&operand, plan, arena, stack, v, 2, services);
            if(!p)
                return 0;
            memcpy(fp[rd]+mode, p, 2);
        }else if((op&0xfffffc00U)==0x4d408400U){ /* LD1 D lane 1 */
            p = arm_load(&operand, plan, arena, stack, v, 8, services);
            if(!p)
                return 0;
            memcpy(fp[rd]+8, p, 8);
        }else if((op&0xbfe0fc00U)==0x0e201c00U || (op&0xbfe0fc00U)==0x2e201c00U){ /* AND/EOR V.8B/V.16B */
            rt2 = (op>>16)&31;
            for(bytes=0; bytes<((op&(1U<<30)) ? 16U : 8U); bytes++)
                fp[rd][bytes] = (op&(1U<<29)) ? fp[rn][bytes]^fp[rt2][bytes] :
                                                 fp[rn][bytes]&fp[rt2][bytes];
            if(!(op&(1U<<30)))
                memset(fp[rd]+8, 0, 8);
        }else if((op&0x9f80fc00U)==0x0f00a400U && (op&0x00780000U)){ /* SSHLL/USHLL, including upper half */
            imm = (op>>16)&127;
            if(imm<8 || imm>=64)
                return 0;
            bytes = imm>=32 ? 4 : imm>=16 ? 2 : 1;
            mode = imm-bytes*8;
            access = (op&(1U<<30)) ? 8 : 0;
            for(cond=0; cond<8/bytes; cond++){
                v = read_le(fp[rn]+access+cond*bytes, bytes);
                if(!(op&(1U<<29)))
                    v = sign_extend(v, bytes*8);
                write_le(vector+cond*bytes*2, bytes*2, v<<mode);
            }
            memcpy(fp[rd], vector, 16);
        }else if((op&0xbf3ffc00U)==0x0e209800U){ /* CMEQ element, zero */
            bytes = 1U<<((op>>22)&3);
            access = (op&(1U<<30)) ? 16 : 8;
            if(bytes==8 && access==8)
                return 0;
            memset(vector, 0, 16);
            for(mode=0; mode<access; mode+=bytes)
                memset(vector+mode, read_le(fp[rn]+mode, bytes) ? 0 : 255, bytes);
            memcpy(fp[rd], vector, 16);
        }else if((op&0xffe0fc00U)==0x6ee08c00U){ /* CMEQ V.2D */
            rt2 = (op>>16)&31;
            for(bytes=0; bytes<16; bytes+=8)
                memset(fp[rd]+bytes, memcmp(fp[rn]+bytes, fp[rt2]+bytes, 8) ? 0 : 255, 8);
        }else if((op&0xfffffc00U)==0x6e205800U){ /* MVN V.16B */
            for(bytes=0; bytes<16; bytes++)
                fp[rd][bytes] = ~fp[rn][bytes];
        }else if((op&0xbfe0fc00U)==0x0e807800U){ /* ZIP2 V.2S/V.4S */
            rt2 = (op>>16)&31;
            bytes = (op&(1U<<30)) ? 16 : 8;
            memset(vector, 0, 16);
            for(mode=0; mode<bytes/8; mode++){
                memcpy(vector+mode*8, fp[rn]+bytes/2+mode*4, 4);
                memcpy(vector+mode*8+4, fp[rt2]+bytes/2+mode*4, 4);
            }
            memcpy(fp[rd], vector, 16);
        }else if((op&0xffe0fc00U)==0x4e801800U){ /* UZP1 V.4S */
            rt2 = (op>>16)&31;
            memcpy(vector, fp[rn], 4);
            memcpy(vector+4, fp[rn]+8, 4);
            memcpy(vector+8, fp[rt2], 4);
            memcpy(vector+12, fp[rt2]+8, 4);
            memcpy(fp[rd], vector, 16);
        }else if((op&0xdfe0fc00U)==0x4e809400U){ /* MLA/MLS V.4S */
            rt2 = (op>>16)&31;
            for(bytes=0; bytes<16; bytes+=4){
                v = read_le(fp[rn]+bytes, 4)*read_le(fp[rt2]+bytes, 4);
                access = read_le(fp[rd]+bytes, 4);
                write_le(vector+bytes, 4, (op&(1U<<29)) ? access-v : access+v);
            }
            memcpy(fp[rd], vector, 16);
        }else if((op&0x9fe0fc00U)==0x0ea08400U){ /* ADD/SUB V.2S/V.4S */
            rt2 = (op>>16)&31;
            for(bytes=0; bytes<((op&(1U<<30)) ? 16U : 8U); bytes+=4){
                v = read_le(fp[rn]+bytes, 4);
                access = read_le(fp[rt2]+bytes, 4);
                write_le(fp[rd]+bytes, 4, (op&(1U<<29)) ? v-access : v+access);
            }
            if(!(op&(1U<<30)))
                memset(fp[rd]+8, 0, 8);
        }else if((op&0xfffffc00U)==0x4eb1b800U){ /* ADDV S, V.4S */
            v = 0;
            for(bytes=0; bytes<16; bytes+=4)
                v += read_le(fp[rn]+bytes, 4);
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 4, v);
        }else if((op&0xffe0fc00U)==0x4e001c00U){ /* INS Vd.element, Wn/Xn */
            imm = (op>>16)&31;
            if(!imm)
                return 0;
            bytes = 1;
            while(!(imm&bytes))
                bytes <<= 1;
            if(bytes>8)
                return 0;
            mode = (imm/(bytes*2))*bytes;
            v = rn==31 ? 0 : r[rn];
            write_le(fp[rd]+mode, bytes, v);
        }else if((op&0xfffffc00U)==0x4e080c00U){ /* DUP Vd.2D, Xn */
            v = rn==31 ? 0 : r[rn];
            write_le(fp[rd], 8, v);
            write_le(fp[rd]+8, 8, v);
        }else if((op&0xffffffe0U)==0xd53b4400U){ /* MRS FPCR, reset profile */
            if(rd!=31)
                r[rd] = 0;
        }else if((op&0xfffffc00U)==0x1e614000U){ /* FNEG D */
            v = read_le(fp[rn], 8)^((Word)1<<63);
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xfffffc00U)==0x1e604000U){ /* FMOV D, D */
            v = read_le(fp[rn], 8);
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xffe01fe0U)==0x1e601000U){ /* FMOV D, immediate */
            imm = (op>>13)&255;
            v = ((Word)(imm&128)<<56) | ((Word)((imm&64) ? 0xff : 0x100)<<54) |
                ((Word)(imm&63)<<48);
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0x7ffffc00U)==0x1e780000U){ /* FCVTZS W/X, D */
            wide = op>>31;
            v = mac8_fp_to_int(read_le(fp[rn], 8), wide ? 64 : 32);
            if(rd!=31)
                r[rd] = wide ? v : (unsigned int)v;
        }else if((op&0x7ffefc00U)==0x1e620000U){ /* SCVTF/UCVTF D, W/X */
            v = mac8_fp_from_int(rn==31 ? 0 : r[rn], op>>31 ? 64 : 32, !(op&(1U<<16)));
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xffe00000U)==0x1f400000U){ /* FMADD/FMSUB D */
            rt2 = (op>>16)&31;
            mode = (op>>10)&31;
            access = read_le(fp[rn], 8)^((Word)(op&0x8000U)<<48);
            if(!mac8_fma(access, read_le(fp[rt2], 8), read_le(fp[mode], 8), &v))
                return 0;
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xffe00c00U)==0x1e600c00U){ /* FCSEL D */
            rt2 = (op>>16)&31;
            v = read_le(fp[arm_cond(flags, (op>>12)&15) ? rn : rt2], 8);
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xffe0fc17U)==0x1e602000U){ /* FCMP D */
            rt2 = (op>>16)&31;
            if((op&8) && rt2)
                return 0;
            flags = mac8_fp_compare(read_le(fp[rn], 8), (op&8) ? 0 : read_le(fp[rt2], 8));
        }else if((op&0xffe0ec00U)==0x1e604800U){ /* FMIN/FMAX D */
            rt2 = (op>>16)&31;
            v = read_le(fp[rn], 8);
            access = read_le(fp[rt2], 8);
            cond = mac8_fp_compare(v, access);
            if(cond==3)
                v = (mac8_fp_compare(v, v)==3 ? v : access)|0x0008000000000000ULL;
            else if(cond==6)
                v = (op&(1U<<12)) ? v|access : v&access;
            else if(cond==((op&(1U<<12)) ? 2U : 8U))
                v = access;
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xffe0fc00U)==0x1e602800U ||
                 (op&0xffe0fc00U)==0x1e600800U || (op&0xffe0fc00U)==0x1e603800U ||
                 (op&0xffe0fc00U)==0x1e601800U){ /* Scalar D arithmetic */
            Word left = read_le(fp[rn], 8);
            Word right = read_le(fp[(op>>16)&31], 8);
            mode = op&0xfc00U;
            if(mode==0x1800U){
                if(!mac8_fp_div(left, right, &v))
                    return 0;
            }else if(mode==0x800U){
                if(!mac8_fma(left, right, (left^right)&(1ULL<<63), &v))
                    return 0;
            }else{
                right ^= (Word)(op&0x1000U)<<51;
                if(!mac8_fma(left, 0x3ff0000000000000ULL, right, &v))
                    return 0;
            }
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, v);
        }else if((op&0xfffffc00U)==0x9e670000U){ /* FMOV D, X */
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 8, rn==31 ? 0 : r[rn]);
        }else if((op&0xfffffc00U)==0x9e660000U){ /* FMOV X, D */
            if(rd!=31)
                r[rd] = read_le(fp[rn], 8);
        }else if((op&0xfffffc00U)==0x1e260000U){ /* FMOV W, S */
            if(rd!=31)
                r[rd] = read_le(fp[rn], 4);
        }else if((op&0xbffffc00U)==0x0e205800U){ /* CNT V.8B/V.16B */
            unsigned int k, value;
            bytes = (op&(1U<<30)) ? 16 : 8;
            for(k=0; k<bytes; k++){
                mode = 0;
                for(value=fp[rn][k]; value; value &= value-1)
                    mode++;
                fp[rd][k] = mode;
            }
            if(bytes==8)
                memset(fp[rd]+8, 0, 8);
        }else if((op&0xbffffc00U)==0x2e303800U){ /* UADDLV H, V.8B/V.16B */
            v = 0;
            bytes = (op&(1U<<30)) ? 16 : 8;
            for(mode=0; mode<bytes; mode++)
                v += fp[rn][mode];
            memset(fp[rd], 0, 16);
            write_le(fp[rd], 2, v);
        }else if((op&0x9ff80c00U)==0x0f000400U){ /* MOVI, selected element widths */
            unsigned int size = (op&(1U<<30)) ? 16 : 8;
            imm = (((op>>16)&7)<<5) | ((op>>5)&31);
            mode = (op>>12)&15;
            memset(fp[rd], 0, 16);
            if(mode==14){
                if(op&(1U<<29)){
                    for(bytes=0; bytes<size; bytes++)
                        fp[rd][bytes] = (imm&(1U<<(bytes%8))) ? 255 : 0;
                }else
                    memset(fp[rd], imm, size);
            }else if(mode<12 && !(mode&1)){
                bytes = mode<8 ? 4 : 2;
                v = (Word)imm<<((mode%(bytes*2))*4);
                if(op&(1U<<29))
                    v = ~v;
                for(cond=0; cond<size; cond+=bytes)
                    write_le(fp[rd]+cond, bytes, v);
            }else
                return 0;
        }else if(((op&0xfe000000U)==0xac000000U || (op&0xfe000000U)==0x6c000000U) && (mode=(op>>23)&3)!=0){ /* STP/LDP D/Q */
            bytes = op>>31 ? 16 : 8;
            rt2 = (op>>10)&31;
            addr = v+sign_extend((op>>15)&0x7f, 7)*bytes;
            access = mode==1 ? v : addr;
            if(mode!=2 && rn==31 && (addr%16 || !arm_stack(io, thread, addr)))
                return 0;
            if(op&(1U<<22)){
                p = arm_load(&operand, plan, arena, stack, access, 2*bytes, services);
                if(!p || rd==rt2)
                    return 0;
                memset(fp[rd], 0, 16);
                memcpy(fp[rd], p, bytes);
                memset(fp[rt2], 0, 16);
                memcpy(fp[rt2], p+bytes, bytes);
            }else{
                dst = arm_store(&operand, plan, arena, stack, access, 2*bytes, services);
                if(!dst)
                    return 0;
                memcpy(dst, fp[rd], bytes);
                memcpy(dst+bytes, fp[rt2], bytes);
            }
            if(mode!=2){
                if(rn==31)
                    sp = addr;
                else
                    r[rn] = addr;
            }
        }else if((op&0x3f200000U)==0x3c000000U &&
                 (mode=(op>>10)&3)!=2){ /* B/H/S/D/Q unscaled/indexed */
            bytes = 1U<<((op>>30)&3);
            if(op&(1U<<23)){
                if(bytes!=1)
                    return 0;
                bytes = 16;
            }
            addr = v+sign_extend((op>>12)&0x1ff, 9);
            access = mode==1 ? v : addr;
            if(mode && rn==31 && (addr%16 || !arm_stack(io, thread, addr)))
                return 0;
            if(op&(1U<<22)){
                p = arm_load(&operand, plan, arena, stack, access, bytes, services);
                if(!p)
                    return 0;
                memset(fp[rd], 0, 16);
                memcpy(fp[rd], p, bytes);
            }else{
                dst = arm_store(&operand, plan, arena, stack, access, bytes, services);
                if(!dst)
                    return 0;
                memcpy(dst, fp[rd], bytes);
            }
            if(mode){
                if(rn==31)
                    sp = addr;
                else
                    r[rn] = addr;
            }
        }else if((op&0xffa00c00U)==0x3ca00800U ||
                 (op&0xffa00c00U)==0xfc200800U){ /* LDR/STR D/Q, register offset */
            bytes = op>>31 ? 8 : 16;
            rt2 = (op>>16)&31;
            mode = (op>>13)&7;
            access = rt2==31 ? 0 : r[rt2];
            if(mode==2)
                access = (unsigned int)access;
            else if(mode==6)
                access = sign_extend((unsigned int)access, 32);
            else if(mode!=3 && mode!=7)
                return 0;
            addr = v+((op&(1U<<12)) ? access*bytes : access);
            if(op&(1U<<22)){
                p = arm_load(&operand, plan, arena, stack, addr, bytes, services);
                if(!p)
                    return 0;
                memset(fp[rd], 0, 16);
                memcpy(fp[rd], p, bytes);
            }else{
                dst = arm_store(&operand, plan, arena, stack, addr, bytes, services);
                if(!dst)
                    return 0;
                memcpy(dst, fp[rd], bytes);
            }
        }else if((op&0x3f000000U)==0x3d000000U){ /* LDR/STR B/H/S/D/Q, unsigned offset */
            mode = (op>>30)&3;
            if(op&(1U<<23)){
                if(mode)
                    return 0;
                bytes = 16;
            }else
                bytes = 1U<<mode;
            addr = v+imm*bytes;
            if(op&(1U<<22)){
                p = arm_load(&operand, plan, arena, stack, addr, bytes, services);
                if(!p)
                    return 0;
                memset(fp[rd], 0, 16);
                memcpy(fp[rd], p, bytes);
            }else{
                dst = arm_store(&operand, plan, arena, stack, addr, bytes, services);
                if(!dst)
                    return 0;
                memcpy(dst, fp[rd], bytes);
            }
        }else if((op&0x1f800000U)==0x12000000U){ /* AND/ORR/EOR/ANDS, immediate */
            if(!arm_bitmask(op, &access))
                return 0;
            v = rn==31 ? 0 : r[rn];
            mode = (op>>29)&3;
            if(mode==1)
                v |= access;
            else if(mode==2)
                v ^= access;
            else
                v &= access;
            if(!(op>>31))
                v = (unsigned int)v;
            if(mode==3)
                flags = ((v>>(op>>31 ? 63 : 31))!=0)*8 + (!v)*4;
            if(rd!=31)
                r[rd] = v;
            else if(mode!=3)
                return 0;
        }else if((op&0x3fe00410U)==0x3a400000U){ /* CCMP/CCMN */
            if(arm_cond(flags, (op>>12)&15)){
                rt2 = (op>>16)&31;
                v = rn==31 ? 0 : r[rn];
                access = (op&(1U<<11)) ? rt2 : rt2==31 ? 0 : r[rt2];
                sub = (op>>30)&1;
                flags = arm_flags(v, access, sub ? v-access : v+access, op>>31, sub);
            }else
                flags = op&15;
        }else if((op&0x7fe0f800U)==0x1ac00800U){ /* UDIV/SDIV */
            wide = op>>31;
            bytes = wide ? 64 : 32;
            rt2 = (op>>16)&31;
            v = rn==31 ? 0 : r[rn];
            access = rt2==31 ? 0 : r[rt2];
            if(!wide){
                v = (unsigned int)v;
                access = (unsigned int)access;
            }
            if(!access)
                v = 0;
            else if(op&(1U<<10)){
                Word minimum = (Word)1<<(bytes-1);
                Word mask = wide ? ~(Word)0 : 0xffffffffU;
                if(v!=minimum || access!=mask)
                    v = (Word)((int64_t)sign_extend(v, bytes)/(int64_t)sign_extend(access, bytes));
            }else
                v /= access;
            if(rd!=31)
                r[rd] = wide ? v : (unsigned int)v;
        }else if((op&0x7ffffc00U)==0x5ac01000U){ /* CLZ */
            v = rn==31 ? 0 : r[rn];
            bytes = op>>31 ? 64 : 32;
            mode = bytes;
            while(mode && !((v>>(mode-1))&1))
                mode--;
            if(rd!=31)
                r[rd] = bytes-mode;
        }else if((op&0x7ffffc00U)==0x5ac00400U){ /* REV16 W/X */
            v = rn==31 ? 0 : r[rn];
            bytes = op>>31 ? 8 : 4;
            access = 0;
            for(mode=0; mode<bytes; mode+=2){
                access |= ((v>>(8*mode))&255)<<(8*(mode+1));
                access |= ((v>>(8*(mode+1)))&255)<<(8*mode);
            }
            if(rd!=31)
                r[rd] = access;
        }else if((op&0xfffffc00U)==0x5ac00800U || (op&0xfffffc00U)==0xdac00c00U){ /* REV W/X */
            v = rn==31 ? 0 : r[rn];
            bytes = op>>31 ? 8 : 4;
            access = 0;
            for(mode=0; mode<bytes; mode++)
                access = (access<<8)|((v>>(mode*8))&255);
            if(rd!=31)
                r[rd] = access;
        }else if((op&0x7fe0f000U)==0x1ac02000U){ /* Variable shifts */
            wide = op>>31;
            bytes = wide ? 64 : 32;
            rt2 = (op>>16)&31;
            mode = rt2==31 ? 0 : r[rt2]&(bytes-1);
            v = arm_shift(rn==31 ? 0 : r[rn], (op>>10)&3, mode, bytes);
            if(rd!=31)
                r[rd] = wide ? v : (unsigned int)v;
        }else if((op&0x3fe00800U)==0x1a800000U){ /* CSEL/CSINC */
            rt2 = (op>>16)&31;
            if(arm_cond(flags, (op>>12)&15))
                v = rn==31 ? 0 : r[rn];
            else
                v = (rt2==31 ? 0 : r[rt2])+((op>>10)&1);
            if(rd!=31)
                r[rd] = op>>31 ? v : (unsigned int)v;
        }else if((op&0xff000010U)==0x54000000U){ /* B.cond */
            cond = op&15;
            if(arm_cond(flags, cond))
                next = pc+(sign_extend((op>>5)&0x7ffff, 19)<<2);
        }else if((op&0xff60fc00U)==0x9b407c00U){ /* SMULH/UMULH */
            rt2 = (op>>16)&31;
            if(rd!=31)
                r[rd] = multiply_high(rn==31 ? 0 : r[rn], rt2==31 ? 0 : r[rt2],
                                      !(op&(1U<<23)));
        }else if((op&0xff600000U)==0x9b200000U){ /* SMADDL/UMADDL and subtract forms */
            rt2 = (op>>16)&31;
            mode = (op>>10)&31;
            v = rn==31 ? 0 : (unsigned int)r[rn];
            access = rt2==31 ? 0 : (unsigned int)r[rt2];
            if(!(op&(1U<<23))){
                v = sign_extend(v, 32);
                access = sign_extend(access, 32);
            }
            v *= access;
            access = mode==31 ? 0 : r[mode];
            if(rd!=31)
                r[rd] = (op&(1U<<15)) ? access-v : access+v;
        }else if((op&0x7fe00000U)==0x1b000000U){ /* MADD/MSUB */
            rt2 = (op>>16)&31;
            mode = (op>>10)&31;
            v = (rn==31 ? 0 : r[rn])*(rt2==31 ? 0 : r[rt2]);
            access = mode==31 ? 0 : r[mode];
            v = (op&(1U<<15)) ? access-v : access+v;
            if(rd!=31)
                r[rd] = op>>31 ? v : (unsigned int)v;
        }else if((op&0x7e000000U)==0x36000000U){ /* TBZ/TBNZ */
            v = rd==31 ? 0 : r[rd];
            mode = ((op>>26)&32) | ((op>>19)&31);
            if(((v>>mode)&1)==((op>>24)&1))
                next = pc+(sign_extend((op>>5)&0x3fff, 14)<<2);
        }else if((op&0x7e000000U)==0x34000000U){ /* CBZ/CBNZ */
            v = rd==31 ? 0 : r[rd];
            if(!(op>>31))
                v = (unsigned int)v;
            if((v!=0)==((op>>24)&1))
                next = pc+(sign_extend((op>>5)&0x7ffff, 19)<<2);
        }else if((op&0x7c000000U)==0x14000000U){ /* B/BL */
            if(op>>31)
                r[30] = next;
            next = pc+(sign_extend(op&0x03ffffffU, 26)<<2);
        }else if(((op&0xfffffc1fU)==0xd61f0000U || (op&0xfffffc1fU)==0xd65f0000U ||
                 (op&0xfffffc1fU)==0xd63f0000U) && rn!=31){ /* BR/BLR/RET */
            next = r[rn];
            if((op&0xfffffc1fU)==0xd63f0000U)
                r[30] = pc+4;
        }else
            return 0;
        if(operand.pending){
            if(!io->transfer(io->context,operand.at,operand.data,operand.pending,Mac8Write))return 0;
            operand.pending=0;
        }
        pc = next;
    }
    return 0;
}

int
mac21_arm(Mac21IO *io,unsigned int budget,unsigned int *steps,unsigned int *code)
{
    Mac8Stop out;
    int status;
    memset(&out,0,sizeof out);
    status=arm_start(0,0,0,0,0,0,budget,0,0,&out,io);
    *steps=out.steps;
    *code=out.exit_code;
    return status==2 ? CW_OK : out.steps==budget ? CW_BUDGET : CW_OPCODE;
}

int
mac9_grant_name(const char *name)
{
    unsigned int i;
    unsigned char c;
    if(!name || !name[0])
        return 0;
    for(i=0; i<64; i++){
        c = name[i];
        if(!c)
            return strcmp(name, ".") && strcmp(name, "..");
        if(!((c>='A' && c<='Z') || (c>='a' && c<='z') ||
             (c>='0' && c<='9') || c=='.' || c=='_' || c=='-'))
            return 0;
    }
    return 0;
}

static int
run_image(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, const char *input_name, const unsigned char *input,
         unsigned int input_bytes, Mac9Database *database, int redirected, MacStreamReader *live,
         Mac14Link *dyld, const char **error, Mac8Stop *out)
{
    Mac8Image plan;
    MmSpace space = {0};
    unsigned char *stack;
    unsigned int image_capacity, i, start = Args, size;
    Mac8Heap *heap;
    Thread thread = {0};
    int status = 0;
    if(database && (!mac9_grant_name(database->name) || database->fd<0 || !database->size || !database->read_at || !database->write_at))
        return 0;
    if(database && database->journal &&
       (!database->exclusive || !database->journal->open || !database->journal->close ||
        !database->journal->remove || !database->journal->sync))
        return 0;
    if(live){
        if(!guard || redirected || input || input_bytes || input_name || database)
            return 0;
    }else if(redirected){
        if(!guard || !input || input_bytes>Mac8StdinLimit || input_name || database)
            return 0;
    }else if(input_bytes>Mac8InputLimit || (input ? !mac9_grant_name(input_name) : input_name || input_bytes))
        return 0;
    if(!out || !arena || capacity<StackBytes || !argc || argc>(Envp-Argv)/8-1 ||
       !argv || !budget || budget>Mac8MaxBudget)
        return 0;
    image_capacity = capacity-StackBytes;
    if(guard && image_capacity<ServiceExtent)
        return 0;
    if(dyld){
        if(!guard || cw_present || live || database ||
           (input && (!redirected || !dyld->object[0].objc.enabled)))return 0;
        *error=mac14_link(dyld,arena,image_capacity,&plan,resolve_data);
        if(*error)return 0;
        space.dyld=dyld;
        image=arena; /* import names are now offsets into mapped __LINKEDIT */
    }else if(!mac8_load_profile(image, length, arena, image_capacity, &plan, guard ? resolve_data : 0,
                          guard && cw_present ? cocoa_data : 0))
        return 0;
    if(guard){
        memset(arena+Mac8Limit, 0, ServiceExtent-Mac8Limit);
        if(cw_present){
            memset(&canvas,0,sizeof canvas);
            caColor=caKind=caKey=caFocus=0;
            write_le(arena+Mac8Limit+CaModeOffset,8,CaMode);
        }
        if(dyld){
            static const char message[]="dyld: invalid handle, mode, library or symbol";
            memmove(arena+Mac8Limit+DlMessage,message,sizeof message);
        }
        arena[Mac8Limit] = 'C';
        rune_locale(arena+Mac8Limit+RuneOffset);
        write_le(arena+Mac8Limit+ZoneOffset+16, 8, MALLOC_ZONE_SIZE);
        write_le(arena+Mac8Limit+GuardOffset, 8, guard);
        for(i=0; i<3; i++)
            write_le(arena+Mac8Limit+StreamsOffset+8*i, 8, STREAM_HANDLE+16*i);
    }
    stack = arena+(guard ? ServiceExtent : plan.mapped_bytes);
    memset(stack, 0, StackBytes);
    write_le(stack+Envp, 8, StackBase+LocaleEnv);
    memcpy(stack+LocaleEnv, "LC_ALL=C", sizeof("LC_ALL=C"));
    write_le(stack+Envp+8, 8, StackBase+HomeEnv);
    memcpy(stack+HomeEnv, "HOME=/", sizeof("HOME=/"));
    for(i=0; i<argc; i++){
        if(!argv[i] || strlen(argv[i])>=ArgLimit-start)
            return 0;
        size = strlen(argv[i])+1;
        write_le(stack+Argv+8*i, 8, StackBase+start);
        memcpy(stack+start, argv[i], size);
        start += size;
    }
    memset(out, 0, sizeof(*out));
    heap = malloc(sizeof(*heap));
    if(!heap)
        return 0;
    heap->count = 0;
    if(dyld && dyld->object[0].objc.enabled){
        thread.objc=malloc(sizeof(*thread.objc));
        if(!thread.objc || mac8_alloc(heap,OcStorage)!=0){
            *error="objc: runtime allocation failed";
            free(thread.objc);
            free(heap);
            return 0;
        }
        memset(thread.objc,0,sizeof(*thread.objc));
        thread.objc->main_image=&dyld->object[0];
        thread.objc->link=dyld;
        thread.objc->arena=arena;
        thread.objc->used=OcNames*OcWidth;
        if(!oc_register_image(thread.objc)){
            *error="objc: invalid or unsupported class metadata";
            free(thread.objc);
            free(heap);
            return 0;
        }
    }
    space.image = plan;
    thread.space = &space;
    thread.limit = budget;
    thread.journal_fd = -1;
    thread.database = database;
    if(live){
        thread.live = live;
        thread.redirected = live->data;
    }else if(redirected)
        thread.redirected = input;
    else
        thread.input = input;
    thread.input_name = input_name;
    thread.input_bytes = input_bytes;
    if(plan.cpu==Intel64)
        status = intel_start(&space.image, image, arena, stack, guard!=0, argc, budget, heap, &thread, out);
    else if(plan.cpu==Arm64)
        status = arm_start(&space.image, image, arena, stack, guard!=0, argc, budget, heap, &thread, out, 0);
    if(thread.journal_fd>=0)
        database->journal->close(thread.journal_fd);
    free(thread.objc);
    free(thread.pool);
    fd_destroy(thread.fds);
    free(heap);
    return status;
}


static int
linked_run(const unsigned char *image, unsigned int length, unsigned char *arena,
           unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
           unsigned int budget, const Mac14Input *files, unsigned int count,
           int objc, const unsigned char *input, unsigned int bytes,
           const char **error, Mac8Stop *out)
{
    Mac14Link *link;
    int status;
    unsigned int i;
    if(!error)return 0;
    *error="dyld: invalid library list";
    if((!count && !objc) || count>Mac14Libraries || (count && !files))return 0;
    for(i=0;i<count;i++)
        if(!files[i].bytes || !files[i].size)return 0;
    *error="dyld: invalid launch";
    if(!image || !length || (!input && bytes) || bytes>Mac8StdinLimit)return 0;
    link=malloc(sizeof(*link));
    if(!link){
        *error="dyld: no link storage";
        return 0;
    }
    memset(link,0,sizeof(*link));
    link->count=count;
    link->object[0].file.bytes=image;
    link->object[0].file.size=length;
    link->object[0].objc.enabled=objc;
    for(i=0;i<count;i++)link->object[i+1].file=files[i];
    status=run_image(image,length,arena,capacity,guard,argc,argv,budget,
                     0,input,bytes,0,input!=0,0,link,error,out);
    free(link);
    return status;
}

int
mac14_run(const unsigned char *image, unsigned int length, unsigned char *arena,
          unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
          unsigned int budget, const Mac14Input *files, unsigned int count,
          const char **error, Mac8Stop *out)
{
    return linked_run(image,length,arena,capacity,guard,argc,argv,budget,
                      files,count,0,0,0,error,out);
}

int
mac15_run(const unsigned char *image, unsigned int length, unsigned char *arena,
          unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
          unsigned int budget, const char **error, Mac8Stop *out)
{
    return linked_run(image,length,arena,capacity,guard,argc,argv,budget,
                      0,0,1,0,0,error,out);
}

int
mac19_run(const unsigned char *image, unsigned int length, unsigned char *arena,
          unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
          unsigned int budget, const Mac14Input *files, unsigned int count,
          const unsigned char *input, unsigned int bytes,
          const char **error, Mac8Stop *out)
{
    return linked_run(image,length,arena,capacity,guard,argc,argv,budget,
                      files,count,1,input,bytes,error,out);
}

int
mac9_run_loop(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, Mac9Stream *io, Mac9Ready ready, Mac9Wait waitfn, Mac8Stop *out)
{
    int status;
    MacStreamReader *reader;
    if(!io)
        return 0;
    io->error = 0;
    io->received = io->delivered[0] = io->delivered[1] = 0;
    if(!io->pull || !io->push)
        return 0;
    reader = malloc(sizeof(*reader));
    if(!reader)
        return 0;
    reader->io = io;
    reader->ready = ready;
    reader->waitfn = waitfn;
    reader->pos = reader->end = reader->exhausted = 0;
    status = run_image(image, length, arena, capacity, guard, argc, argv, budget,
                       0, 0, 0, 0, 0, reader, 0, 0, out);
    free(reader);
    return status;
}

int
mac9_run_events(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, Mac9Stream *io, Mac9Ready ready, Mac8Stop *out)
{
    return mac9_run_loop(image, length, arena, capacity, guard, argc, argv, budget, io, ready, 0, out);
}

int
mac9_run_stream(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, Mac9Stream *io, Mac8Stop *out)
{
    return mac9_run_events(image, length, arena, capacity, guard, argc, argv, budget, io, 0, out);
}

int
mac9_run_stdin(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, const unsigned char *input, unsigned int input_bytes, Mac8Stop *out)
{
    return run_image(image, length, arena, capacity, guard, argc, argv, budget,
                     0, input, input_bytes, 0, 1, 0, 0, 0, out);
}

int
mac9_run_database(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, const char *input_name, const unsigned char *input,
         unsigned int input_bytes, Mac9Database *database, Mac8Stop *out)
{
    return run_image(image, length, arena, capacity, guard, argc, argv, budget,
                     input_name, input, input_bytes, database, 0, 0, 0, 0, out);
}

int
mac9_run(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, const char *input_name, const unsigned char *input,
         unsigned int input_bytes, Mac8Stop *out)
{
    return mac9_run_database(image, length, arena, capacity, guard, argc, argv, budget,
                             input_name, input, input_bytes, 0, out);
}

int
mac8_run(const unsigned char *image, unsigned int length, unsigned char *arena,
         unsigned int capacity, Word guard, unsigned int argc, const char *const *argv,
         unsigned int budget, const unsigned char *input, unsigned int input_bytes, Mac8Stop *out)
{
    return mac9_run(image, length, arena, capacity, guard, argc, argv, budget,
                    input ? "input.json" : 0, input, input_bytes, out);
}

int
mac8_start(const unsigned char *image, unsigned int length, unsigned char *arena,
           unsigned int capacity, Word guard, Mac8Stop *out)
{
    static const char *argv[] = {"jq", "--version"};
    return mac8_run(image, length, arena, capacity, guard, 2, argv, StartBudget, 0, 0, out);
}
