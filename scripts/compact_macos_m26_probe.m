/* SPDX-License-Identifier: GPL-3.0-only */
/* One manual-reference-counted executable shared by both Mac jobs and Ryzova. */
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <string.h>
#include <unistd.h>

static void
addItem(void *context)
{
    NSMutableArray *items=(NSMutableArray *)context;
    [items addObject:@42];
}

static int
bridge(void)
{
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    CFStringRef prefix=CFStringCreateWithCString(NULL,"Ryzova",kCFStringEncodingUTF8);
    NSString *title=[(NSString *)prefix stringByAppendingString:@"\U0001f680"];
    CFRelease(prefix);
    if([title length]!=8 || CFStringGetLength((CFStringRef)title)!=8 ||
       [title characterAtIndex:6]!=0xd83d || CFStringGetCharacterAtIndex((CFStringRef)title,7)!=0xde80)return 11;
    if(strcmp([title UTF8String],"Ryzova\xf0\x9f\x9a\x80"))return 12;
    NSMutableArray *a=[NSMutableArray array];
    [a addObject:title];
    dispatch_queue_t q=dispatch_queue_create("org.ryzova.foundation",DISPATCH_QUEUE_SERIAL);
    dispatch_sync_f(q,a,addItem);
    dispatch_release(q);
    if(CFArrayGetCount((CFArrayRef)a)!=2 || [(NSNumber *)CFArrayGetValueAtIndex((CFArrayRef)a,1) intValue]!=42)return 13;
    NSMutableDictionary *m=[NSMutableDictionary dictionary];
    [m setObject:a forKey:@"items"];
    NSDictionary *snapshot=[m copy];
    [m removeObjectForKey:@"items"];
    if([m count] || CFDictionaryGetValue((CFDictionaryRef)snapshot,CFSTR("items"))!=a)return 14;
    if(![[[snapshot objectForKey:@"items"] objectAtIndex:0] isEqualToString:title])return 15;
    [snapshot release];
    long long input=-1234,output=0;
    CFNumberRef number=CFNumberCreate(NULL,kCFNumberSInt64Type,&input);
    if(!CFNumberGetValue(number,kCFNumberSInt64Type,&output) || output!=input ||
       [(NSNumber *)number longLongValue]!=input)return 16;
    CFRelease(number);
    [pool drain];
    return write(1,"CF+Foundation\n",14)==14?0:17;
}

static int
plist(void)
{
    const unsigned char bytes[]={65,0,66,255};
    NSData *blob=[NSData dataWithBytes:bytes length:sizeof bytes];
    double instant=123456.5;
    NSDate *date=[NSDate dateWithTimeIntervalSinceReferenceDate:instant];
    double again=CFDateGetAbsoluteTime((CFDateRef)date);
    if(memcmp(&instant,&again,sizeof instant))return 21;
    NSDictionary *root=@{@"text":@"\u0db8\u0dbd", @"values":@[@-7,@YES,blob], @"date":date};
    NSData *encoded=[NSPropertyListSerialization dataWithPropertyList:root
        format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
    NSString *path=@"m26-test.plist";
    if(!encoded || memcmp([encoded bytes],"bplist00",8) || ![encoded writeToFile:path atomically:YES])return 22;
    NSData *disk=[NSData dataWithContentsOfFile:path];
    if(![disk isEqualToData:encoded] || unlink([path UTF8String]))return 23;
    CFPropertyListFormat format=0;
    CFPropertyListRef restored=CFPropertyListCreateWithData(NULL,(CFDataRef)disk,
        kCFPropertyListImmutable,&format,NULL);
    if(!restored || format!=kCFPropertyListBinaryFormat_v1_0 || !CFEqual(restored,(CFTypeRef)root))return 24;
    NSArray *values=[(NSDictionary *)restored objectForKey:@"values"];
    NSData *last=[values lastObject];
    if([values count]!=3 || [[values objectAtIndex:0] intValue]!=-7 ||
       ![[values objectAtIndex:1] boolValue] || [last length]!=4 ||
       memcmp(CFDataGetBytePtr((CFDataRef)last),bytes,4))return 25;
    CFRelease(restored);
    return write(1,"BinaryPlist\n",12)==12?0:26;
}

int
main(int argc,char **argv)
{
    if(argc!=2)return 1;
    @autoreleasepool {
        if(!strcmp(argv[1],"bridge"))return bridge();
        if(!strcmp(argv[1],"plist"))return plist();
    }
    return 2;
}
