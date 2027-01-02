/* SPDX-License-Identifier: GPL-3.0-only */
/* The two framework ordinals are outside the private dylib graph. */
enum {
    M26CF=M20Files+1, M26NS,
    M26Values=128, M26Items=24, M26Bytes=4096, M26Storage=M26Values*M26Bytes,
    M26Depth=16, M26Pending=512, M26UTF8=0x08000100,
    FObject=1, FString, FArray, FDict, FNumber, FData, FDate, FPool, FPlist,
    FMutableString, FMutableArray, FMutableDict, FMutableData, FConstantInt,
    FBoolean, F28Provider, F28Face, F28Font, F28Text, F28Setter, F28Line, F28Run,
    F29Layer, F29Basic, F29Keyframe, F29Timing, F29Transaction, F29Number,
    F30App,F30Window,F30View,F30Button,F30Field,F30Slider,F30Color,F30Event,F30Font,F35Text,F36Image,F36View,F31Screen,F31Event,
    F32Board,F32Workspace,F32Running,F36Source,F36Dest
};
#define M26Base (M22_BASE+8192)
#define M26Global (M26Base+4096)
#define M26False (M26Global+16)
#define M26True (M26Global+32)
#define M26Class (M26Global+512)
#define M26Handle UINT64_C(0x7d0000000000)
#define M26Pool UINT64_C(0x7c0000000000)
#define M26ID(k) (M26Class+16*(k))
static const char *m26_classes[]={
    "", "NSObject", "NSString", "NSArray", "NSDictionary", "NSNumber", "NSData",
    "NSDate", "NSAutoreleasePool", "NSPropertyListSerialization", "NSMutableString",
    "NSMutableArray", "NSMutableDictionary", "NSMutableData", "NSConstantIntegerNumber"
};
static const char *m26_globals[]={
    "___CFConstantStringClassReference","_kCFBooleanFalse","_kCFBooleanTrue",
    "_kCFTypeArrayCallBacks","_kCFTypeDictionaryKeyCallBacks","_kCFTypeDictionaryValueCallBacks"
};
static const char *m26_calls[]={
    "_CFRetain","_CFRelease","_CFGetRetainCount","_CFGetTypeID","_CFEqual",
    "_CFStringGetTypeID","_CFArrayGetTypeID","_CFDictionaryGetTypeID",
    "_CFNumberGetTypeID","_CFDataGetTypeID","_CFDateGetTypeID","_CFBooleanGetTypeID",
    "_CFStringCreateWithCString","_CFStringCreateWithBytes","_CFStringCreateCopy",
    "_CFStringGetLength","_CFStringGetCharacterAtIndex","_CFStringGetCString",
    "_CFStringGetCStringPtr","_CFStringGetMaximumSizeForEncoding",
    "_CFArrayCreate","_CFArrayCreateMutable","_CFArrayGetCount","_CFArrayGetValueAtIndex",
    "_CFArrayAppendValue","_CFArrayRemoveValueAtIndex","_CFArrayRemoveAllValues",
    "_CFDictionaryCreate","_CFDictionaryCreateMutable","_CFDictionaryGetCount",
    "_CFDictionarySetValue","_CFDictionaryGetValue","_CFDictionaryContainsKey",
    "_CFDictionaryRemoveValue","_CFDictionaryRemoveAllValues",
    "_CFDataCreate","_CFDataCreateMutable","_CFDataGetLength","_CFDataGetBytePtr",
    "_CFNumberCreate","_CFNumberGetValue","_CFBooleanGetValue",
    "_CFDateCreate","_CFDateGetAbsoluteTime","_CFPropertyListCreateWithData",
    "_CFPropertyListCreateData","_NSClassFromString","_NSStringFromClass",
    "_objc_alloc","_objc_alloc_init","_objc_retain","_objc_release","_objc_autorelease",
    "_objc_autoreleasePoolPush","_objc_autoreleasePoolPop","_objc_retainAutoreleasedReturnValue",
    "_objc_autoreleaseReturnValue"
};
#define M26Calls (sizeof m26_calls/sizeof m26_calls[0])
#define M26Classes (sizeof m26_classes/sizeof m26_classes[0])
typedef struct Mac26 Mac26;
typedef struct M26Value M26Value;
struct M26Value {
    uint64_t token, number;
    unsigned kind, cls, refs, pinned, fresh, constant, count, units, height, mark;
    unsigned char *bytes;
    M26Value *keys[M26Items],*values[M26Items];
};
struct Mac26 {
    struct Mac29 *animation;
    struct Mac30 *ui;
    M26Value obj[M26Values];
    unsigned serial, live, peak, made, stamp, literals, messages, calls;
    unsigned textbytes, texthigh;
    unsigned pending, depth, pushed, popped, encoded, decoded, files;
    unsigned marks[M26Depth];
    uint64_t base, next, pools[M26Depth], deferred[M26Pending];
    unsigned char pairs[M26Values][M26Values];
    unsigned char buf[M26Bytes+1], tmp[M26Bytes+1];
};
