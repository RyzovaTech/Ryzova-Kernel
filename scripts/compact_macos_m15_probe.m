/* SPDX-License-Identifier: GPL-3.0-only */
/* A standalone Objective-C program with no Foundation classes. */
#include <objc/runtime.h>
#include <objc/message.h>
#include <stdio.h>

__attribute__((objc_root_class))
@interface RZCounter {
    Class isa;
    unsigned int total;
}
+ (id)make;
- (unsigned int)add:(unsigned int)value;
@end

@implementation RZCounter
+ (id)make { return class_createInstance(self, 0); }
- (unsigned int)add:(unsigned int)value { return total += value; }
@end

@interface RZDerived : RZCounter
@end

@implementation RZDerived
- (unsigned int)add:(unsigned int)value { return [super add:value + 1]; }
@end

typedef unsigned int (*Send)(id, SEL, unsigned int);
static unsigned int
twice(id receiver, SEL command, unsigned int n)
{
    (void)command;
    return [(RZDerived *)receiver add:n * 2];
}

static unsigned int
triple(id receiver, SEL command, unsigned int n)
{
    (void)receiver;
    (void)command;
    return n * 3;
}

int
main(void)
{
    RZDerived *counter = [RZDerived make];
    if (!counter || [counter add:39] != 40 || [counter add:1] != 42)
        return 1;
    Class base = objc_getClass("RZDerived");
    if (object_getClass(counter) != base || class_getSuperclass(base) != objc_getClass("RZCounter"))
        return 2;
    SEL step = sel_registerName("step:");
    Class generated = objc_allocateClassPair(base, "RZGenerated", 0);
    if (!generated || !class_addMethod(generated, step, (IMP)twice, "I@:I"))
        return 3;
    objc_registerClassPair(generated);
    id object = class_createInstance(generated, 0);
    Send send = (Send)objc_msgSend;
    if (!object || send(object, step, 20) != 41 || send(nil, step, 6) != 0)
        return 4;
    Method method = class_getInstanceMethod(generated, step);
    if (!method || method_getImplementation(method) != (IMP)twice ||
        class_replaceMethod(generated, step, (IMP)triple, "I@:I") != (IMP)twice ||
        send(object, step, 14) != 42)
        return 5;
    object_dispose(object);
    object_dispose(counter);
    puts("Ryzova15");
    return 0;
}
