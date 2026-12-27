/* SPDX-License-Identifier: GPL-3.0-only */
/* The two live data words are eight MiB apart. Only a message send to
 * the class method can reach the separately built guest dylib. */
#include <objc/runtime.h>

enum { Words = 2*1024*1024 };
volatile int payload[Words] = { [Words-1] = 41 };
extern int ryzova_step(int);

__attribute__((objc_root_class))
@interface RZPaged {
    Class isa;
}
+ (int)step:(int)value;
@end

@implementation RZPaged
+ (int)step:(int)value
{
    return ryzova_step(value);
}
@end

int
main(void)
{
    payload[0] = [RZPaged step:payload[Words-1]];
    return payload[0] != 42;
}
