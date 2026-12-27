/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef MAC_PLAN9
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "m8_heap.h"

unsigned int
mac8_alloc(Mac8Heap *heap, unsigned long long bytes)
{
    unsigned int i, start = 0, size;
    Mac8Block *b;
    if(bytes>Mac8HeapBytes || heap->count==Mac8HeapBlocks)
        return Mac8HeapBytes;
    size = bytes ? ((unsigned int)bytes+15)&~15U : 16;
    for(i=0; i<heap->count; i++){
        b = &heap->blocks[i];
        if(size<=b->offset-start)
            break;
        start = b->offset+b->bytes;
    }
    if(size>Mac8HeapBytes-start)
        return Mac8HeapBytes;
    b = &heap->blocks[i];
    memmove(b+1, b, (heap->count-i)*sizeof(*b));
    b->offset = start;
    b->bytes = size;
    b->requested = bytes;
    heap->count++;
    return start;
}

/* Allocation keeps live blocks in increasing offset order. */
static unsigned int
block_index(const Mac8Heap *heap, unsigned int offset)
{
    unsigned int low = 0, high = heap->count, mid;
    while(low < high){
        mid = low + (high-low)/2;
        if(heap->blocks[mid].offset < offset)
            low = mid+1;
        else
            high = mid;
    }
    if(low < heap->count && heap->blocks[low].offset == offset)
        return low;
    return heap->count;
}

int
mac8_free(Mac8Heap *heap, unsigned int offset)
{
    unsigned int i = block_index(heap, offset);
    Mac8Block *b;
    if(i == heap->count)
        return 0;
    b = &heap->blocks[i];
    heap->count--;
    memmove(b, b+1, (heap->count-i)*sizeof(*b));
    return 1;
}


/* Invalid ownership is distinct from exhaustion. Failure leaves the old
 * block allocated. The C profile treats zero as a minimum allocation. */
int
mac8_reserve_resize(Mac8Heap *heap, unsigned int offset, unsigned long long bytes,
                    unsigned int *result, unsigned int *copy)
{
    unsigned int i, size, end;
    Mac8Block *b;
    i = block_index(heap, offset);
    if(i==heap->count)
        return 0;
    *result = Mac8HeapBytes;
    if(bytes>Mac8HeapBytes)
        return 1;
    b = &heap->blocks[i];
    size = bytes ? ((unsigned int)bytes+15)&~15U : 16;
    end = i+1<heap->count ? heap->blocks[i+1].offset : Mac8HeapBytes;
    if(size<=end-offset){
        b->bytes = size;
        b->requested = bytes;
        *result = offset;
        return 1;
    }
    *copy = b->requested;
    *result = mac8_alloc(heap, bytes);
    return 1;
}

int
mac8_resize(Mac8Heap *heap, unsigned char *memory, unsigned int offset,
            unsigned long long bytes, unsigned int *result)
{
    unsigned int copy=0;
    if(!mac8_reserve_resize(heap,offset,bytes,result,&copy))return 0;
    if(*result!=Mac8HeapBytes && *result!=offset){
        memmove(memory+*result, memory+offset, copy);
        mac8_free(heap, offset);
    }
    return 1;
}
