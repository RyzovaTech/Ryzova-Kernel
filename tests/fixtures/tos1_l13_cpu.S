/* SPDX-License-Identifier: GPL-3.0-only */
.global _start
.text
_start:
    stmxcsr output
    movaps lanes, %xmm1
    mov $-7, %eax
    cvtsi2ss %eax, %xmm1
    mov $3, %rax
    cvtsi2ss %rax, %xmm0
    mulss %xmm0, %xmm1
    addss one, %xmm1
    subss one, %xmm1
    divss %xmm0, %xmm1
    movups %xmm1, output+4
    movss %xmm1, output+20
    movss one, %xmm2
    movups %xmm2, output+24
    movss %xmm1, %xmm2
    cvtss2sd %xmm2, %xmm3
    movsd %xmm3, output+40
    cvtsd2ss output+40, %xmm1
    movups %xmm1, output+48
    comiss %xmm0, %xmm1
    setb output+64
    ucomiss nan, %xmm0
    setp output+65
    comiss minuszero, %xmm2
    setb output+66
    minsd smaller, %xmm3
    movsd %xmm3, output+68
    movaps lanes, %xmm0
    pmaxub other, %xmm0
    movaps %xmm0, output+80
    paddd lanes, %xmm0
    movaps %xmm0, output+96
    psubd other, %xmm0
    movaps %xmm0, output+112
    fldcw pc53
    fnstcw output+128
    fld1
    faddl half
    fstpt output+130
    fld1
    faddl above
    fstpt output+140
    fldcw upward
    fld1
    faddl half
    fstpt output+150
    mov $1,%edi
    mov $output,%esi
    mov $160,%edx
    mov $1,%eax
    syscall
    xor %edi,%edi
    mov $60,%eax
    syscall
.data
.balign 16
lanes: .long 0xffffffff, 0x11223344, 0x00ff0033, 0x80000000
other: .long 0x00000001, 0xcc553322, 0x7f007700, 0x8000ffff
output: .zero 160
one: .float 1.0
nan: .long 0x7fc00000
minuszero: .long 0x80000000
smaller: .double -15.0
half: .quad 0x3ca0000000000000
above: .quad 0x3ca0000000000001
pc53: .word 0x027f
upward: .word 0x0a7f
.section .note.GNU-stack,"",@progbits
