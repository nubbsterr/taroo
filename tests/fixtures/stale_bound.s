# Relative jump tables (clang style). A jump-table bound that only
# holds while the CFG is incomplete: the
# `cmp eax, 2; ja out` check dominates `dispatch` until the second table
# (resolved in a later round) adds an edge from `second` straight into
# `dispatch` with eax unbounded. Resolving table 1 on the closed CFG must
# not keep the three targets derived from the stale bound.
        .intel_syntax noprefix
        .text
        .globl  stale
stale:
        mov     eax, ecx
        cmp     ecx, 7
        ja      second
        cmp     eax, 2
        ja      out
dispatch:
        lea     rdx, [rip + table1]
        movsxd  rax, dword ptr [rdx + rax*4]
        add     rax, rdx
        jmp     rax
second:
        lea     rdx, [rip + table2]
        mov     r8d, ecx
        and     r8d, 1
        movsxd  r8, dword ptr [rdx + r8*4]
        add     r8, rdx
        jmp     r8
case0:
        mov     eax, 10
        ret
case1:
        mov     eax, 11
        ret
case2:
        mov     eax, 12
        ret
out:
        mov     eax, -1
        ret

        .section .rdata,"dr"
        .p2align 2
table1:
        .long   case0 - table1, case1 - table1, case2 - table1
table2:
        .long   dispatch - table2, out - table2
