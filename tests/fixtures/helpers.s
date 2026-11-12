# Compiler runtime helpers with custom conventions (MSVC x64 shapes):
# __chkstk (rax = frame size, probes the guard pages, preserves every
# register), a large-frame function calling it, a Control Flow Guard
# dispatch thunk (`jmp rax`) reached through a function pointer in .rdata,
# and calls through it: `call [fptr]`, a call to a `jmp [fptr]` thunk, and
# a call to a thunk jumping to that one.
        .intel_syntax noprefix
        .text
        .globl  __chkstk
__chkstk:
        sub     rsp, 16
        mov     [rsp], r10
        mov     [rsp + 8], r11
        xor     r11, r11
        lea     r10, [rsp + 24]
        sub     r10, rax
        cmovb   r10, r11
        mov     r11, gs:[16]
        cmp     r10, r11
        jae     .Lchk_done
        and     r10w, 0xf000
.Lchk_probe:
        lea     r11, [r11 - 0x1000]
        mov     byte ptr [r11], 0
        cmp     r10, r11
        jne     .Lchk_probe
.Lchk_done:
        mov     r10, [rsp]
        mov     r11, [rsp + 8]
        add     rsp, 16
        ret

# 2 * rcx through a slot far down an 8 KiB frame.
        .globl  big_frame
big_frame:
        mov     eax, 0x2010
        call    __chkstk
        sub     rsp, rax
        mov     [rsp + 0x1800], rcx
        lea     rax, [rcx + rcx]
        add     rsp, 0x2010
        ret

        .globl  dispatch_nop
dispatch_nop:
        jmp     rax

        .globl  callee_double
callee_double:
        lea     rax, [rcx + rcx]
        ret

# call [fptr] with the target in rax.
        .globl  cfg_call
cfg_call:
        sub     rsp, 40
        lea     rax, [rip + callee_double]
        call    qword ptr [rip + dispatch_fptr]
        add     rsp, 40
        ret

        .globl  cfg_thunk
cfg_thunk:
        jmp     qword ptr [rip + dispatch_fptr]

# A call to the jmp [fptr] thunk.
        .globl  cfg_call2
cfg_call2:
        sub     rsp, 40
        lea     rax, [rip + callee_double]
        call    cfg_thunk
        add     rsp, 40
        ret

# A direct jump to that thunk (xcopy: 22 call sites through one), and a
# call to it.
        .globl  cfg_thunk2
cfg_thunk2:
        jmp     cfg_thunk

        .globl  cfg_call3
cfg_call3:
        sub     rsp, 40
        lea     rax, [rip + callee_double]
        call    cfg_thunk2
        add     rsp, 40
        ret

# A callee that never writes rax, called through the dispatcher: rax (its
# own address) comes back (MSVC's `eh vector constructor iterator`).
        .globl  callee_keep
callee_keep:
        mov     dword ptr [rcx], 1
        ret

        .globl  cfg_keep
cfg_keep:
        sub     rsp, 40
        lea     rax, [rip + callee_keep]
        call    qword ptr [rip + dispatch_fptr]
        add     rsp, 40
        ret

        .section .rdata,"dr"
        .p2align 3
dispatch_fptr:
        .quad   dispatch_nop
