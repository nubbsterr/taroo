# Calling-convention conformance: a conforming function (saves and restores
# rbx), one that clobbers the callee-saved rbx, and one that takes an
# argument in the scratch register r10 (a custom convention).
        .intel_syntax noprefix
        .text
        .globl  abi_ok
abi_ok:
        push    rbx
        mov     rbx, rcx
        lea     rax, [rbx + 1]
        pop     rbx
        ret

        .globl  abi_clobber
abi_clobber:
        mov     rbx, rcx
        lea     rax, [rbx + 2]
        ret

        .globl  abi_r10
abi_r10:
        lea     rax, [r10 + rcx]
        ret

# Win64 xmm6..xmm15 are callee-saved (their low 128 bits). One function
# saves and restores xmm6 around its use, one clobbers xmm7, and one only
# uses the volatile xmm0..xmm5.
        .globl  abi_xmm_ok
abi_xmm_ok:
        sub     rsp, 24
        movaps  xmmword ptr [rsp], xmm6
        movaps  xmm6, xmm0
        addss   xmm6, xmm1
        movaps  xmm0, xmm6
        movaps  xmm6, xmmword ptr [rsp]
        add     rsp, 24
        ret

        .globl  abi_xmm_clobber
abi_xmm_clobber:
        movaps  xmm7, xmm0
        addss   xmm7, xmm1
        movaps  xmm0, xmm7
        ret

        .globl  abi_xmm_volatile
abi_xmm_volatile:
        movaps  xmm5, xmm0
        addss   xmm5, xmm1
        movaps  xmm0, xmm5
        ret

# A result register some return leaves holding its entry value: no result
# (`if (p) f(p);`), nor in a function passing that on. One returning its
# callee's result on every path does return it.
        .globl  abi_ret_helper
abi_ret_helper:
        lea     eax, [rcx + 1]
        ret

        .globl  abi_maybe_call
abi_maybe_call:
        sub     rsp, 40
        test    rcx, rcx
        je      .Lmaybe_out
        call    abi_ret_helper
.Lmaybe_out:
        add     rsp, 40
        ret

        .globl  abi_pass_on
abi_pass_on:
        sub     rsp, 40
        mov     eax, 1
        call    abi_maybe_call
        add     rsp, 40
        ret

        .globl  abi_always
abi_always:
        sub     rsp, 40
        call    abi_ret_helper
        add     rsp, 40
        ret

# The same through a merge: 0 on one path, a no-result callee's leftover
# on the other.
        .globl  abi_merge
abi_merge:
        sub     rsp, 40
        xor     eax, eax
        test    rdx, rdx
        je      .Lmerge_out
        call    abi_maybe_call
.Lmerge_out:
        add     rsp, 40
        ret

# A pointer moved to another argument register at an offset: the caller's
# parameter is a pointer, with the callee's field shifted (+16 + 4).
        .globl  abi_read_rdx
abi_read_rdx:
        mov     eax, [rdx + 4]
        ret

        .globl  abi_moved_ptr
abi_moved_ptr:
        sub     rsp, 40
        lea     rdx, [rcx + 16]
        xor     ecx, ecx
        call    abi_read_rdx
        add     rsp, 40
        ret

# A pointer kept in a callee-saved register across a call, then read
# through: rcx is a pointer with a field at +12.
        .globl  abi_kept_ptr
abi_kept_ptr:
        push    rbx
        sub     rsp, 32
        mov     rbx, rcx
        call    abi_ret_helper
        mov     eax, [rbx + 12]
        add     rsp, 32
        pop     rbx
        ret

# MSVC's copy loop: the source as its distance to the destination
# (`sub rdx, rcx`, then `[rdx + rcx]` with rcx advancing): rdx is a pointer.
        .globl  abi_copy16
abi_copy16:
        sub     rdx, rcx
.Lcopy16:
        movzx   eax, word ptr [rdx + rcx]
        mov     [rcx], ax
        add     rcx, 2
        test    ax, ax
        jne     .Lcopy16
        ret

# A va_list null check (`lea rbx, [rsp+56]; test rbx, rbx`): never taken,
# but folded the wrong way it stores a constant stack pointer on that path.
        .globl  abi_valist
abi_valist:
        mov     [rsp + 16], rdx
        push    rbx
        sub     rsp, 32
        lea     rbx, [rsp + 56]
        test    rbx, rbx
        je      .Lva_null
        mov     rax, [rbx]
        jmp     .Lva_out
.Lva_null:
        call    abi_ret_helper
.Lva_out:
        add     rsp, 32
        pop     rbx
        ret

# A run of 40 `if (x) f();` blocks: the stack pointer at the return is a
# chain of 40 nested phis.
        .globl  abi_long_run
abi_long_run:
        push    rbx
        sub     rsp, 32
        mov     ebx, ecx
        .rept   40
        test    ebx, ebx
        je      1f
        call    abi_ret_helper
1:
        .endr
        add     rsp, 32
        pop     rbx
        ret
