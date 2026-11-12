# A function with an out-of-line chunk described by chained unwind info
# (MSVC hot/cold splitting): chunky's cold path lives after other_fn and
# tail-jumps into it, so discovery scopes chunky and must keep the chunk. The
# unwind tables are written by hand; MC cannot split one SEH proc.
        .intel_syntax noprefix
        .text
        .globl  chunky
chunky:
        push    rbx
        mov     ebx, ecx
        test    ecx, ecx
        js      chunky_cold
chunky_back:
        lea     eax, [rbx + 1]
        pop     rbx
        ret
chunky_end:

        .globl  other_fn
other_fn:
        sub     rsp, 40
        call    chunky
        add     rsp, 40
        ret
other_fn_end:

chunky_cold:
        neg     ebx
        cmp     ebx, 100
        ja      other_fn               # tail jump: chunky gets scoped
        jmp     chunky_back
chunky_cold_end:

        .section .xdata,"dr"
        .p2align 2
unwind_chunky:                  # push rbx
        .byte   1, 1, 1, 0
        .byte   1, 0x30, 0, 0
unwind_other:                   # sub rsp, 40
        .byte   1, 4, 1, 0
        .byte   4, 0x42, 0, 0
unwind_cold:                    # chained to chunky
        .byte   0x21, 0, 0, 0
        .rva    chunky
        .rva    chunky_end
        .rva    unwind_chunky

        .section .pdata,"dr"
        .p2align 2
        .rva    chunky
        .rva    chunky_end
        .rva    unwind_chunky
        .rva    other_fn
        .rva    other_fn_end
        .rva    unwind_other
        .rva    chunky_cold
        .rva    chunky_cold_end
        .rva    unwind_cold
