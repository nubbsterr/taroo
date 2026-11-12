# MSVC-style image-base-relative addressing: `lea rdx, [__ImageBase]` plus an
# RVA reaches data in another section than the base constant's.
        .intel_syntax noprefix
        .text
        .globl  rva_lookup
rva_lookup:
        lea     rdx, [rip + __ImageBase]
        movsxd  rax, ecx
        movzx   eax, byte ptr [rdx + rax + rva_table@IMGREL]
        ret

        # An RVA loaded from a table, added to the base: the address is the
        # header's constant plus a value only known at run time.
        .globl  rva_indirect
rva_indirect:
        lea     rdx, [rip + __ImageBase]
        movsxd  rax, ecx
        mov     eax, dword ptr [rdx + rax*4 + rva_offsets@IMGREL]
        add     rax, rdx
        movzx   eax, byte ptr [rax]
        ret

        .section .rdata,"dr"
rva_table:
        .byte   10, 20, 30, 40
        .p2align 2
rva_offsets:
        .long   rva_table@IMGREL + 3, rva_table@IMGREL + 1
