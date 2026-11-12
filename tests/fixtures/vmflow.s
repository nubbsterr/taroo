# The control-flow shapes a virtualizing protector puts between the pieces of
# one handler, for devirt::recover_region:
#   - `call` used as a jump: it pushes, and the pushed word is dropped by an
#     explicit stack adjustment, never by a `ret`;
#   - an opaque predicate whose untaken arm runs into bytes that are not code;
#   - a computed jump at the end: the dispatch.
        .intel_syntax noprefix
        .text
        .globl  vmflow_entry
vmflow_entry:
        push    rbx
        mov     rbx, rcx
        # Reached by `call`, which never returns here.
        call    vmflow_part2
        # Unreachable, and not code: only an arm the walk follows finds it.
        .byte   0xe5, 0x01
        .byte   0x00, 0x77

vmflow_part2:
        # Drop what the `call` pushed: this is a jump, not a call.
        lea     rsp, [rsp + 8]
        # xor eax,eax sets ZF, so `jne` is never taken: an opaque predicate.
        xor     eax, eax
        jne     .Lvmflow_junk
        add     rbx, 0x10
        jmp     vmflow_part3
.Lvmflow_junk:
        # Junk the predicate protects. `push es` and `daa` are invalid in
        # 64-bit mode, so these bytes never decode (archsem now lifts `in`),
        # which is why a region records a reason instead of failing.
        .byte   0x06, 0x27
        .byte   0x00, 0x77

vmflow_part3:
        mov     rax, [rbx]
        pop     rbx
        # The dispatch: where it goes is a value.
        jmp     rax

# A plain function, for the ordinary (obfuscated_flow off) reading.
        .globl  vmflow_plain
vmflow_plain:
        lea     rax, [rcx + rcx]
        ret

# A branch the guest's own data decides: with rcx unknown the evaluator
# cannot take it, but both arms are ordinary addresses, so a caller can ask
# for either and get that path's answer.
        .globl  vmflow_branch
vmflow_branch:
        test    rcx, rcx
        je      .Lvmflow_zero
        mov     eax, 7
        ret
.Lvmflow_zero:
        mov     eax, 9
        ret
