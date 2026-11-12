# taroo architecture

taroo has two related pipelines:

1. **Ordinary binary lifting:** image loader → function discovery → state-passing lift → program facts
   and ABI inference → clean, native-looking IR. The aim is cross-references, signatures, stack locals,
   memory accesses, and readable lifted functions.
2. **Native-region recovery (devirtualization):** discover a bounded native control-flow region ending at
   a computed transfer → lift it with concrete bookkeeping registers and a private stack model → optimize
   and simplify arithmetic → interpret its IR over symbolic guest state/memory → retain exact branch and
   target expressions, with path exploration and proof hooks. Although the namespace is `devirt`, the
   machinery also applies to native (non-VM) obfuscation.

`src/CMakeLists.txt` gives the exact library boundaries and dependency graph.

## Source map

| Area | Start with | Notes |
| --- | --- | --- |
| Image model and loaders | `include/taroo/image/image.hpp`, `src/image/image.cpp`, `src/image/loader.cpp`, `src/image/coff.cpp`, `src/image/elf.cpp`, `src/image/macho.cpp` | `BinaryImage` separates mapped segments, permissions, symbols, imports, exports, relocations and seeds from LLVM. Loaders use `llvm::object`. |
| Machine semantics | `include/taroo/sem/lifter.hpp`, `src/sem/lifter.cpp`, `src/sem/choice.cpp`, `src/arch/register_file.cpp` | Wraps Architectura's C API (`archsem.hpp`, `try_*` only) behind `std::expected`; produces per-instruction RTL and CFG fragments. |
| Function discovery | `include/taroo/discover/program.hpp`, `src/discover/program.cpp`, `src/discover/jump_tables.cpp`, `src/discover/exceptions.cpp` | Worklist from image seeds; follows calls and tail jumps, relocated code pointers, jump tables and unwind handlers, then checks CFG closure. |
| RTL-to-IR translation | `include/taroo/lift/translator.hpp`, `src/lift/translator.cpp`, `src/lift/state.cpp`, `src/lift/runtime.cpp`, `src/lift/function.cpp` | Converts typed RTL nodes to LLVM values over an explicit register State and guest-memory callbacks, carrying native-PC metadata and fault/stop edges. |
| Whole-program lift | `include/taroo/analysis/program_module.hpp`, `src/analysis/program_module.cpp` | Lifts discovered functions, resolves import-slot calls, optionally promotes stack, emits an indirect-call dispatcher, then optimizes. |
| Program facts and ABI | `include/taroo/analysis/facts.hpp`, `src/analysis/facts.cpp`, `src/analysis/stack_pointer.cpp`, `src/analysis/signature.cpp` | Cross-references, call graph, stack delta/frame analysis, argument/return inference for Win64, SysV64 and AAPCS64. |
| Clean IR | `include/taroo/analysis/clean.hpp`, `src/analysis/clean.cpp`, `src/analysis/stack_promotion.cpp` | Replaces state-passing calls with native-shaped calls where the ABI is proven; lowers guest memory to stack allocas, image globals or pointer parameters; names data. |
| Arithmetic deobfuscation | `include/taroo/analysis/mba.hpp`, `src/analysis/mba.cpp`, `src/analysis/carry_loop.cpp`, `src/devirt/normalize.cpp`, `src/devirt/prove_constants.cpp` | Opaque-leaf bit-vector lowering, MBA rewriting, exact carry-loop replacement, LLVM round trips and solver-checked constants. |
| Native regions | `include/taroo/devirt/region.hpp`, `src/devirt/region.cpp`, `include/taroo/devirt/lift.hpp`, `src/devirt/lift.cpp` | Recovers both arms of direct control flow until a computed transfer; handles obfuscated call/return patterns; lifts one region and may inline bounded helpers. A region is a CFG, not a trace. |
| Symbolic evaluator | `include/taroo/devirt/eval.hpp`, `src/devirt/eval.cpp`, `src/devirt/symbolic.hpp`, `src/devirt/provenance.hpp`, `include/taroo/devirt/paged_byte_map.hpp` | Byte-addressed guest memory, known bits, exact expression DAGs, state joins, bounded finite domains, branch/dispatch/address choices and provenance. |
| Further recovery | `src/devirt/expression.cpp`, `src/devirt/explore.cpp`, `src/devirt/guest_cfg.cpp`, `src/devirt/summary.cpp`, `src/devirt/block_semantics.cpp`, `src/devirt/export.cpp` | Expression serialization/proof, bounded path exploration, guest CFG reconstruction, effect summaries and export. Exploration leaves are candidates, not proven-feasible paths. |
| Tools and tests | `tools/taroo-cli/main.cpp`, `tools/irclean.cpp`, `tools/vmcfg.cpp`, `tests/CMakeLists.txt`, `src/testing/` | CLI entry points. Differential tests compare lifts against archsem's reference machine; `src/testing/jit_runtime.cpp` uses LLVM ORC JIT and is a test harness only. |

## Pass order and contracts

### Ordinary lifting

`discover::discover_program` builds the candidate function set. `analysis::lift_program` creates
state-passing functions, optionally emits the indirect dispatcher, runs LLVM optimization, resolves known
import-slot calls, optionally calls `promote_stack`, and optimizes again when that changes the module.
`analysis::analyze` derives facts from a lift that retains analysis markers; the facts must match the
discovered program passed to `analysis::lift_clean`.

`lift_clean` creates native entry wrappers only where signature/ABI facts support them; non-conforming
functions keep state-passing bodies behind wrappers. It then runs LLVM O1 to expose State and stack access
patterns, materializes image segments, lowers guest memory, optionally runs `simplify_mba`, runs LLVM O2,
repeatedly rebases pointers and folds read-only loads (up to four rounds), names data, and verifies the
module. Memory lowering is conditional: a guest address is not blindly a host pointer.

`lift::optimize` is LLVM's default O1/O2/O3 module pipeline. `simplify_predicates` is a callable bounded
synthesis operation and is not part of `lift_clean`. The exact carry-loop rewrite is independently
callable and optionally enabled in native-region lifting.

### Native-region recovery

`devirt::recover_region` follows statically known edges and stops at a computed transfer, leave, trap,
unmapped address or budget. `lift_region` translates the whole region, may concretize selected
bookkeeping registers, fold read-only image data and map a bounded private stack window onto an alloca
(`RegionLiftOptions::stack_memory`), then optimizes and MBA-folds. The evaluator interprets that IR,
preserving unknown input bits and reporting why a branch, address or target is unresolved. `explore`,
`guest_cfg` and `summary` consume those results. A concrete register or memory binding is a case
assumption, not a universal proof about the original program.

## Semantic pitfalls

- x86 undefined flags vary by CPU; keep them unknown unless measured.
- LLVM poison/undef and out-of-width shifts are not total bit-vector arithmetic.
- Vector subregister and partial-register writes need exact masking.
- Memory effects and imported calls remain barriers unless proved otherwise.
- A path resolved under fixed bookkeeping inputs is not a proof for all entry inputs.
- PE import names: keep the import lookup table's name source separate from the IAT slot's runtime
  value; they can diverge (`src/image/coff.cpp`).
