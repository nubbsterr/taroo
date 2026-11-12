# taroo

Binary analysis framework in C++23: lifts x86-64 and AArch64 machine code to LLVM 21 IR and recovers
clean, native-shaped functions from it, including obfuscated and virtualized code.

Instruction semantics come from **Architectura** (`archsem`), consumed through its C API (`archsem-capi`)
over FFI. Architectura is a proprietary dependency and is not part of this release; see
[Dependencies](#dependencies).

## What it does

- **Image loading** — PE/COFF, ELF and Mach-O via `llvm::object`: segments, permissions, symbols,
  imports/exports, relocations, unwind data (`include/taroo/image/`).
- **Function discovery** — worklist from image seeds following calls, tail jumps, relocated code
  pointers, jump tables and exception handlers, with a CFG-closure check (`include/taroo/discover/`).
- **Lifting** — archsem's typed RTL is translated node by node into state-passing LLVM IR with
  explicit register State, guest-memory callbacks and per-instruction `!taroo.pc` provenance
  (`include/taroo/lift/`). Translations are checked differentially against archsem's reference
  machine through an ORC JIT harness (`src/testing/`).
- **Program analysis** — cross-references, call graph, stack-pointer lattice and frame analysis,
  argument/return inference for Win64, SysV64 and AAPCS64 (`include/taroo/analysis/facts.hpp`,
  `signature.hpp`).
- **Clean IR** — native entry wrappers where the ABI is proven, guest memory lowered to stack allocas,
  image globals or pointer parameters, non-escaping stack frames promoted to SSA
  (`include/taroo/analysis/clean.hpp`, `stack_promotion.hpp`).
- **Arithmetic deobfuscation** — mixed Boolean-arithmetic simplification, exact carry-loop replacement
  and solver-checked constants (`include/taroo/analysis/mba.hpp`, `src/analysis/carry_loop.cpp`).
- **Static devirtualization / native-region recovery** — bounded native regions recovered up to a
  computed transfer, lifted with concrete bookkeeping registers and a private stack window, then
  interpreted over symbolic guest state and byte-addressed memory to recover exact branch, address and
  dispatch-target expressions, guest CFGs and effect summaries (`include/taroo/devirt/`).

See [ARCHITECTURE.md](ARCHITECTURE.md) for the source map and pass order.

## Dependencies

| Dependency | Required | How it is used |
|-|-|-|
| LLVM 21 (static, `/MT` on Windows) | yes | IR, optimizer, object loaders, ORC JIT (tests) |
| Architectura `archsem-capi` (C ABI minor version ≥ 1) | yes | Instruction decoding and typed RTL, via FFI. Built with Cargo from `ARCHSEM_DIR` (default `../architectura`). Not vendored. |
| Rust ≥ 1.88 + Cargo | yes | Builds the archsem and bitwright static libraries |
| bitwright `bitwright-ffi` | optional (`TAROO_WITH_BITWRIGHT`, default `ON`) | Bit-vector simplification and validation. PolyForm-Noncommercial-1.0.0 licensed; `-DTAROO_WITH_BITWRIGHT=OFF` builds without it. |
| Z3 | optional (`cmake/TarooZ3.cmake`, off by default) | Proving selected constant expressions |

## Build (Windows)

Requirements: LLVM 21 (static, `/MT`) with `llvm-config` on PATH, clang-cl/lld-link/ninja, Rust ≥ 1.88,
Visual Studio (MSVC STL, Windows SDK, DIA SDK), Architectura checked out at `../architectura`
(override with `-DARCHSEM_DIR=...`), and optionally bitwright at `../bitwright` (`-DBITWRIGHT_DIR=...`).

```
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
build/debug/tools/taroo disasm x86-64 48 01 d8
build/debug/tools/taroo info C:/Windows/System32/notepad.exe
build/debug/tools/taroo simplify "(x & y) + (x | y)"
```
