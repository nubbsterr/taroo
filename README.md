# taroo

> **Status: proof of concept.** taroo is a research project that explored driving LLVM from
> [Architectura](https://github.com/valeria-org/architectura)'s instruction semantics. It is not a
> maintained or production-ready tool; expect rough edges, missing features and breaking changes.
> There are many exportable metadata which was meant to be consumed by other tools, which may make parts of code look ugly or illegible.

Binary analysis framework in C++23: lifts x86-64 and AArch64 machine code to LLVM 21 IR and recovers
clean, native-shaped functions from it, including obfuscated and virtualized code.

Instruction semantics come from [**Architectura**](https://github.com/valeria-org/architectura) (`archsem`),
consumed through its C API (`archsem-capi`) over FFI. CMake fetches a pinned Architectura commit at configure
time; see [Dependencies](#dependencies).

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
| [Architectura](https://github.com/valeria-org/architectura) `archsem-capi` (C ABI 4.9 or a later 4.x minor) | yes | Instruction decoding and typed RTL, via FFI. Fetched by CMake (`FetchContent`) at the commit pinned in `cmake/TarooArchsem.cmake` and built with Cargo; `-DARCHSEM_DIR=<checkout>` uses a local checkout instead. |
| Rust + Cargo: ≥ 1.100 with bitwright, else ≥ 1.88 | yes | Builds the archsem and bitwright static libraries |
| [bitwright](https://github.com/valeria-org/bitwright) `bitwright-ffi` (C ABI 2, MIT) | optional (`TAROO_WITH_BITWRIGHT`, default `ON`) | Bit-vector simplification and validation. Fetched by CMake at the release pinned in `cmake/TarooBitwright.cmake`; `-DBITWRIGHT_DIR=<checkout>` uses a local checkout, `-DTAROO_WITH_BITWRIGHT=OFF` builds without it. |
| Z3 | optional (`cmake/TarooZ3.cmake`, off by default) | Proving selected constant expressions |

## Build (Windows)

Requirements: LLVM 21 (static, `/MT`) with `llvm-config` on PATH, clang-cl/lld-link/ninja, Rust ≥ 1.100
(≥ 1.88 with `-DTAROO_WITH_BITWRIGHT=OFF`), Git, and Visual Studio (MSVC STL, Windows SDK, DIA SDK).
Architectura and bitwright are fetched during configuration; `-DARCHSEM_DIR=...` and `-DBITWRIGHT_DIR=...`
build against local checkouts instead.

```
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
build/debug/tools/taroo disasm x86-64 48 01 d8
build/debug/tools/taroo info C:/Windows/System32/notepad.exe
build/debug/tools/taroo simplify "(x & y) + (x | y)"
```
