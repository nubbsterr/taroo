# Static Devirtualization, Lowering & Formal Proofs Guide

This document describes how `taroo`'s C++ symbolic recovery drivers (`taroo-vmcfg`, `taroo-vm-memory`, `taroo vmeval`, `taroo-irclean`, `taroo-ir-to-c`) connect with the 15 pure-Python tools in `tools/*.py` to recover virtualized/obfuscated functions, lower them to verified LLVM IR or C23, sweep protected corpora, and construct formal SMT equivalence and Windows x64 ABI memory proofs.

> [!NOTE]
> Every script in `tools/*.py` uses **only the Python 3 standard library** (`>= 3.9`)—no third-party PyPI packages (`pip`) are required. Formal proof scripts invoke external LLVM binaries (`opt`, `llvm-extract`, `llvm-pdbutil`, `llvm-objdump`) and the `bitwright` CLI (`bitwright tv`).

---

## Contents

- [Coverage & Soundness Hierarchy](#coverage--soundness-hierarchy)
- [End-to-End Pipeline](#end-to-end-pipeline)
- [Interactive Frontier / Resume Stepping (`taroo vmeval`)](#interactive-frontier--resume-stepping-taroo-vmeval)
- [Python Tools Reference (`tools/*.py`)](#python-tools-reference-toolspy)
  - [1. Lowering & Independent Semantic Execution](#1-lowering--independent-semantic-execution)
  - [2. Formal Equivalence, Loop Induction & ABI Memory Proofs](#2-formal-equivalence-loop-induction--abi-memory-proofs)
  - [3. Whole-Corpus Sweeping & HTML Reporting](#3-whole-corpus-sweeping--html-reporting)
- [Exported JSON & Artifact Schemas](#exported-json--artifact-schemas)

---

## Coverage & Soundness Hierarchy

`taroo`'s devirtualization and corpus tools enforce a strict distinction between static recovery milestones so incomplete projections are never conflated with full ABI equivalence:

| Level | Artifact / Stage | What Is Guaranteed | What Is *Not* Yet Guaranteed |
| --- | --- | --- | --- |
| **1. Complete Guest CFG** | `<prefix>.cfg.json` (`exploration_complete && unresolved == []`) | Every reachable guest instruction/block from the entry under `entry_rsp` and configured models has resolved transitions. | Intra-block algebraic expressions may still contain opaque leaves. |
| **2. Exact Block Semantics** | `<prefix>.blocks.jsonl` (`BlockSemantics::complete`) | Every block outcome guard and modified byte expression is `exact()` (derived strictly from entry register/memory inputs or modeled calls, with zero `gaps`). | Entry preconditions (`entry_constants`, `KnownBits`, finite word guards) are proved along the abstract fixpoint, not yet checked as a standalone LLVM contract. |
| **3. Checked LLVM IR** | `lower_block_semantics.py` (`checked.ll` + `opt -passes=verify`) | Executable LLVM IR over `(i64 %rcx, ptr %initial)` that explicitly checks all entry/block contracts and traps (`@llvm.trap()`) on any contract violation or ambiguity. | Observable stack/global side effects are modeled inside `%initial` rather than native host memory. |
| **4. Return-Projected Clean IR** | `lower_block_semantics.py --project` → `opt -O2` → `taroo-irclean` (`return-clean.ll`) | Compact, MBA/predicate-cleaned SSA computing the return/fault behavior under recovery preconditions (`--unary` proves `%initial` is unused). | Omits non-returning memory writes and callee-saved register checks; **not** an observable-memory/ABI proof on its own. |
| **5. Whole-Function Return Proof** | `prove_block_program.py` (+ `complete_loop_proof.py` for loops) | SMT-proved via `bitwright tv` that: (a) recovery contracts hold (`contracts == true`) and execution terminates within `--max-steps` for all `2^64` `noundef` inputs, and (b) source IR, checked block IR, and `return-clean.ll` refine each other **in both directions**. | Covers return value and bounded termination (modulo any explicitly declared unused volatile barrier read). |
| **6. Windows x64 ABI + Memory Proof** | `taroo-vm-memory` → `prove_abi_memory.py` | Proves across all inputs and arbitrary caller-visible barrier values that all memory accesses stay inside `[private_stack_low, rsp)`, Win64 home space `[rsp+8, rsp+40)`, read-only `.rdata`/image, or the exact single volatile barrier read; proves all Win64 callee-saved GPRs, `xmm6..15`, `rsp+8`, `df=0`, `fpcw`, and `mxcsr` control bits are preserved; and restores the atomic volatile load in `recovered.ll`. | Scoped to the fixed `entry_rsp` alignment and non-aliasing private stack frame recorded in `report.json`. |

---

## End-to-End Pipeline

```mermaid
flowchart LR
    DLL["Protected PE/ELF"] --> VMCFG["taroo-vmcfg<br/>--memory-semantics"]
    VMCFG --> Exports[".cfg.json + .blocks.meta.json<br/>+ .blocks.jsonl"]

    Exports --> PyCheck["check_guest_cfg.py &<br/>check_block_semantics.py"]
    Exports --> Lower["lower_block_semantics.py<br/>--also-project"]

    Lower --> Checked["checked.ll<br/>(Full Contract IR)"]
    Lower --> Proj["projected.ll<br/>(Return Slice)"]

    Proj --> Opt["opt -O2 +<br/>taroo-irclean --unary"]
    Opt --> Clean["return-clean.ll"]
    Clean --> C23["taroo-ir-to-c<br/>clean.c"]

    Checked & Clean --> Prove["prove_block_program.py /<br/>complete_loop_proof.py"]
    Exports --> VMMem["taroo-vm-memory<br/>(Barrier Replay)"]
    VMMem & Prove & Clean --> ABI["prove_abi_memory.py<br/>recovered.ll + ABI Certificate"]
```

---

## Interactive Frontier / Resume Stepping (`taroo vmeval`)

When analyzing native obfuscation or partially modeled handlers where a branch, memory address, or indirect target depends on external context, `taroo vmeval` supports a deterministic file-driven driver loop:

1. Start `taroo vmeval` with `--frontier-json=<frontier.json>` and `--resume-file=<resume.json>`:
   ```powershell
   build/release/tools/taroo vmeval target.dll 0x140010000 `
     --set=rsp=0x7ffe0008 --chain=256 `
     --frontier-json=out/frontier.json --resume-file=out/resume.json
   ```
2. Whenever evaluation pauses at an unresolved branch, address, or indirect jump, `taroo` writes `out/frontier.json` (`schema: "taroo.vmeval.frontier.v1"`, including `generation`, candidate options, and `frontier_sha256` computed via `frontier_hash.hpp`).
3. An external controller or analyst writes `out/resume.json` (`schema: "taroo.vmeval.resume.v1"`) referencing the exact `generation` and `frontier_sha256`, specifying either `{"action": "stop"}` or a replay assumption (`"kind": "branch" | "memory" | "dispatch"`). Every resumed assumption is recorded in output `guards` so conditional choices are never silently treated as unconditional facts.

---

## Python Tools Reference (`tools/*.py`)

### 1. Lowering & Independent Semantic Execution

#### `tools/lower_block_semantics.py`
Fail-closed compiler that lowers `<prefix>.cfg.json`, `.blocks.meta.json`, and `.blocks.jsonl` into executable LLVM IR (`.ll`) and a companion contract manifest (`.ll.json`, `taroo.lowered_program.v1`). Models totalized shifts/division, IEEE-754 `fp.*` operations, CPU environment reads (`cpuid`, `xgetbv`, `rdtsc`, `rdtscp`), `#DE` faults, `gs:`/TLS chains, and Win64 external `LIBRARY` calls.

```text
python tools/lower_block_semantics.py <prefix> <output.ll>
  [--entry {symbolic,scalars,zero}]
  [--observation {return,contracts}]
  [--max-steps <1..1024>]
  [--project]
  [--also-project <projected.ll>]
```
- `--entry`: Represent unknown initial bytes as a packed `ptr %initial` buffer (`symbolic`, default), explicit `i64 noundef %initialK` arguments (`scalars`, used for SMT quantifier-free equivalence), or `0` (`zero`).
- `--observation`: Return `i64` (`return`, trapping via `@llvm.trap()` on contract failure) or `i1` (`contracts`, returning `true` iff execution returns cleanly within budget with all entry/outcome contracts satisfied).
- `--max-steps <N>`: Unroll the block CFG into an acyclic `N`-step DAG for bounded verification.
- `--project` / `--also-project <path.ll>`: Backward-slice only bytes live for control flow and the return value (recording elided checks as preconditions in `.ll.json`).

#### `tools/check_block_semantics.py` *(+ `tools/ieee754.py`)*
Executes recovered block DAGs directly in **pure Python** (completely independent of C++ `Evaluator` and LLVM), using `tools/ieee754.py` (`fractions.Fraction` + `math.isqrt` exact IEEE-754 interchange arithmetic across all 5 rounding modes), and validates return values and callee-saved GPR preservation against independent Python reference oracles.

```text
python tools/check_block_semantics.py <prefix> [--random <int>] [--randomize-registers]
```

#### `tools/check_guest_cfg.py`
Checks `<prefix>.cfg.json` structural invariants (completeness, zero unresolved edges, single-entry basic blocks, reachability, Tarjan SCC cycle count) and optionally asserts coverage of a `--trace` reference `.cfg.json`.

```text
python tools/check_guest_cfg.py <cfg.json> [--reference <trace.cfg.json>] [--blocks N] [--splits N] [--returns N] [--cycles N]
```

#### `tools/check_lowered_semantics.py`
Loads a `.dll`/`.so` compiled from lowered LLVM IR via `ctypes` (**never** loading the protected input binary) and differential-tests it against `check_block_semantics.oracle`.

```text
python tools/check_lowered_semantics.py <prefix> <contract.ll.json> <compiled.dll> [--unary] [--random 10000] [--randomize-registers]
```

#### `tools/check_light_cases.py`
Batch differential validator over a `sweep_vmcorpus.py` `report.json`: compiles both `checked-ssa.ll` and `return-clean.ll` for `return_candidate` exports into standalone DLLs and validates both DLLs plus sampled pure-Python DAG runs over dense boundary grids and random `(rcx, rdx)` pairs.

```text
python tools/check_light_cases.py <report.json> <output-dir> --clang <clang>
  [--llc <llc>] [--opt <opt>] [--builtins <lib>] [--random 10000]
  [--only <case> ...] [--dag-samples 512] [--randomize-initial-memory]
```

---

### 2. Formal Equivalence, Loop Induction & ABI Memory Proofs

#### `tools/prove_block_program.py` *(+ `tools/proof_normalize.py`)*
Proves bounded recovery contracts (`contracts == true`) and bidirectional return-value refinement (`bitwright tv` forward and reverse) between source-compiled reference IR, unsliced lowered block semantics, and optional cleaned IR (`--recovered-ir`). `proof_normalize.py` provides trap-discharge contracts, algebraically certified magic-multiplier reciprocal normalization (`udiv`), and surjective Euclidean `x = q*d + r` domain reparameterization (`--quotient-divisor`).

```text
python tools/prove_block_program.py <prefix> <reference.ll> <output-dir>
  --llvm-bin <llvm-bin-dir> --bitwright <bitwright-exe> --max-steps <1..1024>
  [--unroll-count 64] [--recovered-ir <return-clean.ll>]
  [--exclude-unused-volatile-read <GLOBAL>] [--quotient-divisor <d>]
  [--conflicts 100000] [--timeout-seconds 120] [--source-file <path> ...]
```
Emits `<output-dir>/report.json` (`taroo.whole_function_proof.v1`).

#### `tools/prove_loop_steps.py` & `tools/complete_loop_proof.py`
When monolithic loop unrolling in `clean-ir-equivalence` times out on an obfuscated/recovered loop:
- `prove_loop_steps.py` proves compositional per-iteration `i192` transition equivalence and strictly increasing bounded counter progress (`0 .. count-1`) across all `2^64` accumulator states (`taroo.loop_induction.v1`).
- `complete_loop_proof.py` hash-verifies a prior `prove_block_program.py` `report.json` (`recovery-contracts-and-bound` + `source-return-equivalence`), runs `prove_loop_steps.py` on the extracted loops, and composes end-to-end equivalence by transitivity (`taroo.composed_whole_function_proof.v1`).

```text
python tools/prove_loop_steps.py <source.ll> <target.ll> <out-dir> --llvm-bin <dir> --bitwright <exe> --count <1..1024>

python tools/complete_loop_proof.py <checked-report.json> <return-clean.ll> <out-dir>
  --llvm-bin <dir> --bitwright <exe> --count <1..1024> [--exclude-unused-volatile-read <GLOBAL>]
```

#### `tools/audit_memory_effects.py`
Fail-closed auditor over a `--memory-semantics` export that classifies every native memory access against mapped image sections (`.rdata`, `.data`, ...) vs. `outside-image` without assuming unmapped addresses are private stack (`taroo.memory_inventory.v1`).

```text
python tools/audit_memory_effects.py <prefix> <inventory.json>
```

#### `tools/prove_abi_memory.py` *(+ `tools/abi_memory.py`)*
Upgrades a completed return/termination proof to a full **Windows x64 ABI + observable-memory proof** (`taroo.abi_memory_proof.v1`):
1. Replays the function with `taroo-vm-memory <image> <saved> <mem-prefix> <barrier-va>` so the global barrier slot is symbolic caller-visible memory.
2. Cryptographically binds `<image>` and `<pdb>` via PE/PDB RSDS GUID+Age (`llvm-pdbutil`) and verifies the native barrier instruction via `llvm-objdump`.
3. Runs `abi_memory.observe()` to assert every native memory access stays inside `[private_stack_low, rsp)`, Win64 home space `[rsp+8, rsp+40)`, read-only return slot `[rsp, rsp+8)`, immutable image sections, or the single 8-byte volatile barrier read (executed **once** per returning path, zero public writes), while adding terminal equality guards for all Win64 callee-saved GPRs, `xmm6..15`, `fpcw`, `mxcsr` control bits, `rsp+8`, `df == 0`, `rf == 0`, and segment/system registers.
4. Proves the instrumented ABI contract and arbitrary-barrier return equivalence via `bitwright tv`, and emits final `<output-dir>/recovered.ll` with the restored `load atomic volatile i64, ptr @<barrier> acquire, align 8`.

```text
python tools/prove_abi_memory.py <vm-memory-prefix> <prior-report.json> <return-clean.ll> <output-dir>
  --image <protected.dll> --pdb <protected.pdb> --private-stack-low <0xHEX>
  --llvm-bin <llvm-bin-dir> --bitwright <bitwright-exe>
  [--timeout-seconds 180] [--conflicts 100000]
```

---

### 3. Whole-Corpus Sweeping & HTML Reporting

#### `tools/sweep_vmcorpus.py`
Runs a parallel, cold-process census across active exports of a protected PE32+ corpus DLL (never loading or executing the DLL), enforcing independent per-case wall-clock and Windows kernel+user CPU time limits (`GetProcessTimes`) so timeouts are recorded as censored measurements rather than unsupported semantics. Atomically updates `<output>/report.json` (`taroo.vmcorpus_sweep.v1`) and `<output>/cases.csv` as cases finish.

```text
python tools/sweep_vmcorpus.py <image.dll> <registry-header> <output-dir>
  --bin <taroo-tools-dir> --llvm-bin <llvm-bin-dir>
  [--jobs 3] [--wall-seconds 300] [--cpu-seconds 120] [--postprocess-seconds 60]
  [--max-evals 30000] [--max-states 16384] [--max-paths 64] [--max-read-addresses 16]
  [--finite-word-values 16] [--entry-rsp 0x7ffe0008] [--max-pointer-contexts 0]
  [--partition-image-rvas] [--split-indexed-forks] [--shared-expressions]
  [--external-calls] [--thread-environment] [--only <case> ...] [--vmcfg-arg <arg> ...]
  [--load-handler-cache <dir>] [--save-handler-cache <dir>]
  [--profile-states] [--profile-handler-allocations] [--profile-join-allocations]
  [--failure-diagnostics] [--watch-join-address <0xHEX>] [--watch-join-bytes 8]
```

#### `tools/report_vmcorpus.py`
Builds a standalone, searchable dark-mode HTML dashboard (`<output>/index.html`), `<output>/summary.json` (`taroo.vmcorpus_coverage_summary.v1`), `<output>/raw-results.json`, and `<output>/cases.csv` from a running or completed `sweep_vmcorpus.py` `report.json` (using Windows shared-read handles so `--watch` can live-refresh every 5 seconds during a sweep).

```text
python tools/report_vmcorpus.py <sweep-dir/report.json> <dashboard-dir> [--proof-index <proofs.json>] [--watch]
```

---

## Exported JSON & Artifact Schemas

| Schema Identifier | Producer | File / Description |
| --- | --- | --- |
| `taroo.bitvector.v1` / `taroo.bitvector.ref.v1` | `taroo::devirt` | Self-contained bit-vector/FP DAG JSON or compact row-table index reference. |
| `taroo.guest_cfg.v1` | `taroo-vmcfg` | `<prefix>.cfg.json` — Recovered guest instructions, basic blocks, unresolved frontiers, and optional diagnostics (`taroo.guest_failure.v1`, `taroo.guest_join.v1`, `taroo.join_allocations.v1`, `taroo.handler_allocations.v1`). |
| `taroo.block_program.v1` | `taroo-vmcfg` / `taroo-vm-memory` | `<prefix>.blocks.meta.json` — Entry `rsp`, `state_base`, register map, image digest, and optional `symbolic_memory`. |
| `taroo.block_semantics.v1` / `v2` | `taroo-vmcfg` / `taroo-vm-memory` | `<prefix>.blocks.jsonl` — Per-block `entry_constants` and `BlockOutcome` guards, byte writes, and ordered memory accesses (`v2` adds row-local `expression_table`). |
| `taroo.recovery_timing.v1` | `taroo-vmcfg` | `<prefix>.timing.json` — Wall-clock breakdown across CFG and block-semantics stages. |
| `taroo.prepared_handlers.v1` | `taroo::devirt` | `manifest.json` + `<addr>.bc` — SHA-256-bound prepared native handler bitcode cache. |
| `taroo.exploration.v1` | `taroo vmeval --explore` | Bounded candidate path-tree export. |
| `taroo.vmeval.snapshot.v1` | `taroo vmeval --semantics-json` | Full linear walk register/memory expression snapshot. |
| `taroo.vmeval.frontier.v1` / `resume.v1` | `taroo vmeval` | SHA-256-bound interactive frontier state and controller resume command. |
| `taroo.predicate_proofs.v1` | `taroo-irclean` | `<output.ll>.proofs.json` — Universal equivalence certificates for synthesized predicates. |
| `taroo.lowered_program.v1` | `lower_block_semantics.py` | `<output.ll>.json` — Lowered IR interface, slice mode, preconditions, and outcome counts. |
| `taroo.memory_inventory.v1` | `audit_memory_effects.py` | Section-classified audit of ordered native memory accesses. |
| `taroo.whole_function_proof.v1` | `prove_block_program.py` | Bounded contract + bidirectional return equivalence proof certificate. |
| `taroo.loop_induction.v1` | `prove_loop_steps.py` | Inductive single-iteration equivalence and bounded termination certificate. |
| `taroo.composed_whole_function_proof.v1` | `complete_loop_proof.py` | Composed checked-DAG + inductive loop equivalence certificate. |
| `taroo.abi_memory_proof.v1` | `prove_abi_memory.py` | Full Windows x64 ABI preservation + observable-memory proof certificate. |
| `taroo.vmcorpus_sweep.v1` / `coverage_summary.v1` | `sweep_vmcorpus.py` / `report_vmcorpus.py` | Whole-corpus census snapshot and aggregated coverage/percentile summary. |
