#pragma once
#include "taroo/devirt/eval.hpp"
namespace llvm { class BasicBlock; }
namespace taroo::devirt::detail {
// Internal cache path. The caller has checked that native fragment boundaries
// are independent and that the synthetic entry contains only its branch.
Result<EvalResult> evaluate_native_entry(const llvm::Function &, const lift::StateLayout &,
    ByteStore &, const EvalOptions &, const llvm::BasicBlock *);
}
