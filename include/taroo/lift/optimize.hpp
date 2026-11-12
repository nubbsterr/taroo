#pragma once

#include <cstddef>

namespace llvm {
class Function;
class Module;
} // namespace llvm

namespace taroo::lift {

enum class OptLevel { O1, O2, O3 };

// Runs LLVM's default per-module pipeline at `level` over lifted code.
void optimize(llvm::Module &module, OptLevel level = OptLevel::O2);

struct IrStats {
    std::size_t instructions = 0;
    std::size_t blocks = 0;
    std::size_t loads = 0;
    std::size_t stores = 0;
    std::size_t calls = 0;
};

IrStats ir_stats(const llvm::Function &function);

} // namespace taroo::lift
