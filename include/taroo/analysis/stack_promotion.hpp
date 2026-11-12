#pragma once

// Stack promotion: rewrites a lifted function's accesses to its own stack
// frame (guest memory below the entry stack pointer) into accesses to a
// local alloca, which SROA / mem2reg then turn into SSA values. Pushes and
// pops of saved registers and spills disappear; locals become values.
//
// Sound only when the frame does not escape. A function is promoted when
// every value derived from the stack pointer is used as a load/store address
// at a constant offset from the entry stack pointer, or written back to the
// SP. Nothing may be stored to memory, passed in another register, compared,
// or indexed. Kept in guest memory:
//   - everything at or above the entry SP (return address, incoming
//     arguments, home space);
//   - the outgoing-argument area above the lowest call-site SP (callees
//     read and write it through guest memory).

#include "taroo/analysis/signature.hpp"
#include "taroo/discover/program.hpp"

#include <cstddef>

namespace llvm {
class Module;
}

namespace taroo::analysis {

struct StackPromotionStats {
    std::size_t functions = 0; // lifted functions examined
    std::size_t promoted = 0;  // functions whose frame was (partly) promoted
    std::size_t accesses = 0;  // guest memory accesses rewritten
};

StackPromotionStats promote_stack(llvm::Module &module, const discover::Program &program,
                                  CallingConv cc);

} // namespace taroo::analysis
