#include "taroo/analysis/mba.hpp"

#include <llvm/ADT/SmallVector.h>
#include <llvm/IR/CFG.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>

namespace taroo::analysis {
namespace {
bool pair(const llvm::BinaryOperator *op, unsigned opcode, llvm::Value *a, llvm::Value *b) {
    return op != nullptr && op->getOpcode() == opcode &&
        ((op->getOperand(0) == a && op->getOperand(1) == b) ||
         (op->getOperand(0) == b && op->getOperand(1) == a));
}

bool fold(llvm::BasicBlock &block) {
    // Two phis, xor/and, shift, compare, branch; no memory, flags or escaped
    // carry state. The only exposed result is the final xor value.
    if (block.size() != 7) return false;
    auto *branch = llvm::dyn_cast<llvm::BranchInst>(block.getTerminator());
    if (branch == nullptr || !branch->isConditional() || branch->getSuccessor(1) != &block ||
        branch->getSuccessor(0) == &block) return false;
    auto *compare = llvm::dyn_cast<llvm::ICmpInst>(branch->getCondition());
    if (compare == nullptr || compare->getPredicate() != llvm::CmpInst::ICMP_EQ) return false;
    llvm::Value *next_carry = nullptr;
    if (auto *zero = llvm::dyn_cast<llvm::ConstantInt>(compare->getOperand(1)); zero && zero->isZero())
        next_carry = compare->getOperand(0);
    else if (auto *zero = llvm::dyn_cast<llvm::ConstantInt>(compare->getOperand(0)); zero && zero->isZero())
        next_carry = compare->getOperand(1);
    auto *shift = llvm::dyn_cast_or_null<llvm::BinaryOperator>(next_carry);
    if (shift == nullptr || shift->getOpcode() != llvm::Instruction::Shl ||
        !shift->getType()->isIntegerTy(64) || shift->hasNoUnsignedWrap() || shift->hasNoSignedWrap()) return false;
    auto *one = llvm::dyn_cast<llvm::ConstantInt>(shift->getOperand(1));
    if (one == nullptr || !one->isOne()) return false;
    auto *both = llvm::dyn_cast<llvm::BinaryOperator>(shift->getOperand(0));
    if (both == nullptr || both->getOpcode() != llvm::Instruction::And) return false;
    auto *first = llvm::dyn_cast<llvm::PHINode>(&block.front());
    auto *second = first ? llvm::dyn_cast<llvm::PHINode>(first->getNextNode()) : nullptr;
    if (first == nullptr || second == nullptr || !first->getType()->isIntegerTy(64) ||
        second->getType() != first->getType() || first->getNumIncomingValues() != 2 ||
        second->getNumIncomingValues() != 2 || !pair(both, llvm::Instruction::And, first, second)) return false;
    llvm::PHINode *carry = nullptr, *value = nullptr;
    for (auto *phi : {first, second}) {
        const int back = phi->getBasicBlockIndex(&block);
        if (back >= 0 && phi->getIncomingValue(back) == shift) carry = phi;
    }
    if (carry == nullptr) return false;
    value = carry == first ? second : first;
    const int value_back = value->getBasicBlockIndex(&block), carry_back = carry->getBasicBlockIndex(&block);
    if (value_back < 0 || carry_back < 0) return false;
    auto *next_value = llvm::dyn_cast<llvm::BinaryOperator>(value->getIncomingValue(value_back));
    if (!pair(next_value, llvm::Instruction::Xor, first, second)) return false;
    auto *predecessor = carry->getIncomingBlock(1 - carry_back);
    if (predecessor == &block || value->getIncomingBlock(1 - value_back) != predecessor) return false;
    llvm::SmallVector<llvm::BasicBlock *, 2> predecessors(llvm::predecessors(&block));
    if (predecessors.size() != 2 ||
        !((predecessors[0] == &block && predecessors[1] == predecessor) ||
          (predecessors[1] == &block && predecessors[0] == predecessor))) return false;
    auto *initial_value = value->getIncomingValue(1 - value_back);
    auto *initial_carry = carry->getIncomingValue(1 - carry_back);
    for (auto *input : {initial_value, initial_carry})
        if (auto *inst = llvm::dyn_cast<llvm::Instruction>(input); inst && inst->getParent() == &block) return false;
    for (auto &inst : block) {
        if (&inst != first && &inst != second && &inst != next_value && &inst != both &&
            &inst != shift && &inst != compare && &inst != branch) return false;
        if (&inst == next_value || &inst == branch) continue;
        for (auto *user : inst.users()) {
            auto *use = llvm::dyn_cast<llvm::Instruction>(user);
            if (use == nullptr || use->getParent() != &block) return false;
        }
    }
    auto *exit = branch->getSuccessor(0);
    llvm::SmallVector<llvm::Instruction *, 7> old;
    for (auto &inst : block) old.push_back(&inst);
    llvm::IRBuilder<> builder(branch);
    auto *sum = builder.CreateAdd(initial_value, initial_carry, "carry.sum");
    next_value->replaceAllUsesWith(sum);
    builder.CreateBr(exit);
    // x+carry is invariant modulo2^64; each iteration zeros one additional
    // low carry bit. Thus termination takes at most64 iterations for all
    // operands, and the escaping xor equals the initial modular sum.
    for (auto *inst : old) inst->dropAllReferences();
    for (auto *inst : old) inst->eraseFromParent();
    return true;
}
} // namespace

std::size_t simplify_carry_loops(llvm::Function &function) {
    std::size_t changed = 0;
    for (auto &block : function) changed += fold(block);
    return changed;
}
} // namespace taroo::analysis
