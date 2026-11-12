#pragma once

// Stack-pointer values relative to a lifted function's entry, over its
// optimized IR: an SCCP-style lattice (Top / Const / Bottom) computed by a
// forward dataflow in which stores to the SP field set it, calls to guest
// code return with it plus the callee's return adjustment (x86-64 `ret`
// pops the return address), and loads of the SP field read it. Frame
// pointer registers (callee-saved: rbp, x29) are tracked the same way and
// survive calls, so frame-pointer-relative accesses resolve too.

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace llvm {
class BasicBlock;
class CallInst;
class DataLayout;
class Function;
class Instruction;
class LoadInst;
class PHINode;
class Value;
} // namespace llvm

namespace taroo::analysis {

// Top: no information yet. Const: entry SP + value. NotSp: does not derive
// from the stack pointer. Bottom: may derive from it at an unknown offset.
struct SpValue {
    enum Kind { Top, Const, NotSp, Bottom } kind = Top;
    std::int64_t value = 0;

    static SpValue constant(std::int64_t v) { return {Const, v}; }
    static SpValue bottom() { return {Bottom, 0}; }
    static SpValue not_sp() { return {NotSp, 0}; }
    SpValue meet(const SpValue &o) const;
    SpValue plus(std::int64_t c) const { return kind == Const ? constant(value + c) : *this; }
    bool is_const() const { return kind == Const; }
    friend bool operator==(const SpValue &, const SpValue &) = default;
};

class StackPointerAnalysis {
public:
    // `entry`: the function's guest entry (return-site markers of inlined
    // callees are ignored); `sp_field`: byte offset of the SP in the State.
    StackPointerAnalysis(const llvm::Function &fn, std::uint64_t entry, std::uint64_t sp_field,
                         std::int64_t callee_return_adjust,
                         std::vector<std::uint64_t> frame_fields = {});

    // Is `value` the entry stack pointer plus a constant?
    SpValue offset(const llvm::Value *value) const;

    // Whether `pointer` addresses a State field at byte `field`.
    bool is_state_field(const llvm::Value *pointer, std::uint64_t field) const;
    bool is_sp_field(const llvm::Value *pointer) const { return is_state_field(pointer, sp_field_); }
    // 0 for the SP field, i + 1 for frame_fields[i].
    std::optional<std::size_t> tracked_field(const llvm::Value *pointer) const;
    // Whether frame field i + 1 is ever set to an SP-derived value.
    bool frame_holds_sp(std::size_t field) const { return frame_holds_sp_.contains(field); }

    // Meet of the SP at this function's own guest returns.
    SpValue at_returns() const;
    // The SP value at each guest call (before the call).
    const std::map<const llvm::CallInst *, SpValue> &at_calls() const { return calls_; }

    static bool is_guest_call(const llvm::Instruction &inst);

    // Whether `callee` never changes the State field at byte `field`
    // (stores back only its entry value; guest callees preserve it too), as
    // a stack probe (`mov eax, N; call __chkstk; sub rsp, rax`) keeps rax.
    bool preserves(const llvm::Function *callee, std::uint64_t field, int depth = 0) const;

private:
    SpValue offset(const llvm::Value *value, int depth) const;
    void compute();
    // A constant `value` is known to hold: a ConstantInt, or a State field
    // loaded where a constant stored to it survived (see compute()).
    std::optional<std::int64_t> known_constant(const llvm::Value *value) const;

    const llvm::Function &fn_;
    const llvm::DataLayout &layout_;
    std::uint64_t entry_;
    std::uint64_t sp_field_;
    std::int64_t callee_adjust_;
    std::vector<std::uint64_t> frame_fields_;
    std::set<std::size_t> frame_holds_sp_;
    std::map<const llvm::LoadInst *, SpValue> loads_;
    std::map<const llvm::LoadInst *, std::int64_t> constant_loads_;
    mutable std::map<std::pair<const llvm::Function *, std::uint64_t>, bool> preserves_;
    std::map<const llvm::CallInst *, SpValue> returns_;
    std::map<const llvm::CallInst *, SpValue> calls_;
    mutable std::set<const llvm::PHINode *> phis_in_progress_;
    mutable std::map<const llvm::PHINode *, SpValue> phi_memo_;
};

} // namespace taroo::analysis
