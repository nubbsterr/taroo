#include "taroo/sem/registers.hpp"

#include <format>

namespace taroo::sem {

arch::RegKey key_of(const Register &reg) noexcept {
    return {reg.bank(), static_cast<arch::RegRole>(reg.role()), reg.cid()};
}

Result<arch::Slice> resolve(const arch::RegisterFile &file, const Register &reg) {
    return file.resolve(key_of(reg), reg.offset(), reg.bits());
}

std::vector<RegisterIssue> check_registers(const arch::RegisterFile &file,
                                           const FragmentRef &fragment) {
    std::vector<RegisterIssue> issues;
    auto report = [&](const Register &reg, std::string message) {
        issues.push_back({std::string(reg.name()), key_of(reg), reg.offset(), reg.bits(),
                          std::move(message)});
    };

    for (Node node : fragment.nodes()) {
        switch (node.kind()) {
        case NodeKind::ReadReg:
        case NodeKind::WriteReg:
        case NodeKind::WriteRegCond: {
            Register reg = node.reg();
            if (file.is_zero_register(key_of(reg))) break;
            if (auto slice = resolve(file, reg); !slice) report(reg, slice.error().message);
            break;
        }
        case NodeKind::IndexedRegisterRead:
        case NodeKind::IndexedRegisterWrite: {
            // reg = bank base, lane = element count.
            Register reg = node.reg();
            arch::RegKey key = key_of(reg);
            for (std::uint32_t i = 0; i < node.lane(); ++i) {
                arch::RegKey element{key.bank, key.role, key.cid + i};
                auto slice = file.resolve(element, reg.offset(), reg.bits());
                if (!slice) {
                    report(reg, std::format("indexed element {}: {}", i, slice.error().message));
                    break;
                }
            }
            break;
        }
        default: break;
        }
    }
    return issues;
}

void RegisterSweep::add(const FragmentRef &fragment) {
    ++fragments_;
    if (touched_.empty()) touched_.assign(file_->registers().size(), false);
    for (Node node : fragment.nodes()) {
        if (node.kind() != NodeKind::ReadReg && node.kind() != NodeKind::WriteReg &&
            node.kind() != NodeKind::WriteRegCond) continue;
        ++accesses_;
        if (auto slice = resolve(*file_, node.reg())) touched_[slice->reg] = true;
    }
    for (const RegisterIssue &issue : check_registers(*file_, fragment)) {
        Entry &entry = issues_[issue.register_name + ": " + issue.message];
        if (entry.count++ == 0)
            entry.example = std::format("0x{:x}: {}", fragment.address().value_or(0),
                                        fragment.disassembly());
    }
}

} // namespace taroo::sem
