#include "taroo/sem/dump.hpp"

#include <format>
#include <iterator>

namespace taroo::sem {
namespace {

std::string_view role_suffix(RegisterRole role) {
    switch (role) {
    case RegisterRole::Flag: return ",flag";
    case RegisterRole::System: return ",sys";
    case RegisterRole::ProgramCounter: return ",pc";
    default: return "";
    }
}

void append_register(std::string &out, const Register &reg) {
    std::format_to(std::back_inserter(out), "{}{{cid={},off={},bits={}{}}}", reg.name(),
                   reg.cid(), reg.offset(), reg.bits(), role_suffix(reg.role()));
}

void append_node(std::string &out, const FragmentRef &fragment, const Node &node, std::size_t index) {
    auto it = std::back_inserter(out);
    out += "    ";
    bool first = true;
    for (ValueId value : node.outputs()) {
        std::format_to(it, "{}v{}:i{}", first ? "" : ", ", value, fragment.bits_of(value));
        first = false;
    }
    if (!first) out += " = ";

    std::string_view op = node.op_name();
    std::format_to(it, "{}", archsem::to_string(node.kind()));
    if (!op.empty()) std::format_to(it, ".{}", op);
    if (node.bits() != 0) std::format_to(it, " i{}", node.bits());

    switch (node.kind()) {
    case NodeKind::Const: std::format_to(it, " 0x{:x}", node.constant()); break;
    case NodeKind::WideConst: {
        out += " 0x";
        auto limbs = node.limbs();
        for (std::size_t i = limbs.size(); i-- > 0;) {
            if (i + 1 == limbs.size())
                std::format_to(it, "{:x}", limbs[i]);
            else
                std::format_to(it, "{:016x}", limbs[i]);
        }
        break;
    }
    case NodeKind::ReadReg:
    case NodeKind::WriteReg:
    case NodeKind::WriteRegCond:
        out += ' ';
        append_register(out, node.reg());
        break;
    default: break;
    }

    for (std::size_t i = 0; i < node.inputs().size(); ++i)
        std::format_to(it, "{}v{}", i == 0 ? " " : ", ", node.inputs()[i]);

    if (node.is_memory())
        std::format_to(it, "  [mem data={} addr={}]", node.memory().data_bits(),
                       node.memory().address_bits());
    out += '\n';
    if (node.kind() != NodeKind::Intrinsic) return;
    auto info = fragment.intrinsic(index);
    if (!info) return;
    std::format_to(it, "      intrinsic {} v{} reason={} memory={} faults={} control={}{}\n",
                   info->name(), info->revision(), static_cast<unsigned>(info->reason()),
                   static_cast<unsigned>(info->memory()), static_cast<unsigned>(info->faults()),
                   static_cast<unsigned>(info->control()), info->is_volatile() ? " volatile" : "");
    for (archsem::IntrinsicRegisterEffect effect : info->registers()) {
        std::string_view kind = "other";
        switch (effect.effect()) {
        case archsem::OpaqueEffect::Read: kind = "read"; break;
        case archsem::OpaqueEffect::Write: kind = "write"; break;
        case archsem::OpaqueEffect::Clobber: kind = "clobber"; break;
        case archsem::OpaqueEffect::Undefined: kind = "undefined"; break;
        case archsem::OpaqueEffect::Preserved: kind = "preserved"; break;
        default: break;
        }
        std::format_to(it, "        {} target={} {}\n", kind, static_cast<unsigned>(effect.target()),
                       effect.reg().name());
    }
}

} // namespace

std::string dump(const FragmentRef &fragment) {
    std::string out;
    auto it = std::back_inserter(out);

    if (auto address = fragment.address())
        std::format_to(it, "0x{:x}", *address);
    else
        out += "<no address>";
    std::format_to(it, "  {}   [{}, len={}]\n", fragment.disassembly(), fragment.semantic_row(),
                   fragment.length());

    std::size_t index = 0;
    for (Node node : fragment.nodes()) append_node(out, fragment, node, index++);

    Control control = fragment.control();
    std::format_to(it, "  control: {}", archsem::to_string(control.kind()));
    if (auto condition = control.condition()) std::format_to(it, " if v{}", *condition);
    for (archsem::Successor successor : control.successors()) {
        if (auto address = successor.address())
            std::format_to(it, " -> 0x{:x}", *address);
        else if (auto value = successor.target_value())
            std::format_to(it, " -> [v{}]", *value);
        else
            std::format_to(it, " -> ({})", successor.detail());
    }
    out += '\n';
    return out;
}

} // namespace taroo::sem
