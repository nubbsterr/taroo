// Replay native handlers under saved block-entry constraints to enrich an
// existing CFG with ordered memory effects. No source expressions are used.
#include "taroo/devirt/block_semantics.hpp"
#include "taroo/devirt/guest_cfg.hpp"
#include "taroo/devirt/lift.hpp"
#include "taroo/image/loader.hpp"
#include <llvm/IR/LLVMContext.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Support/SHA256.h>
#include <llvm/ADT/StringExtras.h>
#include <filesystem>
#include <fstream>
#include <format>
#include <iostream>
#include <map>
#include <set>
#include <stdexcept>

namespace {
std::string read_file(const std::string &path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot read " + path);
    return {std::istreambuf_iterator<char>(input), {}};
}
llvm::json::Object fingerprint(const std::string &path) {
    const auto bytes = read_file(path);
    llvm::SHA256 hash;
    hash.update(llvm::StringRef(bytes));
    return llvm::json::Object{{"path", std::filesystem::absolute(path).make_preferred().string()},
            {"sha256", llvm::toHex(hash.final(), true)}};
}
llvm::json::Value parse(const std::string &text) {
    auto value = llvm::json::parse(text);
    if (!value) throw std::runtime_error(llvm::toString(value.takeError()));
    return std::move(*value);
}
std::uint64_t hex(const llvm::json::Object &object, llvm::StringRef key) {
    auto value = object.getString(key);
    if (!value) throw std::runtime_error("missing address " + key.str());
    return std::stoull(value->str(), nullptr, 0);
}
std::string json(const llvm::json::Value &value) {
    std::string text;
    llvm::raw_string_ostream out(text);
    out << value;
    return text;
}
}

int main(int argc, char **argv) try {
    if (argc < 4 || argc > 5) {
        std::cerr << "usage: taroo-vm-memory <image> <saved-prefix> <output-prefix> [symbolic-read-address-8bytes]\n";
        return 1;
    }
    const std::string saved(argv[2]), output(argv[3]);
    if (saved == output) throw std::runtime_error("use a separate output prefix");
    auto image = taroo::image::load_file(argv[1]);
    if (!image) throw std::runtime_error(image.error().message);
    auto lifter = taroo::sem::Lifter::create(image->arch());
    if (!lifter) throw std::runtime_error(lifter.error().message);
    llvm::LLVMContext context;
    const auto &registers = taroo::arch::RegisterFile::get(image->arch());
    taroo::lift::StateLayout layout(context, registers);
    taroo::devirt::GuestRecoveryOptions recovery;
    taroo::devirt::NativeHandlerCache cache(*lifter, *image, recovery.region, recovery.max_cached_handlers);
    auto cfg = parse(read_file(saved + ".cfg.json"));
    auto metadata = parse(read_file(saved + ".blocks.meta.json"));
    auto *graph = cfg.getAsObject();
    if (!graph || !graph->getBoolean("exploration_complete").value_or(false)) throw std::runtime_error("incomplete saved CFG");
    auto *blocks = graph->getArray("blocks"), *instructions = graph->getArray("instructions");
    if (!blocks || !instructions) throw std::runtime_error("invalid saved CFG");
    std::map<std::size_t, std::vector<std::uint64_t>> handlers;
    for (const auto &value : *blocks) {
        const auto &block = *value.getAsObject();
        auto &chain = handlers[static_cast<std::size_t>(*block.getInteger("id"))];
        for (const auto &id : *block.getArray("instructions"))
            chain.push_back(hex(*(*instructions)[static_cast<std::size_t>(*id.getAsInteger())].getAsObject(), "handler"));
    }
    auto &meta = *metadata.getAsObject();
    meta["ordered_memory_accesses"] = true;
    meta["state_base"] = std::format("{:#x}", recovery.eval.state_base);
    meta["state_bytes"] = layout.size();
    meta["recovery"] = "native handler replay under saved block constraints; constraints remain proof obligations";
    meta["saved_prefix"] = saved;
    meta["image_path"] = argv[1];
    meta["image_fingerprint"] = fingerprint(argv[1]);
    meta["recovery_tool"] = fingerprint(argv[0]);
    meta["memory_trace_model"] = "ordered native memory; unmodeled fences, atomics, calls and direct non-state memory reject completeness";
    llvm::json::Array saved_exports;
    for (const auto *suffix : {".cfg.json", ".blocks.meta.json", ".blocks.jsonl"})
        saved_exports.push_back(fingerprint(saved + suffix));
    meta["saved_exports"] = std::move(saved_exports);
    llvm::json::Array segments, storage;
    for (const auto &segment : image->segments()) segments.push_back(llvm::json::Object{
        {"name", segment.name}, {"address", std::format("{:#x}", segment.address)},
        {"bytes", segment.size}, {"permissions", taroo::image::perm_string(segment.perms)}});
    for (std::uint32_t reg = 0; reg < registers.registers().size(); ++reg) storage.push_back(llvm::json::Object{
        {"name", registers.at(reg).name}, {"address", std::format("{:#x}", recovery.eval.state_base + layout.offset_of(reg))},
        {"bytes", layout.store_size_of(reg)}});
    meta["image_segments"] = std::move(segments);
    meta["register_storage"] = std::move(storage);
    std::optional<std::uint64_t> symbolic;
    if (argc == 5) {
        symbolic = std::stoull(argv[4], nullptr, 0);
        if (!image->is_mapped(*symbolic) || !image->is_mapped(*symbolic + 7)) throw std::runtime_error("symbolic read must be mapped");
        meta["symbolic_memory"] = llvm::json::Array{llvm::json::Object{{"address", std::format("{:#x}", *symbolic)}, {"bytes", 8}}};
    }
    std::ofstream output_blocks(output + ".blocks.jsonl");
    if (!output_blocks) throw std::runtime_error("cannot open output");
    std::ifstream input(saved + ".blocks.jsonl");
    std::string line;
    std::size_t variants = 0;
    while (std::getline(input, line)) {
        auto record = parse(line);
        auto &row = *record.getAsObject();
        const auto block = static_cast<std::size_t>(*row.getInteger("block"));
        const auto &old = *row.getObject("semantics");
        if (!old.getBoolean("complete").value_or(false)) throw std::runtime_error("incomplete saved block");
        const auto schema = old.getString("schema");
        const bool shared_expressions = schema && *schema == "taroo.block_semantics.v2";
        if (!schema || (!shared_expressions && *schema != "taroo.block_semantics.v1"))
            throw std::runtime_error("unsupported saved block schema");
        const auto *expression_table = old.getArray("expression_table");
        if (shared_expressions && !expression_table) throw std::runtime_error("missing expression table");
        auto resolve_expression = [&](const llvm::json::Value &value, bool require_exact = true) -> const llvm::json::Object & {
            const auto *expr = value.getAsObject();
            if (!expr) throw std::runtime_error("missing saved expression");
            if (shared_expressions) {
                const auto ref_schema = expr->getString("schema");
                const auto *raw_index = expr->get("index");
                const auto index = raw_index ? raw_index->getAsUINT64() : std::nullopt;
                if (expr->size() != 2 || !ref_schema || *ref_schema != "taroo.bitvector.ref.v1" || !index ||
                    *index >= expression_table->size())
                    throw std::runtime_error("invalid saved expression reference");
                expr = (*expression_table)[static_cast<std::size_t>(*index)].getAsObject();
            }
            if (!expr || expr->getString("schema") != "taroo.bitvector.v1" ||
                (require_exact && !expr->getBoolean("exact").value_or(false)) || !expr->getArray("nodes") || !expr->getArray("inputs"))
                throw std::runtime_error("invalid saved expression graph");
            return *expr;
        };
        taroo::devirt::ByteStore state(&*image);
        std::set<std::uint64_t> constants;
        for (const auto &[address, value] : *old.getObject("entry_constants")) {
            const auto at = std::stoull(address.str(), nullptr, 0);
            state.write(at, 1, static_cast<std::uint64_t>(*value.getAsInteger()));
            constants.insert(at);
        }
        // Intersect facts across every use of a byte. Never union constraints
        // from alternative paths, which could silently narrow the input domain.
        std::map<std::uint64_t, std::pair<unsigned, unsigned>> facts;
        auto expression = [&](const llvm::json::Object &expr) {
            std::map<std::int64_t, unsigned> widths;
            for (const auto &n : *expr.getArray("nodes")) widths[*n.getAsObject()->getInteger("id")] = static_cast<unsigned>(*n.getAsObject()->getInteger("width"));
            for (const auto &v : *expr.getArray("inputs")) {
                const auto &item = *v.getAsObject();
                const auto at = hex(item, "address"), zero = hex(item, "known_zero"), one = hex(item, "known_one");
                const auto width = widths.at(*item.getInteger("id"));
                if (width > 64) throw std::runtime_error("wide saved input unsupported");
                for (unsigned i = 0; i < (width + 7) / 8; ++i) {
                    auto mask = std::pair<unsigned,unsigned>{static_cast<unsigned>((zero >> (8*i)) & 255), static_cast<unsigned>((one >> (8*i)) & 255)};
                    auto [it, inserted] = facts.emplace(at + i, mask);
                    if (!inserted) { it->second.first &= mask.first; it->second.second &= mask.second; }
                }
            }
        };
        for (const auto &v : *old.getArray("outcomes")) {
            const auto &outcome = *v.getAsObject();
            if (shared_expressions) if (const auto *accesses = outcome.getArray("memory_accesses")) {
                const bool complete_trace = outcome.getBoolean("memory_trace_complete").value_or(false);
                for (const auto &access : *accesses) {
                    const auto *event = access.getAsObject();
                    const auto *saved_value = event ? event->get("value") : nullptr;
                    if (!saved_value) throw std::runtime_error("missing saved memory event expression");
                    if (!complete_trace && saved_value->kind() == llvm::json::Value::Null) continue;
                    resolve_expression(*saved_value, complete_trace);
                }
            }
            for (const auto &guard : *outcome.getArray("guards")) expression(resolve_expression(guard));
            for (const auto &effect : *outcome.getArray("effects")) {
                const auto *saved_value = effect.getAsObject()->get("value");
                if (!saved_value) throw std::runtime_error("missing saved effect value");
                expression(resolve_expression(*saved_value));
            }
        }
        for (auto [at, mask] : facts) if (!constants.contains(at)) {
            llvm::KnownBits bits(8);
            bits.Zero = llvm::APInt(8, mask.first); bits.One = llvm::APInt(8, mask.second);
            state.write_bits(at, bits, "saved block input");
        }
        if (symbolic) state.forget(*symbolic, 8, "arbitrary caller-visible memory");
        taroo::devirt::BlockSemanticOptions options;
        options.capture_memory_effects = true;
        auto recovered = taroo::devirt::recover_block_semantics(
            [&](auto at, auto &memory, const auto &eval) { return cache.evaluate(at, memory, eval); }, *image, handlers.at(block), state, options);
        if (!recovered) throw std::runtime_error(recovered.error().message);
        if (!recovered->complete) throw std::runtime_error(std::format("incomplete replay of block {}", block));
        for (auto &outcome : recovered->outcomes) {
            if (!outcome.memory_trace_complete) throw std::runtime_error(std::format("incomplete memory trace of block {}", block));
            if (outcome.stop == taroo::devirt::EvalStop::Returned) continue;
            std::set<std::size_t> targets;
            for (const auto &v : *old.getArray("outcomes")) {
                const auto &candidate = *v.getAsObject();
                if (!candidate.getString("next") || hex(candidate, "next") != outcome.next) continue;
                if (candidate.getString("bytecode") && (!outcome.dispatch || hex(candidate, "bytecode") != outcome.dispatch->bytecode)) continue;
                if (auto target = candidate.getInteger("target_block")) targets.insert(static_cast<std::size_t>(*target));
            }
            if (targets.size() != 1) throw std::runtime_error("replayed transfer has no unique saved CFG target");
            outcome.target_block = *targets.begin();
        }
        row["semantics"] = parse(taroo::devirt::block_semantics_json(*recovered, shared_expressions));
        output_blocks << json(record) << '\n'; output_blocks.flush();
        if (!output_blocks) throw std::runtime_error("block output write failed");
        std::cout << "block " << block << ": " << recovered->outcomes.size() << " ordered memory traces\n" << std::flush;
        ++variants;
    }
    if (!variants || !input.eof()) throw std::runtime_error("invalid/empty block input");
    for (const auto &[suffix, contents] : std::vector<std::pair<std::string, std::string>>{
             {".cfg.json", json(cfg)}, {".blocks.meta.json", json(metadata)}}) {
        std::ofstream file(output + suffix);
        file << contents;
        file.close();
        if (!file) throw std::runtime_error("output write failed: " + output + suffix);
    }
    std::cout << variants << " block variants replayed from native handlers\n";
    return 0;
} catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
