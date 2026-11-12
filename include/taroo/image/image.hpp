#pragma once

// The in-memory model of a loaded binary: mapped segments, symbols, imports,
// exports, pointer relocations and function seeds. Deliberately free of LLVM
// types; the loaders (taroo/image/loader.hpp) populate it.

#include "taroo/core/arch.hpp"

#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace taroo::image {

enum class Format { Raw, PE, ELF, MachO };
std::string_view to_string(Format format) noexcept;

enum class Perm : std::uint8_t { None = 0, Read = 1, Write = 2, Execute = 4 };
constexpr Perm operator|(Perm a, Perm b) {
    return static_cast<Perm>(static_cast<std::uint8_t>(a) | static_cast<std::uint8_t>(b));
}
constexpr bool has(Perm set, Perm bit) {
    return (static_cast<std::uint8_t>(set) & static_cast<std::uint8_t>(bit)) != 0;
}
std::string perm_string(Perm perms); // "r-x"

// A mapped address range. The first `data.size()` bytes come from the file;
// the rest (up to `size`) read as zero.
struct Segment {
    std::string name;
    std::uint64_t address = 0;
    std::uint64_t size = 0;
    Perm perms = Perm::None;
    std::span<const std::uint8_t> data;

    std::uint64_t end() const { return address + size; }
    bool contains(std::uint64_t a) const { return a >= address && a - address < size; }
};

// A named section, for display and classification. Not used for mapping.
struct Section {
    std::string name;
    std::uint64_t address = 0;
    std::uint64_t size = 0;
    Perm perms = Perm::None;
};

enum class SymbolKind { Unknown, Function, Data };
enum class SymbolSource { SymbolTable, DynamicSymbol };

struct Symbol {
    std::string name;
    std::uint64_t address = 0;
    std::uint64_t size = 0; // 0 when unknown
    SymbolKind kind = SymbolKind::Unknown;
    SymbolSource source = SymbolSource::SymbolTable;
};

struct Import {
    std::string module; // DLL / dylib; empty for ELF (no direct binding)
    std::string name;   // empty when imported by ordinal only
    std::optional<std::uint16_t> ordinal;
    std::uint64_t slot = 0;           // IAT / GOT / lazy-pointer slot address
    std::optional<std::uint64_t> stub; // PLT / __stubs thunk, when known
    bool delay_loaded = false;
};

struct Export {
    std::string name; // empty when exported by ordinal only
    std::optional<std::uint32_t> ordinal;
    std::uint64_t address = 0; // 0 for forwarders
    std::string forwarder;     // "OTHER.dll.Func" for PE forwarders
};

// Why an address is believed to start a function. Bit flags.
enum class SeedSource : std::uint32_t {
    Entry = 1u << 0,
    Export = 1u << 1,
    Symbol = 1u << 2,
    ExceptionTable = 1u << 3, // PE .pdata
    UnwindTable = 1u << 4,    // .eh_frame FDEs
    TlsCallback = 1u << 5,
    InitArray = 1u << 6, // .init_array / .fini_array / DT_INIT / DT_FINI
    FunctionStarts = 1u << 7, // Mach-O LC_FUNCTION_STARTS
    ControlFlowGuard = 1u << 8, // PE GuardCFFunctionTable
    User = 1u << 31,
};
std::string seed_sources_string(std::uint32_t sources); // "entry|pdata"

struct FunctionSeed {
    std::uint64_t address = 0;
    std::optional<std::uint64_t> size;
    std::uint32_t sources = 0; // SeedSource bits
};

// An unwind-table entry that names a language-specific handler: a PE
// UNWIND_INFO with EHANDLER / UHANDLER, or an .eh_frame FDE with an LSDA.
// discover::exception_handlers interprets the handler data.
struct UnwindHandler {
    std::uint64_t begin = 0; // code range the entry covers
    std::uint64_t end = 0;
    std::uint64_t routine = 0; // PE handler routine / FDE personality; 0 when unknown
    std::uint64_t data = 0;    // PE language-specific handler data / LSDA
    bool exception = true;     // PE UNW_FLAG_EHANDLER (always set for an LSDA)
    bool termination = false;  // PE UNW_FLAG_UHANDLER
};

// An out-of-line piece of a function (PE chained unwind info: MSVC
// hot/cold splitting), attributed to the function it belongs to.
struct FunctionChunk {
    std::uint64_t begin = 0;
    std::uint64_t end = 0;
    std::uint64_t function = 0; // entry of the owning function
};

class BinaryImage {
public:
    Format format() const noexcept { return format_; }
    Arch arch() const noexcept { return arch_; }
    const std::string &name() const noexcept { return name_; }
    std::uint64_t image_base() const noexcept { return image_base_; }
    std::optional<std::uint64_t> entry_point() const noexcept { return entry_; }
    unsigned pointer_bytes() const noexcept { return 8; }

    // Sorted by address, non-overlapping.
    std::span<const Segment> segments() const noexcept { return segments_; }
    std::span<const Section> sections() const noexcept { return sections_; }
    // Sorted by address.
    std::span<const Symbol> symbols() const noexcept { return symbols_; }
    std::span<const Import> imports() const noexcept { return imports_; }
    std::span<const Export> exports() const noexcept { return exports_; }
    // Sorted by address, unique.
    std::span<const FunctionSeed> seeds() const noexcept { return seeds_; }
    // Addresses of pointer-sized slots the loader relocates (PE base relocs,
    // ELF RELATIVE). Sorted, unique.
    std::span<const std::uint64_t> pointer_slots() const noexcept { return pointer_slots_; }
    // (slot, relocated value) for the slots whose value is known: PE DIR64
    // (at the preferred base), ELF RELATIVE / ABS64, Mach-O classic rebases.
    // Sorted by slot.
    std::span<const std::pair<std::uint64_t, std::uint64_t>> pointers() const noexcept {
        return pointers_;
    }
    // Unwind entries with a language-specific handler, sorted by begin.
    std::span<const UnwindHandler> unwind_handlers() const noexcept { return unwind_handlers_; }
    // False when the PE exception table exists but does not parse as one
    // (entries out of order, empty, or outside the image; for example
    // encrypted by a protector): unwind_handlers() may then miss handlers.
    bool exception_table_reliable() const noexcept { return exception_table_reliable_; }
    // Out-of-line function pieces, sorted by begin.
    std::span<const FunctionChunk> function_chunks() const noexcept { return chunks_; }
    // The chunk containing `address`, if any.
    const FunctionChunk *chunk_at(std::uint64_t address) const noexcept;
    // ELF DT_NEEDED / Mach-O LC_LOAD_DYLIB / PE import modules, in load order.
    std::span<const std::string> needed_libraries() const noexcept { return needed_; }

    const Segment *segment_at(std::uint64_t address) const noexcept;
    const Section *section_at(std::uint64_t address) const noexcept;
    bool is_mapped(std::uint64_t address) const noexcept { return segment_at(address) != nullptr; }
    bool is_executable(std::uint64_t address) const noexcept;

    // Copies `out.size()` bytes starting at `address`, crossing adjacent
    // segments and zero-filling uninitialized tails. False if any byte is
    // unmapped (then `out` is unspecified).
    bool read(std::uint64_t address, std::span<std::uint8_t> out) const noexcept;

    // Little-endian scalar read.
    template <class T>
    std::optional<T> read_value(std::uint64_t address) const noexcept {
        static_assert(std::is_trivially_copyable_v<T>);
        std::uint8_t buffer[sizeof(T)];
        if (!read(address, buffer)) return std::nullopt;
        T value;
        std::memcpy(&value, buffer, sizeof(T));
        if constexpr (std::endian::native == std::endian::big && std::is_integral_v<T>)
            value = std::byteswap(value);
        return value;
    }
    std::optional<std::uint64_t> read_pointer(std::uint64_t address) const noexcept {
        return read_value<std::uint64_t>(address);
    }

    // File-backed bytes from `address` to the end of its segment's data.
    std::span<const std::uint8_t> bytes_at(std::uint64_t address) const noexcept;

    // Exact-address lookups.
    const Symbol *symbol_at(std::uint64_t address) const noexcept;
    const Import *import_at_slot(std::uint64_t slot) const noexcept;
    const Import *import_at_stub(std::uint64_t stub) const noexcept;
    const Export *export_named(std::string_view name) const noexcept;

    // Preferred display name for a code address: symbol, export, import stub.
    std::optional<std::string> name_for(std::uint64_t address) const;

private:
    friend class ImageBuilder;
    BinaryImage() = default;

    Format format_ = Format::Raw;
    Arch arch_ = Arch::X86_64;
    std::string name_;
    std::uint64_t image_base_ = 0;
    std::optional<std::uint64_t> entry_;
    std::vector<Segment> segments_;
    std::vector<Section> sections_;
    std::vector<Symbol> symbols_;
    std::vector<Import> imports_;
    std::vector<Export> exports_;
    std::vector<FunctionSeed> seeds_;
    std::vector<std::uint64_t> pointer_slots_;
    std::vector<std::pair<std::uint64_t, std::uint64_t>> pointers_;
    std::vector<std::string> needed_;
    std::vector<UnwindHandler> unwind_handlers_;
    bool exception_table_reliable_ = true;
    std::vector<FunctionChunk> chunks_;
    // Indexes into imports_, sorted by slot / stub.
    std::vector<std::uint32_t> imports_by_slot_;
    std::vector<std::uint32_t> imports_by_stub_;
    // Keeps segment data alive (file buffer, raw blob, ...).
    std::shared_ptr<const void> storage_;
};

// Assembles a BinaryImage. Loaders add parts in any order; build() sorts,
// merges duplicate seeds and builds lookup indexes.
class ImageBuilder {
public:
    ImageBuilder(Format format, Arch arch, std::string name);

    void set_image_base(std::uint64_t base) { image_.image_base_ = base; }
    void set_entry(std::uint64_t entry) { image_.entry_ = entry; }
    void keep_alive(std::shared_ptr<const void> storage);

    void add_segment(Segment segment);
    void add_section(Section section) { image_.sections_.push_back(std::move(section)); }
    void add_symbol(Symbol symbol) { image_.symbols_.push_back(std::move(symbol)); }
    void add_import(Import import) { image_.imports_.push_back(std::move(import)); }
    void add_export(Export exp) { image_.exports_.push_back(std::move(exp)); }
    void add_needed(std::string library) { image_.needed_.push_back(std::move(library)); }
    void add_pointer_slot(std::uint64_t slot) { image_.pointer_slots_.push_back(slot); }
    // A slot with its relocated value (also recorded as a pointer slot).
    void add_pointer(std::uint64_t slot, std::uint64_t value) {
        image_.pointer_slots_.push_back(slot);
        image_.pointers_.emplace_back(slot, value);
    }
    void add_unwind_handler(UnwindHandler handler) { image_.unwind_handlers_.push_back(handler); }
    void set_exception_table_reliable(bool reliable) { image_.exception_table_reliable_ = reliable; }
    void add_function_chunk(FunctionChunk chunk) { image_.chunks_.push_back(chunk); }
    void add_seed(std::uint64_t address, SeedSource source,
                  std::optional<std::uint64_t> size = std::nullopt);

    // Segment-level view for loaders that need to read what they mapped so
    // far (e.g. TLS callback arrays). Valid until build().
    const BinaryImage &partial();

    BinaryImage build() &&;

private:
    void index();
    BinaryImage image_;
    bool dirty_ = true;
};

} // namespace taroo::image
