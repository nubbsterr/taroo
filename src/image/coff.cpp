// PE/COFF (PE32+) loader: sections, exports, imports (incl. delay-load),
// base relocations, .pdata, TLS callbacks and the CFG function table.

#include "loader_internal.hpp"

#include <llvm/BinaryFormat/COFF.h>

namespace taroo::image::detail {
namespace {

using namespace llvm::object;
namespace COFF = llvm::COFF;

constexpr std::uint8_t kUnwindFlagExceptionHandler = 0x1;
constexpr std::uint8_t kUnwindFlagTerminationHandler = 0x2;
constexpr std::uint8_t kUnwindFlagChainInfo = 0x4;

Perm section_perms(std::uint32_t characteristics) {
    Perm perms = Perm::None;
    if (characteristics & COFF::IMAGE_SCN_MEM_READ) perms = perms | Perm::Read;
    if (characteristics & COFF::IMAGE_SCN_MEM_WRITE) perms = perms | Perm::Write;
    if (characteristics & COFF::IMAGE_SCN_MEM_EXECUTE) perms = perms | Perm::Execute;
    return perms;
}

std::span<const std::uint8_t> directory_bytes(const COFFObjectFile &obj, std::uint32_t index) {
    const data_directory *dir = obj.getDataDirectory(index);
    if (dir == nullptr || dir->RelativeVirtualAddress == 0 || dir->Size == 0) return {};
    llvm::ArrayRef<std::uint8_t> bytes;
    if (!ok(obj.getRvaAndSizeAsBytes(dir->RelativeVirtualAddress, dir->Size, bytes))) return {};
    return {bytes.data(), bytes.size()};
}

std::uint32_t le32(std::span<const std::uint8_t> bytes, std::size_t offset) {
    std::uint32_t value;
    std::memcpy(&value, bytes.data() + offset, 4);
    return value;
}

void add_exports(const COFFObjectFile &obj, std::uint64_t base, ImageBuilder &builder) {
    for (const ExportDirectoryEntryRef &entry : obj.export_directories()) {
        Export exp;
        llvm::StringRef name;
        if (ok(entry.getSymbolName(name))) exp.name = name.str();
        std::uint32_t ordinal = 0;
        if (ok(entry.getOrdinal(ordinal))) exp.ordinal = ordinal;
        bool forwarder = false;
        if (!ok(entry.isForwarder(forwarder))) continue;
        if (forwarder) {
            llvm::StringRef target;
            if (ok(entry.getForwardTo(target))) exp.forwarder = target.str();
        } else {
            std::uint32_t rva = 0;
            if (!ok(entry.getExportRVA(rva)) || rva == 0) continue;
            exp.address = base + rva;
            builder.add_seed(exp.address, SeedSource::Export);
        }
        builder.add_export(std::move(exp));
    }
}

void add_imports(const COFFObjectFile &obj, std::uint64_t base, ImageBuilder &builder) {
    for (const ImportDirectoryEntryRef &dir : obj.import_directories()) {
        llvm::StringRef module;
        std::uint32_t iat = 0;
        if (!ok(dir.getName(module)) || !ok(dir.getImportAddressTableRVA(iat))) continue;
        builder.add_needed(module.str());
        std::uint64_t index = 0;
        for (const ImportedSymbolRef &sym : dir.imported_symbols()) {
            Import import;
            import.module = module.str();
            import.slot = base + iat + index++ * 8;
            bool by_ordinal = false;
            if (ok(sym.isOrdinal(by_ordinal)) && by_ordinal) {
                std::uint16_t ordinal = 0;
                if (ok(sym.getOrdinal(ordinal))) import.ordinal = ordinal;
            } else {
                llvm::StringRef name;
                if (ok(sym.getSymbolName(name))) import.name = name.str();
            }
            builder.add_import(std::move(import));
        }
    }

    for (const DelayImportDirectoryEntryRef &dir : obj.delay_import_directories()) {
        llvm::StringRef module;
        const delay_import_directory_table_entry *table = nullptr;
        if (!ok(dir.getName(module)) || !ok(dir.getDelayImportTable(table)) || !table) continue;
        builder.add_needed(module.str());
        std::uint64_t index = 0;
        for (const ImportedSymbolRef &sym : dir.imported_symbols()) {
            Import import;
            import.module = module.str();
            import.delay_loaded = true;
            import.slot = base + table->DelayImportAddressTable + index++ * 8;
            bool by_ordinal = false;
            if (ok(sym.isOrdinal(by_ordinal)) && by_ordinal) {
                std::uint16_t ordinal = 0;
                if (ok(sym.getOrdinal(ordinal))) import.ordinal = ordinal;
            } else {
                llvm::StringRef name;
                if (ok(sym.getSymbolName(name))) import.name = name.str();
            }
            builder.add_import(std::move(import));
        }
    }
}

void add_base_relocs(const COFFObjectFile &obj, std::uint64_t base, ImageBuilder &builder) {
    const BinaryImage &partial = builder.partial();
    for (const BaseRelocRef &reloc : obj.base_relocs()) {
        std::uint8_t type = 0;
        std::uint32_t rva = 0;
        if (!ok(reloc.getType(type)) || !ok(reloc.getRVA(rva))) continue;
        if (type != COFF::IMAGE_REL_BASED_DIR64) continue;
        // The file holds the pointer as linked at the preferred base.
        if (auto value = partial.read_pointer(base + rva))
            builder.add_pointer(base + rva, *value);
        else
            builder.add_pointer_slot(base + rva);
    }
}

// For a chained x64 unwind reference, the begin address of the primary
// RUNTIME_FUNCTION it belongs to; nullopt when `unwind` is not chained.
std::optional<std::uint64_t> chain_root(const BinaryImage &image, std::uint64_t base,
                                        std::uint32_t unwind) {
    std::optional<std::uint64_t> root;
    for (int depth = 0; depth < 16; ++depth) {
        std::uint64_t parent = 0; // address of the parent RUNTIME_FUNCTION
        if (unwind & 1) {
            parent = base + (unwind & ~1u);
        } else {
            auto header = image.read_value<std::uint8_t>(base + unwind);
            auto codes = image.read_value<std::uint8_t>(base + unwind + 2);
            if (!header || !codes || !((*header >> 3) & kUnwindFlagChainInfo)) return root;
            parent = base + unwind + 4 + ((*codes + 1u) & ~1u) * 2u;
        }
        auto begin = image.read_value<std::uint32_t>(parent);
        auto next = image.read_value<std::uint32_t>(parent + 8);
        if (!begin || !next) return root;
        root = base + *begin;
        unwind = *next;
    }
    return root;
}

// .pdata: x64 RUNTIME_FUNCTION {begin, end, unwind} (12 bytes);
// ARM64 {begin, unwind-or-packed} (8 bytes).
void add_exception_table(const COFFObjectFile &obj, Arch arch, std::uint64_t base,
                         ImageBuilder &builder) {
    std::span<const std::uint8_t> table = directory_bytes(obj, COFF::EXCEPTION_TABLE);
    const BinaryImage &partial = builder.partial();

    if (arch == Arch::X86_64) {
        // RUNTIME_FUNCTION entries are sorted, nonempty and inside the image;
        // a table that is not cannot be trusted to list every handler.
        std::uint64_t image_size = 0;
        for (const auto &segment : partial.segments())
            image_size = std::max(image_size, segment.address + segment.size - base);
        std::uint32_t previous_end = 0;
        bool reliable = table.size() % 12 == 0;
        for (std::size_t off = 0; reliable && off + 12 <= table.size(); off += 12) {
            const std::uint32_t begin = le32(table, off), end = le32(table, off + 4), unwind = le32(table, off + 8);
            if (begin == 0 && end == 0 && unwind == 0) continue;  // padding
            reliable = begin < end && begin >= previous_end && end <= image_size && (unwind & ~1u) < image_size;
            previous_end = end;
        }
        builder.set_exception_table_reliable(reliable);
        if (!reliable) return;
        for (std::size_t off = 0; off + 12 <= table.size(); off += 12) {
            std::uint32_t begin = le32(table, off);
            std::uint32_t end = le32(table, off + 4);
            std::uint32_t unwind = le32(table, off + 8);
            if (begin == 0 || end <= begin) continue;
            // A chained entry is a piece of another function: its unwind
            // RVA has the low bit set and names that RUNTIME_FUNCTION, or
            // its UNWIND_INFO has CHAININFO and ends with it. Follow the
            // chain to the primary entry.
            if (auto owner = chain_root(partial, base, unwind)) {
                if (*owner != base + begin)
                    builder.add_function_chunk({.begin = base + begin, .end = base + end, .function = *owner});
                continue;
            }
            auto header = partial.read_value<std::uint8_t>(base + unwind);
            std::uint8_t flags = header ? *header >> 3 : 0;
            builder.add_seed(base + begin, SeedSource::ExceptionTable, end - begin);
            // UNWIND_INFO {version:3 flags:5, prolog, code count, frame};
            // codes (2 bytes each, padded to an even count); then the
            // handler RVA and its language-specific data.
            if (!(flags & (kUnwindFlagExceptionHandler | kUnwindFlagTerminationHandler))) continue;
            auto codes = partial.read_value<std::uint8_t>(base + unwind + 2);
            if (!codes) continue;
            std::uint64_t at = base + unwind + 4 + ((*codes + 1u) & ~1u) * 2u;
            auto routine = partial.read_value<std::uint32_t>(at);
            if (!routine) continue;
            builder.add_unwind_handler({.begin = base + begin,
                                        .end = base + end,
                                        .routine = base + *routine,
                                        .data = at + 4,
                                        .exception = (flags & kUnwindFlagExceptionHandler) != 0,
                                        .termination = (flags & kUnwindFlagTerminationHandler) != 0});
        }
        return;
    }

    for (std::size_t off = 0; off + 8 <= table.size(); off += 8) {
        std::uint32_t begin = le32(table, off);
        std::uint32_t unwind = le32(table, off + 4);
        if (begin == 0) continue;
        std::uint32_t flag = unwind & 3;
        std::optional<std::uint64_t> length;
        if (flag == 0) {
            // .xdata record: FunctionLength in bits 0..17, in 4-byte units.
            if (auto word = partial.read_value<std::uint32_t>(base + unwind))
                length = static_cast<std::uint64_t>(*word & 0x3ffff) * 4;
        } else if (flag == 1) {
            length = static_cast<std::uint64_t>((unwind >> 2) & 0x7ff) * 4;
        } else {
            // 2: packed fragment without a prologue; 3: reserved.
            continue;
        }
        builder.add_seed(base + begin, SeedSource::ExceptionTable, length);
    }
}

void add_tls_callbacks(const COFFObjectFile &obj, std::uint64_t base, ImageBuilder &builder) {
    const data_directory *dir = obj.getDataDirectory(COFF::TLS_TABLE);
    if (dir == nullptr || dir->RelativeVirtualAddress == 0) return;
    const BinaryImage &partial = builder.partial();
    auto callbacks = partial.read_pointer(base + dir->RelativeVirtualAddress +
                                          offsetof(coff_tls_directory64, AddressOfCallBacks));
    if (!callbacks || *callbacks == 0) return;
    for (unsigned i = 0; i < 1024; ++i) {
        auto callback = partial.read_pointer(*callbacks + i * 8);
        if (!callback || *callback == 0) break;
        builder.add_seed(*callback, SeedSource::TlsCallback);
    }
}

void add_guard_cf_table(const COFFObjectFile &obj, std::uint64_t base, ImageBuilder &builder) {
    const coff_load_configuration64 *config = obj.getLoadConfig64();
    if (config == nullptr ||
        config->Size < offsetof(coff_load_configuration64, GuardFlags) + sizeof(config->GuardFlags))
        return;
    std::uint64_t table = config->GuardCFFunctionTable;
    std::uint64_t count = config->GuardCFFunctionCount;
    if (table == 0 || count == 0) return;
    // IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK: extra metadata bytes per entry.
    std::uint64_t stride = 4 + ((static_cast<std::uint32_t>(config->GuardFlags) >> 28) & 0xf);
    const BinaryImage &partial = builder.partial();
    for (std::uint64_t i = 0; i < count && i < (1u << 24); ++i) {
        auto rva = partial.read_value<std::uint32_t>(table + i * stride);
        if (!rva) break;
        builder.add_seed(base + *rva, SeedSource::ControlFlowGuard);
    }
}

} // namespace

Result<BinaryImage> load_coff(const COFFObjectFile &obj, const LoadInput &in) {
    Arch arch;
    switch (obj.getMachine()) {
    case COFF::IMAGE_FILE_MACHINE_AMD64: arch = Arch::X86_64; break;
    case COFF::IMAGE_FILE_MACHINE_ARM64:
    case COFF::IMAGE_FILE_MACHINE_ARM64EC:
    case COFF::IMAGE_FILE_MACHINE_ARM64X: arch = Arch::AArch64; break;
    default:
        return make_error(ErrorCode::Unsupported,
                          std::format("{}: unsupported PE machine 0x{:04x}", in.name,
                                      obj.getMachine()));
    }
    if (auto checked = check_arch(arch, in.options); !checked) return std::unexpected(checked.error());

    const pe32plus_header *pe = obj.getPE32PlusHeader();
    if (pe == nullptr)
        return make_error(ErrorCode::Unsupported,
                          std::format("{}: not a PE32+ image (object files and PE32 are "
                                      "unsupported)",
                                      in.name));

    ImageBuilder builder(Format::PE, arch, in.name);
    builder.keep_alive(in.storage);
    std::uint64_t base = obj.getImageBase();
    builder.set_image_base(base);

    builder.add_segment({"HEADERS", base, pe->SizeOfHeaders, Perm::Read,
                         file_range(in.file, 0, pe->SizeOfHeaders)});
    for (const SectionRef &ref : obj.sections()) {
        const coff_section *section = obj.getCOFFSection(ref);
        auto name = obj.getSectionName(section);
        std::string section_name = ok(name) ? name->str() : std::string();
        std::uint64_t size = section->VirtualSize ? section->VirtualSize : section->SizeOfRawData;
        Perm perms = section_perms(section->Characteristics);
        std::uint64_t address = base + section->VirtualAddress;
        builder.add_segment({section_name, address, size, perms,
                             file_range(in.file, section->PointerToRawData,
                                        std::min<std::uint64_t>(section->SizeOfRawData, size))});
        builder.add_section({section_name, address, size, perms});
    }

    if (pe->AddressOfEntryPoint != 0) {
        builder.set_entry(base + pe->AddressOfEntryPoint);
        builder.add_seed(base + pe->AddressOfEntryPoint, SeedSource::Entry);
    }

    add_exports(obj, base, builder);
    add_imports(obj, base, builder);
    add_base_relocs(obj, base, builder);
    add_exception_table(obj, arch, base, builder);
    add_tls_callbacks(obj, base, builder);
    add_guard_cf_table(obj, base, builder);
    add_object_symbols(obj, builder);

    return std::move(builder).build();
}

} // namespace taroo::image::detail
