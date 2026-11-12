#pragma once

#include "taroo/image/loader.hpp"

#include <llvm/Object/COFF.h>
#include <llvm/Object/ELFObjectFile.h>
#include <llvm/Object/MachO.h>
#include <llvm/Support/Error.h>

#include <format>
#include <memory>
#include <span>
#include <string>

namespace taroo::image::detail {

// What a format loader receives: the parsed object, its file bytes, and an
// owner that keeps those bytes alive for the lifetime of the image.
struct LoadInput {
    std::span<const std::uint8_t> file;
    std::shared_ptr<const void> storage;
    std::string name;
    const LoadOptions &options;
};

Result<BinaryImage> load_coff(const llvm::object::COFFObjectFile &obj, const LoadInput &in);
Result<BinaryImage> load_elf(const llvm::object::ELF64LEObjectFile &obj, const LoadInput &in);
Result<BinaryImage> load_macho(const llvm::object::MachOObjectFile &obj, const LoadInput &in);

// Symbol-table symbols (defined, named) plus function seeds for them.
void add_object_symbols(const llvm::object::ObjectFile &obj, ImageBuilder &builder);

// Function seeds from .eh_frame / __eh_frame FDEs.
void add_unwind_seeds(const llvm::object::ObjectFile &obj, ImageBuilder &builder);

// Swallows an llvm::Error, returning whether it was success.
inline bool ok(llvm::Error error) {
    if (!error) return true;
    llvm::consumeError(std::move(error));
    return false;
}

template <class T>
bool ok(llvm::Expected<T> &value) {
    if (value) return true;
    llvm::consumeError(value.takeError());
    return false;
}

inline std::string message(llvm::Error error) { return llvm::toString(std::move(error)); }

inline std::span<const std::uint8_t> file_range(std::span<const std::uint8_t> file,
                                                std::uint64_t offset, std::uint64_t size) {
    if (offset >= file.size()) return {};
    size = std::min<std::uint64_t>(size, file.size() - offset);
    return file.subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(size));
}

Result<void> check_arch(Arch actual, const LoadOptions &options);

} // namespace taroo::image::detail
