#pragma once
#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <algorithm>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#elif defined(TAROO_CLI_HASH_OPENSSL)
#include <openssl/evp.h>
#else
#include <llvm/ADT/ArrayRef.h>
#include <llvm/Support/SHA256.h>
#endif

namespace taroo::cli {
// Hash exactly the published bytes. LLVM21's SHA256 length calculation loses
// high bits at 512MiB, including with chunked updates. Use system crypto for
// large snapshots. A build without a suitable provider must fail explicitly.
class FrontierHasher {
    bool valid_=true,finished_=false;
    std::uint64_t bytes_=0;
#if defined(_WIN32)
    BCRYPT_ALG_HANDLE algorithm_=nullptr;
    BCRYPT_HASH_HANDLE hash_=nullptr;
    std::vector<unsigned char> object_;
#elif defined(TAROO_CLI_HASH_OPENSSL)
    EVP_MD_CTX *context_=nullptr;
#else
    llvm::SHA256 hash_;
#endif
public:
    FrontierHasher() {
#if defined(_WIN32)
        ULONG object_bytes=0,written=0;
        valid_=BCryptOpenAlgorithmProvider(&algorithm_,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0;
        if (valid_) valid_=BCryptGetProperty(algorithm_,BCRYPT_OBJECT_LENGTH,
            reinterpret_cast<PUCHAR>(&object_bytes),sizeof(object_bytes),&written,0)>=0;
        if (valid_) {
            object_.resize(object_bytes);
            valid_=BCryptCreateHash(algorithm_,&hash_,object_.data(),object_bytes,nullptr,0,0)>=0;
        }
#elif defined(TAROO_CLI_HASH_OPENSSL)
        context_=EVP_MD_CTX_new();
        valid_=context_ && EVP_DigestInit_ex(context_,EVP_sha256(),nullptr)==1;
#endif
    }
    FrontierHasher(const FrontierHasher&)=delete;
    FrontierHasher& operator=(const FrontierHasher&)=delete;
    ~FrontierHasher() {
#if defined(_WIN32)
        if (hash_) BCryptDestroyHash(hash_);
        if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_,0);
#elif defined(TAROO_CLI_HASH_OPENSSL)
        if (context_) EVP_MD_CTX_free(context_);
#endif
    }
    bool update(std::string_view input) {
        if (!valid_ || finished_) return false;
        if (input.size()>std::numeric_limits<std::uint64_t>::max()/8-bytes_) return valid_=false;
        bytes_+=input.size();
#if defined(_WIN32)
        while (!input.empty()) {
            const auto count=std::min<std::size_t>(input.size(),1u<<26);
            valid_=BCryptHashData(hash_,reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),static_cast<ULONG>(count),0)>=0;
            if (!valid_) return false;
            input.remove_prefix(count);
        }
#elif defined(TAROO_CLI_HASH_OPENSSL)
        valid_=EVP_DigestUpdate(context_,input.data(),input.size())==1;
#else
        if (bytes_>=std::uint64_t{1}<<29) return valid_=false;
        hash_.update(llvm::ArrayRef(reinterpret_cast<const std::uint8_t*>(input.data()),input.size()));
#endif
        return valid_;
    }
    std::optional<std::string> finish() {
        if (!valid_ || finished_) return std::nullopt;
        finished_=true;std::array<unsigned char,32> digest{};
#if defined(_WIN32)
        valid_=BCryptFinishHash(hash_,digest.data(),static_cast<ULONG>(digest.size()),0)>=0;
#elif defined(TAROO_CLI_HASH_OPENSSL)
        unsigned size=0;valid_=EVP_DigestFinal_ex(context_,digest.data(),&size)==1 && size==digest.size();
#else
        digest=hash_.final();
#endif
        if (!valid_) return std::nullopt;
        constexpr char hex[]="0123456789abcdef";std::string result;result.reserve(64);
        for (auto value:digest) {result.push_back(hex[value>>4]);result.push_back(hex[value&15]);}
        return result;
    }
};

inline std::optional<std::string> frontier_sha256(std::string_view bytes) {
    FrontierHasher hash;if (!hash.update(bytes)) return std::nullopt;return hash.finish();
}
}
