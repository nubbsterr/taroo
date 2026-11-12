#include "taroo/sem/choice.hpp"

#include <algorithm>

namespace taroo::sem {

std::vector<std::uint64_t> canonical_choice(const archsem_choice_request &request) {
    std::size_t limbs = std::max<std::size_t>(1, (request.bits + 63) / 64);
    std::vector<std::uint64_t> out(limbs, 0);
    auto copy = [&](const std::uint64_t *from) {
        if (from != nullptr)
            std::copy_n(from, std::min<std::size_t>(limbs, request.limb_count), out.begin());
    };
    switch (request.domain) {
    case ARCHSEM_CHOICE_DOMAIN_FINITE:
        if (request.value_count > 0 && request.values != nullptr) copy(request.values[0]);
        break;
    case ARCHSEM_CHOICE_DOMAIN_RANGE: copy(request.min); break;
    case ARCHSEM_CHOICE_DOMAIN_MASKED: copy(request.known_one); break;
    default: break;
    }
    if (request.bits % 64 != 0) out.back() &= (std::uint64_t{1} << (request.bits % 64)) - 1;
    return out;
}

} // namespace taroo::sem
