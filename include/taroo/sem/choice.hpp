#pragma once

#include <archsem.h>

#include <cstdint>
#include <vector>

namespace taroo::sem {

// The canonical resolution of an architectural choice: the smallest value
// its domain allows (FINITE: the first listed value; RANGE: min; MASKED: the
// known-one bits; ANY: zero). Deterministic, so taroo's lowering and a
// reference machine's choice handler can agree on it. Little-endian limbs.
std::vector<std::uint64_t> canonical_choice(const archsem_choice_request &request);

} // namespace taroo::sem
