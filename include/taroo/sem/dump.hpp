#pragma once

#include "taroo/sem/lifter.hpp"

#include <string>

namespace taroo::sem {

// A structured, one-node-per-line listing of a lifted fragment:
//
//   0x1000  add rax, rbx   [ADD, exact]
//     v0:i64 = read_reg rax{cid=0,off=0,bits=64}
//     ...
//   control: fallthrough -> 0x1003
std::string dump(const FragmentRef &fragment);

} // namespace taroo::sem
