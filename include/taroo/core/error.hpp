#pragma once

#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace taroo {

enum class ErrorCode {
    InvalidArgument,
    DecodeFailed,
    Unsupported,
    LiftFailed,
    Incomplete,
    Internal,
    Io,
};

std::string_view to_string(ErrorCode code) noexcept;

struct Error {
    ErrorCode code = ErrorCode::Internal;
    std::string message;

    Error() = default;
    Error(ErrorCode c, std::string msg) : code(c), message(std::move(msg)) {}
};

template <class T>
using Result = std::expected<T, Error>;

inline std::unexpected<Error> make_error(ErrorCode code, std::string message) {
    return std::unexpected<Error>(std::in_place, code, std::move(message));
}

} // namespace taroo
