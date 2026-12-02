# Build a Rust staticlib with Cargo and import it as an INTERFACE target.
#
#   taroo_cargo_staticlib(<target> MANIFEST <Cargo.toml> PACKAGE <pkg> LIB <libname>
#                         INCLUDE <dir> [FEATURES <f>...])
#
# Every Rust library is built with the static CRT (+crt-static on MSVC) to
# match LLVM's /MT build.

set(TAROO_CARGO_PROFILE "release" CACHE STRING "Cargo profile for Rust dependencies")
find_program(TAROO_CARGO cargo REQUIRED)

function(taroo_cargo_staticlib target)
    cmake_parse_arguments(ARG "" "MANIFEST;PACKAGE;LIB;INCLUDE" "FEATURES" ${ARGN})

    if(TAROO_CARGO_PROFILE STREQUAL "dev")
        set(profile_dir "debug")
    else()
        set(profile_dir "${TAROO_CARGO_PROFILE}")
    endif()
    set(target_dir "${CMAKE_BINARY_DIR}/cargo/${target}")
    set(out "${target_dir}/${profile_dir}")

    if(WIN32)
        set(lib "${out}/${ARG_LIB}.lib")
        set(rustflags "-C target-feature=+crt-static")
    else()
        set(lib "${out}/lib${ARG_LIB}.a")
        set(rustflags "")
    endif()

    set(features)
    if(ARG_FEATURES)
        list(JOIN ARG_FEATURES "," joined)
        set(features --features "${joined}")
    endif()

    get_filename_component(manifest_dir "${ARG_MANIFEST}" DIRECTORY)
    # Cargo tracks its own inputs, so invoking it on every build is cheap.
    # Optimize build scripts/build-dependencies (`opt-level = 1`) so Architectura's
    # parallel `.asem` build.rs compiler runs ~4x faster on cold release builds too.
    add_custom_target(${target}_cargo
        COMMAND "${CMAKE_COMMAND}" -E env "RUSTFLAGS=${rustflags}"
                "${TAROO_CARGO}" build ${features}
                --config "profile.${TAROO_CARGO_PROFILE}.build-override.opt-level=1"
                --manifest-path "${ARG_MANIFEST}"
                --package "${ARG_PACKAGE}"
                --profile "${TAROO_CARGO_PROFILE}"
                --target-dir "${target_dir}"
        BYPRODUCTS "${lib}"
        WORKING_DIRECTORY "${manifest_dir}"
        COMMENT "Building ${ARG_PACKAGE} with Cargo (${TAROO_CARGO_PROFILE}, static CRT)"
        USES_TERMINAL
        VERBATIM)

    add_library(${target}_native STATIC IMPORTED GLOBAL)
    set_target_properties(${target}_native PROPERTIES IMPORTED_LOCATION "${lib}")

    add_library(${target} INTERFACE)
    add_dependencies(${target} ${target}_cargo)
    target_include_directories(${target} SYSTEM INTERFACE "${ARG_INCLUDE}")
    target_link_libraries(${target} INTERFACE ${target}_native)
    if(WIN32)
        # `rustc --print native-static-libs` for a std staticlib.
        target_link_libraries(${target} INTERFACE
            kernel32 advapi32 ntdll userenv ws2_32 bcrypt dbghelp synchronization)
    else()
        find_package(Threads REQUIRED)
        target_link_libraries(${target} INTERFACE Threads::Threads ${CMAKE_DL_LIBS} m)
    endif()
endfunction()
