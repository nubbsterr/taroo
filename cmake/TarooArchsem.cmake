# Architectura's C API (archsem-capi), imported as archsem::archsem.

# taroo needs archsem C ABI minor version 1 (register enumeration, typed FP
# and detail records), developed on Architectura's taroo-ffi branch.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../architectura-taroo/archsem-capi")
    set(_archsem_default "${CMAKE_CURRENT_SOURCE_DIR}/../architectura-taroo")
else()
    set(_archsem_default "${CMAKE_CURRENT_SOURCE_DIR}/../architectura")
endif()
set(ARCHSEM_DIR "${_archsem_default}" CACHE PATH "Path to the Architectura (archsem) workspace")
if(NOT EXISTS "${ARCHSEM_DIR}/archsem-capi/include/archsem.hpp")
    message(FATAL_ERROR "ARCHSEM_DIR=${ARCHSEM_DIR} does not contain archsem-capi")
endif()

file(STRINGS "${ARCHSEM_DIR}/archsem-capi/include/archsem.h" _archsem_minor
     REGEX "#define ARCHSEM_ABI_MINOR_VERSION")
if(NOT _archsem_minor)
    message(FATAL_ERROR "ARCHSEM_DIR=${ARCHSEM_DIR}: archsem C ABI minor version 1 is required "
                        "(Architectura's taroo-ffi branch)")
endif()

taroo_cargo_staticlib(archsem
    MANIFEST "${ARCHSEM_DIR}/Cargo.toml"
    PACKAGE archsem-capi
    LIB archsem
    INCLUDE "${ARCHSEM_DIR}/archsem-capi/include")
add_library(archsem::archsem ALIAS archsem)
