# bitwright's C API (bitwright-ffi), imported as bitwright::bitwright.
#
# bitwright is licensed PolyForm-Noncommercial-1.0.0. TAROO_WITH_BITWRIGHT=OFF
# builds taroo without it (TAROO_HAS_BITWRIGHT is then 0).

option(TAROO_WITH_BITWRIGHT "Link bitwright (PolyForm Noncommercial license)" ON)
set(BITWRIGHT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../bitwright" CACHE PATH
    "Path to the bitwright workspace")

add_library(taroo_bitwright INTERFACE)
add_library(taroo::bitwright ALIAS taroo_bitwright)

if(TAROO_WITH_BITWRIGHT)
    if(NOT EXISTS "${BITWRIGHT_DIR}/bitwright-ffi/include/bitwright.hpp")
        message(FATAL_ERROR "BITWRIGHT_DIR=${BITWRIGHT_DIR} does not contain bitwright-ffi "
                            "(or configure with -DTAROO_WITH_BITWRIGHT=OFF)")
    endif()
    taroo_cargo_staticlib(bitwright
        MANIFEST "${BITWRIGHT_DIR}/Cargo.toml"
        PACKAGE bitwright-ffi
        LIB bitwright
        INCLUDE "${BITWRIGHT_DIR}/bitwright-ffi/include")
    target_link_libraries(taroo_bitwright INTERFACE bitwright)
    target_compile_definitions(taroo_bitwright INTERFACE TAROO_HAS_BITWRIGHT=1)
    message(STATUS "bitwright: ${BITWRIGHT_DIR}")
else()
    target_compile_definitions(taroo_bitwright INTERFACE TAROO_HAS_BITWRIGHT=0)
    message(STATUS "bitwright: disabled")
endif()
