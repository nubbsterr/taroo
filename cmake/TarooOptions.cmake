# Common compile settings for taroo targets.
#
# LLVM is built without RTTI, so taroo is too (subclassing LLVM types with RTTI
# on produces unresolved typeinfo). Exceptions stay enabled: archsem.hpp throws
# archsem::Error, and taroo converts those to std::expected at the facade
# boundary. No exception may cross an LLVM frame.

add_library(taroo_options INTERFACE)
add_library(taroo::options ALIAS taroo_options)

target_compile_features(taroo_options INTERFACE cxx_std_23)

if(MSVC)
    target_compile_options(taroo_options INTERFACE
        /GR- /EHsc /W4 /permissive- /utf-8 /Zc:__cplusplus
        # LLVM headers are noisy at /W4.
        $<$<CXX_COMPILER_ID:Clang>:-Wno-unused-parameter -Wno-deprecated-declarations>
        $<$<CXX_COMPILER_ID:MSVC>:/wd4100 /wd4141 /wd4146 /wd4244 /wd4267 /wd4291 /wd4624>)
    target_compile_definitions(taroo_options INTERFACE
        NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS
        # LLVM is a Release build; debug iterators would break its ABI.
        _ITERATOR_DEBUG_LEVEL=0)
else()
    target_compile_options(taroo_options INTERFACE -fno-rtti -Wall -Wextra -Wno-unused-parameter)
endif()
