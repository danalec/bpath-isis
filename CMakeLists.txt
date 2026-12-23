cmake_minimum_required(VERSION 3.16)
project(bpath_isis VERSION 0.1.0 LANGUAGES C)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
include(CheckCSourceCompiles)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(BPATH_ISIS_WERROR "Treat compiler warnings as errors" ON)
option(BPATH_ISIS_LTO "Enable Fat LTO on Release builds when supported" ON)
option(BPATH_ISIS_BUILD_TESTS "Build C99 unit and oracle property tests" ON)

find_package(Threads REQUIRED)

if(BPATH_ISIS_LTO AND CMAKE_BUILD_TYPE STREQUAL "Release"
   AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize="
   AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  set(_bpath_isis_lto_ok TRUE)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang" AND NOT APPLE)
    find_program(_bpath_isis_lld NAMES ld.lld lld)
    find_program(_bpath_isis_llvm_ar llvm-ar)
    find_program(_bpath_isis_llvm_ranlib llvm-ranlib)
    if(_bpath_isis_lld AND _bpath_isis_llvm_ar AND _bpath_isis_llvm_ranlib)
      set(CMAKE_AR "${_bpath_isis_llvm_ar}" CACHE FILEPATH "Archiver" FORCE)
      set(CMAKE_RANLIB "${_bpath_isis_llvm_ranlib}" CACHE FILEPATH "Ranlib" FORCE)
      set(CMAKE_C_COMPILER_AR "${_bpath_isis_llvm_ar}")
      set(CMAKE_C_COMPILER_RANLIB "${_bpath_isis_llvm_ranlib}")
      set(_bpath_isis_lto_flag "-flto")
      set(_bpath_isis_link_extra "-fuse-ld=lld")
    else()
      set(_bpath_isis_lto_ok FALSE)
    endif()
  elseif(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    find_program(_bpath_isis_gcc_ar gcc-ar)
    find_program(_bpath_isis_gcc_ranlib gcc-ranlib)
    if(_bpath_isis_gcc_ar AND _bpath_isis_gcc_ranlib)
      set(CMAKE_AR "${_bpath_isis_gcc_ar}" CACHE FILEPATH "Archiver" FORCE)
      set(CMAKE_RANLIB "${_bpath_isis_gcc_ranlib}" CACHE FILEPATH "Ranlib" FORCE)
      set(CMAKE_C_COMPILER_AR "${_bpath_isis_gcc_ar}")
      set(CMAKE_C_COMPILER_RANLIB "${_bpath_isis_gcc_ranlib}")
      set(_bpath_isis_lto_flag "-flto=auto")
      set(_bpath_isis_link_extra "")
    else()
      set(_bpath_isis_lto_ok FALSE)
    endif()
  else()
    set(_bpath_isis_lto_flag "-flto")
    set(_bpath_isis_link_extra "")
  endif()

  if(_bpath_isis_lto_ok)
    set(CMAKE_REQUIRED_FLAGS "${_bpath_isis_lto_flag}")
    if(_bpath_isis_link_extra)
      set(CMAKE_REQUIRED_LINK_OPTIONS "${_bpath_isis_lto_flag}" "${_bpath_isis_link_extra}")
    else()
      set(CMAKE_REQUIRED_LINK_OPTIONS "${_bpath_isis_lto_flag}")
    endif()
    check_c_source_compiles("int main(void) { return 0; }" BPATH_ISIS_HAVE_LTO)
    unset(CMAKE_REQUIRED_FLAGS)
    unset(CMAKE_REQUIRED_LINK_OPTIONS)
    if(BPATH_ISIS_HAVE_LTO)
      add_compile_options("${_bpath_isis_lto_flag}")
      add_link_options("${_bpath_isis_lto_flag}")
      if(_bpath_isis_link_extra)
        add_link_options("${_bpath_isis_link_extra}")
      endif()
    endif()
  endif()
endif()

set(BPATH_DIR "${CMAKE_CURRENT_SOURCE_DIR}/deps/bpath")
set(BPATH_CORE_SOURCES
  "${BPATH_DIR}/src/common.c"
  "${BPATH_DIR}/src/bpath.c"
  "${BPATH_DIR}/src/bpath_astar.c"
  "${BPATH_DIR}/src/bpath_routing.c"
  "${BPATH_DIR}/src/bpath_compact.c"
  "${BPATH_DIR}/src/workspace.c"
)

add_library(bpath_core STATIC ${BPATH_CORE_SOURCES})
target_include_directories(bpath_core PUBLIC
  $<BUILD_INTERFACE:${BPATH_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/bpath_isis>
)
if(UNIX)
  target_link_libraries(bpath_core PUBLIC m)
endif()

set(BPATH_ISIS_WARN_FLAGS
  -Wall
  -Wextra
  -Wpedantic
  -Wshadow
  -Wstrict-prototypes
  -Wmissing-prototypes
  -Wold-style-definition
  -Wformat=2
  -Wundef
  -Wcast-qual
  -Wwrite-strings
  -Wpointer-arith
  -Wredundant-decls
  -Wvla
  -Wconversion
  -Wsign-conversion
)

add_library(bpath_isis STATIC src/bpath_isis.c)
add_library(bpath_isis::bpath_isis ALIAS bpath_isis)
target_include_directories(bpath_isis PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/bpath_isis>
)
target_link_libraries(bpath_isis PUBLIC bpath_core Threads::Threads)
if(UNIX)
  target_link_libraries(bpath_isis PUBLIC m)
endif()
if(NOT MSVC)
  target_compile_options(bpath_isis PRIVATE ${BPATH_ISIS_WARN_FLAGS})
  if(BPATH_ISIS_WERROR)
    target_compile_options(bpath_isis PRIVATE -Werror)
  endif()
endif()

add_executable(bpath_isis_cli src/bpath_isis_cli.c)
target_link_libraries(bpath_isis_cli PRIVATE bpath_isis)
if(NOT MSVC)
  target_compile_options(bpath_isis_cli PRIVATE ${BPATH_ISIS_WARN_FLAGS})
  if(BPATH_ISIS_WERROR)
    target_compile_options(bpath_isis_cli PRIVATE -Werror)
  endif()
endif()

if(BPATH_ISIS_BUILD_TESTS)
  enable_testing()
  add_executable(test_bpath_isis tests/test_bpath_isis.c)
  target_link_libraries(test_bpath_isis PRIVATE bpath_isis)
  if(NOT MSVC)
    target_compile_options(test_bpath_isis PRIVATE ${BPATH_ISIS_WARN_FLAGS})
    if(BPATH_ISIS_WERROR)
      target_compile_options(test_bpath_isis PRIVATE -Werror)
    endif()
  endif()
  add_test(NAME test_bpath_isis COMMAND test_bpath_isis)
endif()

install(TARGETS bpath_core bpath_isis bpath_isis_cli
  EXPORT bpath_isisTargets
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES
  include/bpath_isis.h
  "${BPATH_DIR}/include/bpath.h"
  "${BPATH_DIR}/include/common.h"
  DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/bpath_isis"
)
install(EXPORT bpath_isisTargets
  FILE bpath_isisTargets.cmake
  NAMESPACE bpath_isis::
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/bpath_isis"
)
configure_package_config_file(
  cmake/bpath_isisConfig.cmake.in
  "${CMAKE_CURRENT_BINARY_DIR}/bpath_isisConfig.cmake"
  INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/bpath_isis"
)
write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/bpath_isisConfigVersion.cmake"
  VERSION "${PROJECT_VERSION}"
  COMPATIBILITY SameMajorVersion
)
install(FILES
  "${CMAKE_CURRENT_BINARY_DIR}/bpath_isisConfig.cmake"
  "${CMAKE_CURRENT_BINARY_DIR}/bpath_isisConfigVersion.cmake"
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/bpath_isis"
)
