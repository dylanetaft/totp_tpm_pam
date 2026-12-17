cmake_minimum_required(VERSION 3.16)
project(totppam VERSION 0.1.0 LANGUAGES C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

add_compile_options(-Wall -Wextra -Wpedantic)
add_compile_definitions(_GNU_SOURCE)

include(GNUInstallDirs)

find_package(PkgConfig REQUIRED)
pkg_check_modules(TSS2_ESYS REQUIRED IMPORTED_TARGET tss2-esys)
pkg_check_modules(TSS2_MU REQUIRED IMPORTED_TARGET tss2-mu)
pkg_check_modules(TSS2_TCTILDR REQUIRED IMPORTED_TARGET tss2-tctildr)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(QRENCODE REQUIRED IMPORTED_TARGET libqrencode)
pkg_check_modules(PAM REQUIRED IMPORTED_TARGET pam)

# Linked into both the CLI and the PAM module. Not installed on its own.
add_library(totp_core STATIC
  src/tpm.c
  src/blob.c
)
set_target_properties(totp_core PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(totp_core PUBLIC include)
target_link_libraries(totp_core PUBLIC
  PkgConfig::TSS2_ESYS
  PkgConfig::TSS2_MU
  PkgConfig::TSS2_TCTILDR
  PkgConfig::SODIUM
)

add_executable(totppam
  src/main.c
  src/base32.c
  src/qr.c
)
target_link_libraries(totppam PRIVATE totp_core PkgConfig::QRENCODE)

add_library(pam_totp_tpm MODULE src/pam.c)
set_target_properties(pam_totp_tpm PROPERTIES
  PREFIX ""
  OUTPUT_NAME "pam_totp_tpm"
)
target_link_libraries(pam_totp_tpm PRIVATE totp_core PkgConfig::PAM)
target_link_options(pam_totp_tpm PRIVATE
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/pam_totp_tpm.map"
  "-Wl,-z,defs"
)

# CMAKE_INSTALL_PREFIX defaults to /usr/local. Stow that prefix, then name the
# installed module by absolute path in pam.d. This host's libpam searches only
# /lib64/security and will not load a bare name from /usr/local.
install(TARGETS totppam RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(TARGETS pam_totp_tpm LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/security)
