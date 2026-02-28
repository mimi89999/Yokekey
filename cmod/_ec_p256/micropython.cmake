# micropython.cmake - Build _ec_p256 user C module.
#
# Links against micropy_lib_mbedtls which is already part of the
# MicroPython build for any port that enables MICROPY_SSL_MBEDTLS.

add_library(usermod_ec_p256 INTERFACE)

target_sources(usermod_ec_p256 INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}/mod_ec_p256.c
)

target_include_directories(usermod_ec_p256 INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}
    ${MICROPY_DIR}/lib/mbedtls/include
)

target_link_libraries(usermod INTERFACE usermod_ec_p256)
