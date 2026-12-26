if(CONFIG_BT_ENABLED)
    set(bledir "ble")
endif()

if(CONFIG_AMALGAMATED_BUILD)
    set(wallydir "${PROJECT_DIR}/components/libwally-core")
    list(APPEND wallydirs "${wallydir}" "${wallydir}/upstream" "${wallydir}/upstream/src" "${wallydir}/upstream/src/ccan")
    set(secpdir "${wallydir}/upstream/src/secp256k1/include")
endif()

idf_component_register(SRC_DIRS "."
                                "fonts"
                                "process"
                                "utils"
                                "ui"
                                "${bledir}"
        PRIV_INCLUDE_DIRS "."
                          "${bledir}"
                          "${wallydirs}"
                          "${secpdir}"
        PRIV_REQUIRES libwally-core libsodium esp32-rotary-encoder k_quirc bootloader_support app_update nvs_flash bt autogenlang cbor esp32_deflate cUR driver mbedtls esp_hw_support efuse esp_lcd usb vfs spi_flash)

if(CONFIG_AMALGAMATED_BUILD)
    add_compile_definitions(AMALGAMATED_BUILD=1)
endif()

target_link_libraries(${COMPONENT_TARGET} "-u custom_app_desc")
list(APPEND link_options "-Wl,--wrap=abort")
idf_build_set_property(LINK_OPTIONS "${link_options}" APPEND)

target_compile_options(${COMPONENT_LIB} PRIVATE -Werror=unused-result)
