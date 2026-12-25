cmake_minimum_required(VERSION 3.20)
set(CMAKE_OSX_ARCHITECTURES "x86_64" CACHE STRING "Target x86_64")
project(xe_metal_driver VERSION 0.1.0 LANGUAGES C CXX OBJCXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
enable_testing()

add_compile_options(-Wall -Wextra -Werror)

# Host CLI: prints honest Intel Tiger Lake 8086:9A49 capability profile & parity matrix
add_executable(nmx_xe_caps_dump tools/nmx_xe_caps_dump.cpp)
target_include_directories(nmx_xe_caps_dump PRIVATE include)

# Unit tests: UAPI ABI & overflow guards + TGL capabilities
add_executable(test_uapi_and_caps tests/test_uapi_and_caps.cpp)
target_include_directories(test_uapi_and_caps PRIVATE include)
add_test(NAME uapi_and_caps COMMAND test_uapi_and_caps)

# Unit tests: PPGTT VM interval map, timeline syncobj, and mmap token safety
add_executable(test_xe_core tests/test_xe_core.cpp)
target_include_directories(test_xe_core PRIVATE include)
add_test(NAME xe_core COMMAND test_xe_core)

# Userspace pure-C IOKit client library for Mesa ANV (replaces libdrm on macOS)
add_library(nmx_xe_client STATIC src/nmx_xe_client.c)
target_include_directories(nmx_xe_client PUBLIC include)
if(APPLE)
  find_library(FW_IOKIT IOKit REQUIRED)
  target_link_libraries(nmx_xe_client PUBLIC ${FW_IOKIT})
endif()

# Unit tests: IOUserClient selector ABI, IOReturn<->errno mapping, client null/open safety
add_executable(test_xe_uc tests/test_xe_uc.cpp)
target_link_libraries(test_xe_uc PRIVATE nmx_xe_client)
add_test(NAME xe_uc COMMAND test_xe_uc)

# Mesa 26.3 ANV KMD backend adapter (maps anv_kmd_backend semantics -> libnmx_xe_client.a)
add_library(nmx_xe_anv_glue STATIC mesa_anv/nmx_xe_anv_glue.c)
target_include_directories(nmx_xe_anv_glue PUBLIC mesa_anv include)
target_link_libraries(nmx_xe_anv_glue PUBLIC nmx_xe_client)

add_executable(test_anv_glue tests/test_anv_glue.cpp)
target_link_libraries(test_anv_glue PRIVATE nmx_xe_anv_glue)
add_test(NAME anv_glue COMMAND test_anv_glue)

# Unit tests: Display v12 HDMI wiring, GMBUS, VBLANK/flip IRQ, EDID RGB sanitizer, PWM backlight
add_executable(test_display12_core tests/test_display12_core.cpp)
target_include_directories(test_display12_core PRIVATE include)
add_test(NAME display12_core COMMAND test_display12_core)

# Unit tests: Tiger Lake 8086:9A49 Gen12 MMIO/GT fuses/PPGTT PTE/CSB/GDRST/CSS firmware header
add_executable(test_tgl_hw tests/test_tgl_hw.cpp)
target_include_directories(test_tgl_hw PRIVATE include)
add_test(NAME tgl_hw COMMAND test_tgl_hw)

# Unit + concurrency stress tests: Gen12 ring buffer, atomic VM_BIND, syncobj ABA, global budget
add_executable(test_xe_stress tests/test_xe_stress.cpp)
target_include_directories(test_xe_stress PRIVATE include)
add_test(NAME xe_stress COMMAND test_xe_stress)

# Unit tests: zero-copy IOSurface <-> nvmtl_vram_rec bridge table
add_executable(test_iosurface_bridge tests/test_iosurface_bridge.cpp)
target_include_directories(test_iosurface_bridge PRIVATE include)
add_test(NAME iosurface_bridge COMMAND test_iosurface_bridge)

# Unit tests: Tiger Lake Gen12 GuC/HuC status & collision-free ELSP/CSB helpers
add_executable(test_elsp_guc tests/test_elsp_guc.cpp)
target_include_directories(test_elsp_guc PRIVATE include)
add_test(NAME elsp_guc COMMAND test_elsp_guc)

# Unit tests: Tiger Lake Gen12 4-level PPGTT/GGTT & RCS0 LRC image builder
add_executable(test_pgtable_lrc tests/test_pgtable_lrc.cpp)
target_include_directories(test_pgtable_lrc PRIVATE include)
add_test(NAME pgtable_lrc COMMAND test_pgtable_lrc)

# Unit tests: Stage 5B end-to-end ELSP submit, split-bank CSB wait & syncobj fence
add_executable(test_submit_engine tests/test_submit_engine.cpp)
target_include_directories(test_submit_engine PRIVATE include)
add_test(NAME submit_engine COMMAND test_submit_engine)

# Unit tests: nvoffload bridge fixes (subclass IMP lookup, ring reservation, resize/format guards)
if(APPLE)
  find_library(FW_FOUNDATION Foundation REQUIRED)
  find_library(FW_METAL Metal REQUIRED)
  find_library(FW_QUARTZCORE QuartzCore REQUIRED)
  find_library(FW_IOSURFACE IOSurface REQUIRED)
  add_executable(test_bridge_logic tests/test_bridge_logic.mm)
  target_compile_options(test_bridge_logic PRIVATE -fobjc-arc)
  target_link_libraries(test_bridge_logic PRIVATE ${FW_FOUNDATION} ${FW_METAL} ${FW_QUARTZCORE} ${FW_IOSURFACE})
  add_test(NAME bridge_logic COMMAND test_bridge_logic)
endif()
