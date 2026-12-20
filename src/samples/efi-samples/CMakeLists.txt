# EFI programs for the tests of the emulated UEFI firmware, built with the regular MSVC toolchain: an EFI image is a
# PE image of another subsystem, without the C runtime.
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
  return()
endif()

# No console subsystem: the samples link as EFI applications.
set(CMAKE_CREATE_CONSOLE_EXE "")

foreach(sample efi-test-app efi-test-child efi-hook-sample)
  string(REPLACE "-" "_" source ${sample})
  add_executable(${sample} ${source}.c efi_common.c efi.h)
  set_target_properties(${sample} PROPERTIES SUFFIX ".efi" C_STANDARD 11)
  sogen_target_remove_compile_options(${sample} /sdl /GS /EHa)
  target_compile_options(${sample} PRIVATE /GS- /Zl)
  target_link_options(${sample} PRIVATE /SUBSYSTEM:EFI_APPLICATION /ENTRY:efi_main /NODEFAULTLIB /MANIFEST:NO)
  sogen_target_skip_clang_tidy(${sample})
endforeach()

target_sources(efi-test-app PRIVATE efi_test_disk.c efi_test_display.c efi_test_hypervisor.c efi_test_input.c efi_test_storage.c
                                    efi_test_user.c)
