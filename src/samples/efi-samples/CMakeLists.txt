# EFI programs for the tests of the emulated UEFI firmware, built with the regular MSVC toolchain: an EFI image is a
# PE image of another subsystem, without the C runtime.
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
  return()
endif()

# No console subsystem: the samples link as EFI applications.
set(CMAKE_CREATE_CONSOLE_EXE "")

function(add_efi_sample sample)
  add_executable(${sample} ${ARGN} efi_common.c efi.h)
  set_target_properties(${sample} PROPERTIES SUFFIX ".efi" C_STANDARD 11)
  sogen_target_remove_compile_options(${sample} /sdl /GS /EHa)
  target_include_directories(${sample} PRIVATE "${CMAKE_CURRENT_LIST_DIR}")
  target_compile_options(${sample} PRIVATE /GS- /Zl)
  target_link_options(${sample} PRIVATE /SUBSYSTEM:EFI_APPLICATION /ENTRY:efi_main /NODEFAULTLIB /MANIFEST:NO)
  sogen_target_skip_clang_tidy(${sample})
  add_dependencies(efi-samples ${sample})
endfunction()

add_custom_target(efi-samples)

add_efi_sample(efi-test-child efi_test_child.c)
add_efi_sample(efi-hook-sample efi_hook_sample.c)
add_efi_sample(efi-test-app efi_test_app.c efi_test_disk.c efi_test_display.c efi_test_hypervisor.c efi_test_input.c
               efi_test_storage.c efi_test_user.c efi_checks.c efi_checks.h)

# Each file in checks/ is a program of its own that asks the firmware and the machine about one subject.
file(GLOB CHECKS CONFIGURE_DEPENDS checks/*.c)
foreach(source ${CHECKS})
  get_filename_component(name ${source} NAME_WE)
  string(REPLACE "_" "-" sample ${name})
  add_efi_sample(${sample} ${source} efi_checks.c efi_checks.h efi_sata.c efi_sata.h)
endforeach()

# The firmware's tests run these programs, and where they are built none of the tests is skipped for want of them.
if(TARGET uefi-emulator-test)
  add_dependencies(uefi-emulator-test efi-samples)
  target_compile_definitions(uefi-emulator-test PRIVATE SOGEN_HAS_EFI_SAMPLES)
endif()
