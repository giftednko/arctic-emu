# A kernel driver for the kernel driver tests, built with the regular MSVC toolchain (no WDK needed): the
# ntoskrnl.exe import library comes from ntoskrnl.def.
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
  return()
endif()

set(NTOSKRNL_IMPORT_LIBRARY ${CMAKE_CURRENT_BINARY_DIR}/ntoskrnl.lib)
add_custom_command(
  OUTPUT ${NTOSKRNL_IMPORT_LIBRARY}
  COMMAND ${CMAKE_AR} /nologo /def:${CMAKE_CURRENT_SOURCE_DIR}/ntoskrnl.def /machine:x64 /out:${NTOSKRNL_IMPORT_LIBRARY}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/ntoskrnl.def
  VERBATIM
)
# The kernel's interface to the TPM, which the driver asks about the platform's security.
set(TBS_IMPORT_LIBRARY ${CMAKE_CURRENT_BINARY_DIR}/tbs.lib)
add_custom_command(
  OUTPUT ${TBS_IMPORT_LIBRARY}
  COMMAND ${CMAKE_AR} /nologo /def:${CMAKE_CURRENT_SOURCE_DIR}/tbs.def /machine:x64 /out:${TBS_IMPORT_LIBRARY}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tbs.def
  VERBATIM
)
# The kernel's cryptography, for hashes and for the verification of signatures.
set(CNG_IMPORT_LIBRARY ${CMAKE_CURRENT_BINARY_DIR}/cng.lib)
add_custom_command(
  OUTPUT ${CNG_IMPORT_LIBRARY}
  COMMAND ${CMAKE_AR} /nologo /def:${CMAKE_CURRENT_SOURCE_DIR}/cng.def /machine:x64 /out:${CNG_IMPORT_LIBRARY}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/cng.def
  VERBATIM
)
# Code integrity, which verifies the signatures of files.
set(CI_IMPORT_LIBRARY ${CMAKE_CURRENT_BINARY_DIR}/ci.lib)
add_custom_command(
  OUTPUT ${CI_IMPORT_LIBRARY}
  COMMAND ${CMAKE_AR} /nologo /def:${CMAKE_CURRENT_SOURCE_DIR}/ci.def /machine:x64 /out:${CI_IMPORT_LIBRARY}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/ci.def
  VERBATIM
)
add_custom_target(
  test-driver-imports DEPENDS ${NTOSKRNL_IMPORT_LIBRARY} ${TBS_IMPORT_LIBRARY} ${CNG_IMPORT_LIBRARY}
                              ${CI_IMPORT_LIBRARY}
)

# No console subsystem: the driver links as a native image.
set(CMAKE_CREATE_CONSOLE_EXE "")

add_executable(test-driver test_driver.c hypervisor.c)
add_dependencies(test-driver test-driver-imports)
set_target_properties(test-driver PROPERTIES SUFFIX ".sys" C_STANDARD 11)
sogen_target_remove_compile_options(test-driver /sdl /GS /EHa)
target_compile_options(test-driver PRIVATE /GS- /Zl)
target_link_libraries(test-driver PRIVATE ${NTOSKRNL_IMPORT_LIBRARY} ${TBS_IMPORT_LIBRARY} ${CNG_IMPORT_LIBRARY} ${CI_IMPORT_LIBRARY})
target_link_options(test-driver PRIVATE /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO)

sogen_target_skip_clang_tidy(test-driver)

# The same driver, linked to be checked on every load (/INTEGRITYCHECK). The kernel takes callbacks for handles only
# from such an image.
add_executable(test-driver-ic test_driver.c hypervisor.c)
add_dependencies(test-driver-ic test-driver-imports)
set_target_properties(test-driver-ic PROPERTIES SUFFIX ".sys" C_STANDARD 11)
sogen_target_remove_compile_options(test-driver-ic /sdl /GS /EHa)
target_compile_options(test-driver-ic PRIVATE /GS- /Zl)
target_link_libraries(test-driver-ic PRIVATE ${NTOSKRNL_IMPORT_LIBRARY} ${TBS_IMPORT_LIBRARY} ${CNG_IMPORT_LIBRARY} ${CI_IMPORT_LIBRARY})
target_link_options(
  test-driver-ic PRIVATE /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO /INTEGRITYCHECK
)

sogen_target_skip_clang_tidy(test-driver-ic)

# The same driver with code that can be written, which memory integrity (HVCI) does not let load.
add_executable(test-driver-wx test_driver.c hypervisor.c)
add_dependencies(test-driver-wx test-driver-imports)
set_target_properties(test-driver-wx PROPERTIES SUFFIX ".sys" C_STANDARD 11)
sogen_target_remove_compile_options(test-driver-wx /sdl /GS /EHa)
target_compile_options(test-driver-wx PRIVATE /GS- /Zl)
target_link_libraries(test-driver-wx PRIVATE ${NTOSKRNL_IMPORT_LIBRARY} ${TBS_IMPORT_LIBRARY} ${CNG_IMPORT_LIBRARY} ${CI_IMPORT_LIBRARY})
target_link_options(
  test-driver-wx PRIVATE /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO /SECTION:.text,ERW
)

sogen_target_skip_clang_tidy(test-driver-wx)
