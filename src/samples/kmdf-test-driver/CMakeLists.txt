# A driver for the Kernel-Mode Driver Framework for the kernel driver tests, built with the regular MSVC toolchain (no
# WDK needed): the import libraries for ntoskrnl.exe and for the framework's loader come from the .def files.
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
  return()
endif()

set(KMDF_NTOSKRNL_IMPORT_LIBRARY ${CMAKE_CURRENT_BINARY_DIR}/ntoskrnl.lib)
set(KMDF_WDFLDR_IMPORT_LIBRARY ${CMAKE_CURRENT_BINARY_DIR}/wdfldr.lib)
add_custom_command(
  OUTPUT ${KMDF_NTOSKRNL_IMPORT_LIBRARY}
  COMMAND ${CMAKE_AR} /nologo /def:${CMAKE_CURRENT_SOURCE_DIR}/ntoskrnl.def /machine:x64 /out:${KMDF_NTOSKRNL_IMPORT_LIBRARY}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/ntoskrnl.def
  VERBATIM
)
add_custom_command(
  OUTPUT ${KMDF_WDFLDR_IMPORT_LIBRARY}
  COMMAND ${CMAKE_AR} /nologo /def:${CMAKE_CURRENT_SOURCE_DIR}/wdfldr.def /machine:x64 /out:${KMDF_WDFLDR_IMPORT_LIBRARY}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/wdfldr.def
  VERBATIM
)
add_custom_target(kmdf-test-driver-imports DEPENDS ${KMDF_NTOSKRNL_IMPORT_LIBRARY} ${KMDF_WDFLDR_IMPORT_LIBRARY})

# No console subsystem: the driver links as a native image.
set(CMAKE_CREATE_CONSOLE_EXE "")

add_executable(kmdf-test-driver kmdf_test_driver.c)
add_dependencies(kmdf-test-driver kmdf-test-driver-imports)
set_target_properties(kmdf-test-driver PROPERTIES SUFFIX ".sys" C_STANDARD 11)
sogen_target_remove_compile_options(kmdf-test-driver /sdl /GS /EHa)
target_compile_options(kmdf-test-driver PRIVATE /GS- /Zl)
target_link_libraries(kmdf-test-driver PRIVATE ${KMDF_NTOSKRNL_IMPORT_LIBRARY} ${KMDF_WDFLDR_IMPORT_LIBRARY})
target_link_options(kmdf-test-driver PRIVATE /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /MANIFEST:NO)

sogen_target_skip_clang_tidy(kmdf-test-driver)
