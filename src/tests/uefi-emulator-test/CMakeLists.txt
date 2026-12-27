file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_executable(uefi-emulator-test ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(uefi-emulator-test PRIVATE
  gtest
  gtest_main
  uefi-emulator
  code-signing
  tpm
  backend-selection
)

# The engine itself is asked as well: about the modes of the processor the firmware does not use (processor_modes_test.cpp),
# about how it counts (processor_count_test.cpp), and about what no program can tell from inside (engine_test.cpp).
if(SOGEN_ENABLE_UNICORN)
  target_link_libraries(uefi-emulator-test PRIVATE unicorn)
endif()

add_test(NAME uefi-emulator-test COMMAND uefi-emulator-test WORKING_DIRECTORY "$<TARGET_FILE_DIR:uefi-emulator-test>")
# A machine that hangs is a failure and not a build that never ends.
set_tests_properties(uefi-emulator-test PROPERTIES TIMEOUT 600)

sogen_targets_set_folder("tests" uefi-emulator-test)
