file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(uefi-emulator ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(uefi-emulator
  PUBLIC emulator posix-emulator
  PRIVATE code-signing sogen-version tpm
)

target_include_directories(uefi-emulator INTERFACE "${CMAKE_CURRENT_LIST_DIR}")

sogen_strip_target(uefi-emulator)
