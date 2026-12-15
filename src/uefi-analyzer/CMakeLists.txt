file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(uefi-analyzer STATIC ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(uefi-analyzer PRIVATE uefi-emulator backend-selection cli11)
