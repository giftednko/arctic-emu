file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(tpm ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(tpm PUBLIC emulator-common PRIVATE sogen_mbedx509 sogen_mbedcrypto)

target_include_directories(tpm INTERFACE "${CMAKE_CURRENT_LIST_DIR}")
