file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(code-signing ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(code-signing PUBLIC sogen_mbedtls)

target_include_directories(code-signing INTERFACE "${CMAKE_CURRENT_LIST_DIR}")

sogen_strip_target(code-signing)
