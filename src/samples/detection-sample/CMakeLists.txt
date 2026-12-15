if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
  return()
endif()

add_executable(detection-sample main.cpp)

target_link_libraries(detection-sample PRIVATE iphlpapi advapi32 user32)

sogen_target_skip_clang_tidy(detection-sample)
