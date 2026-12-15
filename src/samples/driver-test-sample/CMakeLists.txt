if(NOT WIN)
  return()
endif()

add_executable(driver-test-sample main.cpp)

sogen_target_skip_clang_tidy(driver-test-sample)
