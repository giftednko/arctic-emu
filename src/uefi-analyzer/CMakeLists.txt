file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(uefi-analyzer STATIC ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(uefi-analyzer PRIVATE uefi-emulator backend-selection cli11)

# The window for the machine's display is SDL's, where the build has SDL.
if(SOGEN_ENABLE_SDL3 AND SOGEN_USE_SYSTEM_SDL3 AND NOT EMSCRIPTEN AND NOT ANDROID AND NOT TARGET SDL3::SDL3)
  find_package(SDL3 CONFIG QUIET)
endif()

if(SOGEN_ENABLE_SDL3 AND TARGET SDL3::SDL3)
  target_link_libraries(uefi-analyzer PRIVATE SDL3::SDL3)
  target_compile_definitions(uefi-analyzer PRIVATE SOGEN_HAS_SDL3=1)
endif()
