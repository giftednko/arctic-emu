add_library(bridge-device-name INTERFACE)

target_sources(bridge-device-name INTERFACE
  bridge_device_name.hpp
)

target_include_directories(bridge-device-name INTERFACE "${CMAKE_CURRENT_LIST_DIR}")
