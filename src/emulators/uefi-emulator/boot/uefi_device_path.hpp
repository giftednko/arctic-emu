#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::uefi
{
    // The text of a device path's node, and of a path's nodes without the end of the path (UEFI 2.10, 10.6).
    std::u16string device_node_to_text(std::span<const std::byte> node);
    std::u16string device_path_to_text(std::span<const std::byte> path);

    // Whether nodes of a path are there one behind the other, with the end of the whole path behind them.
    bool is_device_path(std::span<const std::byte> data);

    // The node a text stands for, and the nodes of a path's text. What is no name of a node is the name of a file.
    std::vector<std::byte> text_to_device_node(std::u16string_view text);
    std::vector<std::byte> text_to_device_path(std::u16string_view text);
}
