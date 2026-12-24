#include <gtest/gtest.h>
#include <backend_selection.hpp>
#include <memory/memory_manager.hpp>
#include <module/module_mapping.hpp>
#include <utils/io.hpp>
#include <chrono>
#include <cstdlib>
#include <cstring>

namespace sogen::test
{
    namespace
    {
        std::vector<std::byte> read_image(const char* path)
        {
            std::vector<std::byte> data{};

            if (!utils::io::read_file(path, &data))
            {
                throw std::runtime_error("Cannot read retained image");
            }

            return data;
        }
    }

    TEST(UnicornRamReuseTest, RetainedImageMapsWithColdPagesWhenRequested)
    {
        const auto* image = std::getenv("SOGEN_MAP_CONTROL_IMAGE");

        if (!image)
        {
            GTEST_SKIP() << "No retained image selected";
        }

        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        ASSERT_TRUE(memory.allocate_memory(0x180000000, 0x1000, memory_permission::read_write));
        ASSERT_TRUE(memory.enable_working_set_watch());

        const auto started = std::chrono::steady_clock::now();

        const auto module = map_module_from_data<uint64_t>(
            memory, read_image(image), image, windows_path{u"C:\\fixture\\mapping-control.dll"}
        );

        const auto mapped = std::chrono::steady_clock::now();

        EXPECT_GT(module.size_of_image, 0u);
        EXPECT_EQ(memory.read_memory<uint16_t>(module.image_base), 0x5a4du);

        RecordProperty("map_seconds", std::chrono::duration<double>(mapped - started).count());
        RecordProperty("image_bytes", std::to_string(module.size_of_image));

        ASSERT_TRUE(unmap_module(memory, module));

        uint16_t word{};
        EXPECT_FALSE(memory.try_read_memory(module.image_base, &word, sizeof(word)));
    }

    TEST(UnicornRamReuseTest, ShuffledPagesAndMmioKeepAddressAndPermissionBoundaries)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        constexpr uint64_t base = 0x3000000;
        constexpr uint64_t pages = 257;
        constexpr uint64_t stride = 0x2000;

        for (uint64_t i = 0; i < pages; ++i)
        {
            const auto page = (i * 73) % pages;
            const auto address = base + page * stride;

            ASSERT_TRUE(memory.allocate_memory(address, 0x1000, memory_permission::read_write));

            emu->write_memory<uint64_t>(address, page + 1);
        }

        uint64_t io_value = 0x1234;
        const auto io_base = base + 0x1000;

        ASSERT_TRUE(memory.allocate_mmio(
            io_base,
            0x1000,
            [&io_value](uint64_t offset, void* data, size_t size) {
                ASSERT_LE(offset + size, sizeof(io_value));

                std::memcpy(data, reinterpret_cast<const uint8_t*>(&io_value) + offset, size);
            },
            [&io_value](uint64_t offset, const void* data, size_t size) {
                ASSERT_LE(offset + size, sizeof(io_value));

                std::memcpy(reinterpret_cast<uint8_t*>(&io_value) + offset, data, size);
            }
        ));

        ASSERT_TRUE(memory.protect_memory(base + 17 * stride, 0x1000, memory_permission::read));

        EXPECT_EQ(
            memory.get_region_info(base + 17 * stride).permissions, nt_memory_permission{memory_permission::read}
        );

        ASSERT_TRUE(memory.release_memory(base + 31 * stride, 0));
        ASSERT_TRUE(memory.allocate_memory(base + 31 * stride, 0x1000, memory_permission::read_write));

        for (uint64_t page = 0; page < pages; ++page)
        {
            EXPECT_EQ(emu->read_memory<uint64_t>(base + page * stride), page == 31 ? 0 : page + 1);
        }

        EXPECT_EQ(emu->read_memory<uint64_t>(io_base), 0x1234u);

        emu->write_memory<uint64_t>(io_base, 0x5678);
        EXPECT_EQ(io_value, 0x5678u);

        for (uint64_t page = 0; page < pages; ++page)
        {
            ASSERT_TRUE(memory.release_memory(base + page * stride, 0));
        }

        EXPECT_EQ(emu->read_memory<uint64_t>(io_base), 0x5678u);
        ASSERT_TRUE(memory.release_memory(io_base, 0));
    }

    TEST(UnicornRamReuseTest, FragmentedMappingsPreserveSurvivorsAndClearReusedPages)
    {
        auto emu = create_x86_64_emulator(backend_type::unicorn);
        memory_manager memory{*emu};

        constexpr uint64_t base = 0x1000000;
        constexpr uint64_t page_size = 0x1000;
        constexpr uint64_t pages = 4096;

        ASSERT_TRUE(memory.allocate_memory(base, pages * page_size, memory_permission::read_write, true));

        for (uint64_t i = 0; i < pages; ++i)
        {
            const auto address = base + i * page_size;
            ASSERT_TRUE(memory.commit_memory(address, page_size, memory_permission::read_write));

            emu->write_memory(address, i + 1);
        }

        for (uint64_t i = 0; i < pages; i += 128)
        {
            const auto address = base + i * page_size;
            ASSERT_TRUE(memory.decommit_memory(address, page_size));

            uint64_t value{};
            ASSERT_FALSE(emu->try_read_memory(address, &value, sizeof(value)));
        }

        for (uint64_t i = pages; i != 0; i -= 128)
        {
            const auto address = base + (i - 128) * page_size;
            ASSERT_TRUE(memory.commit_memory(address, page_size, memory_permission::read_write));
            EXPECT_EQ(emu->read_memory<uint64_t>(address), 0u);
        }

        for (uint64_t i = 0; i < pages; ++i)
        {
            EXPECT_EQ(emu->read_memory<uint64_t>(base + i * page_size), i % 128 == 0 ? 0 : i + 1);
        }

        ASSERT_TRUE(memory.release_memory(base, 0));

        uint64_t value{};
        EXPECT_FALSE(emu->try_read_memory(base, &value, sizeof(value)));
    }
}
