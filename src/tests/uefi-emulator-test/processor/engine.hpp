#pragma once

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4505)
#endif

#ifdef __clang__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#include <unicorn/unicorn.h>

#ifdef __clang__
#pragma GCC diagnostic pop
#endif

#ifdef _MSC_VER
#pragma warning(pop)
#endif

#include <stdexcept>

namespace sogen::test
{
    inline void must(const uc_err error)
    {
        if (error != UC_ERR_OK)
        {
            throw std::runtime_error(uc_strerror(error));
        }
    }
}
