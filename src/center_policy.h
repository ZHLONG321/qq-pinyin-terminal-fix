#pragma once
#include <cstdint>

namespace center {
using Stamp = std::uint64_t;
constexpr unsigned limit = 6000;
constexpr unsigned interval = 5 * 60 * 1000;
constexpr Stamp cooldown = 24ull * 60 * 60 * 10000000; // FILETIME units

struct History {
    Stamp birth = 0;
    Stamp previous = 0;
    Stamp hiddenSince = 0;
    unsigned count = 0;

    void sample(Stamp created, unsigned gdi, Stamp tick) {
        if (!created || gdi <= limit) {
            *this = {};
            return;
        }
        if (birth != created || tick - previous >= 2 * interval) *this = {};
        birth = created;
        previous = tick;
        if (count < 3) ++count;
    }
    void visibility(bool hidden, Stamp tick) {
        if (!hidden) hiddenSince = 0;
        else if (!hiddenSince) hiddenSince = tick;
    }
    bool due(Stamp tick) const {
        return count == 3 && hiddenSince && tick - hiddenSince >= 2 * interval;
    }
};

inline bool cooling(Stamp last, Stamp now) {
    return last && (last > now || now - last < cooldown);
}
} // namespace center
