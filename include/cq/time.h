#pragma once

#include <chrono>

namespace cq {

using Clock = std::chrono::steady_clock;
using Instant = Clock::time_point;
using Duration = Clock::duration;

}  // namespace cq
