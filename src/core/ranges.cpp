#include "cq/ranges.h"

#include <algorithm>

namespace cq {

void RangeSet::insert(uint64_t start, uint64_t end) {
  if (start >= end) return;

  // First range whose end reaches `start` (overlapping or adjacent).
  auto first = std::lower_bound(ranges_.begin(), ranges_.end(), start,
                                [](const Range& r, uint64_t v) { return r.end < v; });
  auto last = first;
  while (last != ranges_.end() && last->start <= end) {
    start = std::min(start, last->start);
    end = std::max(end, last->end);
    ++last;
  }
  if (first == last) {
    ranges_.insert(first, Range{start, end});
  } else {
    *first = Range{start, end};
    ranges_.erase(first + 1, last);
  }

  if (ranges_.size() > capacity_) {
    ranges_.erase(ranges_.begin(), ranges_.begin() + static_cast<std::ptrdiff_t>(ranges_.size() - capacity_));
  }
}

void RangeSet::remove(uint64_t start, uint64_t end) {
  if (start >= end) return;
  // First range that ends after `start`.
  auto first = std::lower_bound(ranges_.begin(), ranges_.end(), start,
                                [](const Range& r, uint64_t v) { return r.end <= v; });
  auto last = first;
  std::optional<Range> left;
  std::optional<Range> right;
  while (last != ranges_.end() && last->start < end) {
    if (last->start < start) left = Range{last->start, start};
    if (last->end > end) right = Range{end, last->end};
    ++last;
  }
  if (first == last) return;
  auto pos = ranges_.erase(first, last);
  if (right) pos = ranges_.insert(pos, *right);
  if (left) ranges_.insert(pos, *left);
}

void RangeSet::remove_until(uint64_t largest) {
  auto it = ranges_.begin();
  while (it != ranges_.end() && it->end <= largest + 1) ++it;
  ranges_.erase(ranges_.begin(), it);
  if (!ranges_.empty() && ranges_.front().start <= largest) ranges_.front().start = largest + 1;
}

bool RangeSet::contains(uint64_t v) const noexcept {
  auto it = std::upper_bound(ranges_.begin(), ranges_.end(), v,
                             [](uint64_t x, const Range& r) { return x < r.start; });
  if (it == ranges_.begin()) return false;
  --it;
  return v < it->end;
}

std::optional<uint64_t> RangeSet::smallest() const noexcept {
  if (ranges_.empty()) return std::nullopt;
  return ranges_.front().start;
}

std::optional<uint64_t> RangeSet::largest() const noexcept {
  if (ranges_.empty()) return std::nullopt;
  return ranges_.back().end - 1;
}

}  // namespace cq
