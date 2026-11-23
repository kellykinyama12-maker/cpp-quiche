#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace cq {

// Half-open range [start, end).
struct Range {
  uint64_t start = 0;
  uint64_t end = 0;
  constexpr uint64_t size() const noexcept { return end - start; }
  friend constexpr bool operator==(const Range&, const Range&) = default;
};

// Ordered set of disjoint, non-adjacent ranges (port of dart_quiche
// `RangeSet`). Unlike the Dart version it is bounded: when an insert would
// exceed `capacity`, the smallest ranges are evicted, matching Rust quiche.
// Peer-driven ACK tracking must never grow without bound.
class RangeSet {
 public:
  explicit RangeSet(size_t capacity = kDefaultCapacity) : capacity_(capacity == 0 ? 1 : capacity) {}

  static constexpr size_t kDefaultCapacity = 512;

  void insert(uint64_t start, uint64_t end);
  // Removes [start, end), splitting a range that straddles either bound.
  void remove(uint64_t start, uint64_t end);
  // Removes every value <= `largest`.
  void remove_until(uint64_t largest);
  void clear() noexcept { ranges_.clear(); }
  bool contains(uint64_t v) const noexcept;

  bool empty() const noexcept { return ranges_.empty(); }
  size_t size() const noexcept { return ranges_.size(); }
  size_t capacity() const noexcept { return capacity_; }
  std::optional<uint64_t> smallest() const noexcept;
  std::optional<uint64_t> largest() const noexcept;

  // Ascending order.
  auto begin() const noexcept { return ranges_.begin(); }
  auto end() const noexcept { return ranges_.end(); }
  // Descending order, as encoded in ACK frames.
  auto rbegin() const noexcept { return ranges_.rbegin(); }
  auto rend() const noexcept { return ranges_.rend(); }

  friend bool operator==(const RangeSet& a, const RangeSet& b) noexcept { return a.ranges_ == b.ranges_; }

 private:
  std::vector<Range> ranges_;
  size_t capacity_;
};

}  // namespace cq
