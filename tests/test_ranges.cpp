#include <catch2/catch_test_macros.hpp>

#include <vector>

#include "cq/ranges.h"

using cq::Range;
using cq::RangeSet;

static std::vector<Range> to_vec(const RangeSet& s) { return {s.begin(), s.end()}; }

TEST_CASE("RangeSet merges overlapping and adjacent ranges", "[ranges]") {
  RangeSet s;
  s.insert(10, 20);
  s.insert(30, 40);
  CHECK(to_vec(s) == std::vector<Range>{{10, 20}, {30, 40}});
  s.insert(20, 25);  // adjacent to the first
  CHECK(to_vec(s) == std::vector<Range>{{10, 25}, {30, 40}});
  s.insert(24, 31);  // bridges both
  CHECK(to_vec(s) == std::vector<Range>{{10, 40}});
  s.insert(0, 5);
  s.insert(50, 60);
  s.insert(12, 13);  // contained
  CHECK(to_vec(s) == std::vector<Range>{{0, 5}, {10, 40}, {50, 60}});
  s.insert(0, 100);
  CHECK(to_vec(s) == std::vector<Range>{{0, 100}});
  s.insert(7, 7);  // empty insert is a no-op
  CHECK(s.size() == 1);
}

TEST_CASE("RangeSet queries", "[ranges]") {
  RangeSet s;
  CHECK(!s.smallest());
  CHECK(!s.largest());
  s.insert(5, 8);
  s.insert(20, 21);
  CHECK(*s.smallest() == 5);
  CHECK(*s.largest() == 20);
  CHECK(s.contains(5));
  CHECK(s.contains(7));
  CHECK(!s.contains(8));
  CHECK(!s.contains(4));
  CHECK(s.contains(20));
  CHECK(!s.contains(21));
}

TEST_CASE("RangeSet remove_until trims and drops ranges", "[ranges]") {
  RangeSet s;
  s.insert(0, 10);
  s.insert(20, 30);
  s.remove_until(4);
  CHECK(to_vec(s) == std::vector<Range>{{5, 10}, {20, 30}});
  s.remove_until(9);
  CHECK(to_vec(s) == std::vector<Range>{{20, 30}});
  s.remove_until(100);
  CHECK(s.empty());
}

TEST_CASE("RangeSet evicts the smallest range when over capacity", "[ranges]") {
  RangeSet s(3);
  for (uint64_t i = 0; i < 5; ++i) s.insert(i * 10, i * 10 + 1);
  CHECK(to_vec(s) == std::vector<Range>{{20, 21}, {30, 31}, {40, 41}});
}

TEST_CASE("RangeSet remove splits straddling ranges", "[ranges]") {
  RangeSet s;
  s.insert(0, 10);
  s.insert(20, 30);
  s.insert(40, 50);
  s.remove(5, 25);
  CHECK(to_vec(s) == std::vector<Range>{{0, 5}, {25, 30}, {40, 50}});
  s.remove(42, 44);
  CHECK(to_vec(s) == std::vector<Range>{{0, 5}, {25, 30}, {40, 42}, {44, 50}});
  s.remove(30, 40);  // only touches gaps and range ends
  CHECK(to_vec(s) == std::vector<Range>{{0, 5}, {25, 30}, {40, 42}, {44, 50}});
  s.remove(0, 100);
  CHECK(s.empty());
}
