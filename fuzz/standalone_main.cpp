// Minimal libFuzzer-compatible driver for toolchains without -fsanitize=fuzzer
// (e.g. MinGW GCC). Usage:
//   fuzz_target [--iterations=N] [--seed=S] [file-or-directory ...]
// Every input file is replayed, then N random and mutated inputs are run.
// A crash is reported by the process dying, as with libFuzzer.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

namespace {

std::vector<std::vector<uint8_t>> load(const std::filesystem::path& p) {
  std::vector<std::vector<uint8_t>> out;
  std::error_code ec;
  if (std::filesystem::is_directory(p, ec)) {
    for (const auto& e : std::filesystem::recursive_directory_iterator(p, ec)) {
      if (e.is_regular_file()) {
        auto sub = load(e.path());
        out.insert(out.end(), sub.begin(), sub.end());
      }
    }
  } else if (std::filesystem::is_regular_file(p, ec)) {
    std::ifstream f(p, std::ios::binary);
    out.emplace_back(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  unsigned long long iterations = 10000;
  unsigned long long seed = 0x5eed;
  std::vector<std::vector<uint8_t>> corpus;

  for (int i = 1; i < argc; ++i) {
    if (std::strncmp(argv[i], "--iterations=", 13) == 0) {
      iterations = std::strtoull(argv[i] + 13, nullptr, 10);
    } else if (std::strncmp(argv[i], "--seed=", 7) == 0) {
      seed = std::strtoull(argv[i] + 7, nullptr, 10);
    } else {
      auto inputs = load(argv[i]);
      corpus.insert(corpus.end(), inputs.begin(), inputs.end());
    }
  }

  for (const auto& in : corpus) LLVMFuzzerTestOneInput(in.data(), in.size());

  std::mt19937_64 rng(seed);
  std::vector<uint8_t> buf;
  for (unsigned long long it = 0; it < iterations; ++it) {
    if (!corpus.empty() && (rng() & 1)) {
      buf = corpus[rng() % corpus.size()];
      const size_t edits = 1 + rng() % 8;
      for (size_t e = 0; e < edits; ++e) {
        switch (rng() % 4) {
          case 0:
            if (!buf.empty()) buf[rng() % buf.size()] ^= static_cast<uint8_t>(1u << (rng() % 8));
            break;
          case 1:
            if (!buf.empty()) buf[rng() % buf.size()] = static_cast<uint8_t>(rng());
            break;
          case 2:
            if (!buf.empty()) buf.resize(rng() % buf.size());
            break;
          default:
            buf.insert(buf.begin() + static_cast<std::ptrdiff_t>(buf.empty() ? 0 : rng() % buf.size()),
                       static_cast<uint8_t>(rng()));
            break;
        }
      }
    } else {
      buf.resize(rng() % 1500);
      for (auto& b : buf) b = static_cast<uint8_t>(rng());
    }
    LLVMFuzzerTestOneInput(buf.data(), buf.size());
  }
  std::printf("ran %zu corpus inputs and %llu generated inputs\n", corpus.size(), iterations);
  return 0;
}
