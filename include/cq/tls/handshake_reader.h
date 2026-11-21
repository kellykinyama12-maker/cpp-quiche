#pragma once

// Reassembles one encryption level's CRYPTO stream (RFC 9000 section 19.6)
// and splits it into complete TLS handshake messages. This replaces the
// dart_quiche pattern of parsing whatever bytes are contiguous (see
// docs/dart-quiche-defects.md, D6).

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "cq/bytes.h"
#include "cq/ranges.h"
#include "cq/tls/messages.h"

namespace cq::tls {

struct HandshakeMessage {
  HandshakeType type;
  Bytes body;  // after the 4-byte header
  Bytes raw;   // header and body, as hashed into the transcript
};

class HandshakeReader {
 public:
  // `max_buffered` bounds how far past the read position data is accepted
  // (RFC 9000 section 7.5 requires at least 4096). `max_message` bounds a
  // single handshake message.
  HandshakeReader() noexcept : HandshakeReader(64 * 1024, 64 * 1024) {}
  explicit HandshakeReader(size_t max_buffered, size_t max_message = 64 * 1024) noexcept
      : max_buffered_(max_buffered), max_message_(max_message) {}

  // Adds CRYPTO frame data. Duplicates and overlaps are ignored; data beyond
  // the buffer limit fails with CryptoBufferExceeded.
  Status add(uint64_t offset, Bytes data);

  // Next complete message, or nullopt if more data is needed. Fails with
  // CryptoBufferExceeded for a message larger than `max_message`. The
  // returned spans stay valid until the next add() or next() call.
  Result<std::optional<HandshakeMessage>> next();

  // True if bytes have been received that are not part of a returned message.
  bool has_partial_data() const noexcept { return contiguous_ > read_ || !pending_.empty(); }
  uint64_t read_offset() const noexcept { return base_ + read_; }

 private:
  void compact();

  size_t max_buffered_;
  size_t max_message_;
  std::vector<uint8_t> buf_;  // stream bytes starting at offset base_
  uint64_t base_ = 0;
  size_t read_ = 0;        // consumed by next()
  size_t contiguous_ = 0;  // [0, contiguous_) has been received
  RangeSet pending_;       // received ranges beyond contiguous_ (absolute offsets)
};

}  // namespace cq::tls
