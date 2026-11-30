#pragma once

// QUIC streams and the per-connection stream table: stream-ID rules, stream
// limits (MAX_STREAMS), scheduling sets and completed-stream collection
// (RFC 9000 sections 2.1, 4.6). Port of dart_quiche `Stream` and `StreamMap`
// (`stream.dart`). Unlike the Dart connection (defect D9), stream limits are
// enforced and collected streams are never recreated.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <unordered_map>
#include <vector>

#include "cq/error.h"
#include "cq/ranges.h"
#include "cq/stream/recv_buf.h"
#include "cq/stream/send_buf.h"
#include "cq/wire/transport_params.h"

namespace cq::stream {

// dart_quiche and quiche use 127 internally; HTTP/3 maps RFC 9218 urgencies
// onto it.
inline constexpr uint8_t kDefaultUrgency = 127;

constexpr bool is_bidi(uint64_t id) noexcept { return (id & 0x2) == 0; }
constexpr bool is_local(uint64_t id, bool is_server) noexcept { return (id & 0x1) == (is_server ? 1u : 0u); }

class Stream {
 public:
  Stream(uint64_t id, uint64_t max_rx_data, uint64_t max_tx_data, bool local, uint64_t max_window, uint64_t seq);

  uint64_t id() const noexcept { return id_; }
  bool bidi() const noexcept { return bidi_; }
  bool local() const noexcept { return local_; }
  uint8_t urgency() const noexcept { return urgency_; }
  bool incremental() const noexcept { return incremental_; }

  bool is_readable() const noexcept { return recv.ready(); }
  bool is_writable() const noexcept {
    return !send.is_shutdown() && !send.is_fin() && !send.is_stopped() &&
           send.off_back() + send_lowat < send.max_off();
  }
  bool is_flushable() const noexcept { return send.has_pending(); }
  bool is_complete() const noexcept {
    if (bidi_) return recv.is_complete() && send.is_complete();
    if (local_) return send.is_complete();
    return recv.is_complete();
  }

  RecvBuf recv;
  SendBuf send;
  // Writable only while more than this many bytes of credit remain.
  uint64_t send_lowat = 1;

 private:
  friend class StreamMap;
  uint64_t id_;
  uint64_t seq_;
  bool bidi_;
  bool local_;
  uint8_t urgency_ = kDefaultUrgency;
  bool incremental_ = true;
  // Which StreamMap scheduling sets hold this stream (StreamMap::kIn*), so
  // an unchanged membership costs no tree search.
  mutable uint8_t member_ = 0;
};

class StreamMap {
 public:
  StreamMap(uint64_t max_streams_bidi, uint64_t max_streams_uni, uint64_t max_stream_window = kMaxStreamWindow);

  Stream* get(uint64_t id) noexcept;
  // Returns the stream, creating it (and implicitly opening lower IDs of the
  // same type) if needed. Errors: Done for a collected stream, InvalidState
  // when `local` does not match the ID's initiator, StreamLimit past the
  // relevant MAX_STREAMS.
  Result<Stream*> get_or_create(uint64_t id, const wire::TransportParams& local_params,
                                const wire::TransportParams& peer_params, bool local, bool is_server);

  // Scheduling sets, ordered by urgency, then non-incremental streams by ID,
  // then incremental streams in round-robin order.
  void set_readable(const Stream& s, bool on);
  void set_writable(const Stream& s, bool on);
  void set_flushable(const Stream& s, bool on);
  std::optional<uint64_t> peek_flushable() const noexcept;
  // Moves an incremental stream behind its peers of the same urgency after it
  // was given a turn, so equal-urgency incremental streams share the wire
  // round-robin (dart_quiche fixes each stream's position at creation, D13).
  void rotate_flushable(Stream& s);
  void set_priority(Stream& s, uint8_t urgency, bool incremental);
  std::vector<uint64_t> readable() const;
  std::vector<uint64_t> writable() const;
  bool has_readable() const noexcept { return !readable_.empty(); }
  bool has_flushable() const noexcept { return !flushable_.empty(); }

  // Streams with control frames pending.
  void set_almost_full(uint64_t id, bool on);
  void set_blocked(uint64_t id, std::optional<uint64_t> off);
  void set_reset(uint64_t id, std::optional<std::pair<uint64_t, uint64_t>> code_and_final_size);
  void set_stopped(uint64_t id, std::optional<uint64_t> code);
  const std::set<uint64_t>& almost_full() const noexcept { return almost_full_; }
  const std::map<uint64_t, uint64_t>& blocked() const noexcept { return blocked_; }
  const std::map<uint64_t, std::pair<uint64_t, uint64_t>>& resets() const noexcept { return reset_; }
  const std::map<uint64_t, uint64_t>& stopped() const noexcept { return stopped_; }

  // Peer limits on locally opened streams (MAX_STREAMS received).
  void update_peer_max_streams_bidi(uint64_t v) noexcept;
  void update_peer_max_streams_uni(uint64_t v) noexcept;
  uint64_t peer_streams_left_bidi() const noexcept { return peer_max_bidi_ - local_opened_bidi_; }
  uint64_t peer_streams_left_uni() const noexcept { return peer_max_uni_ - local_opened_uni_; }

  // Local limits on peer-opened streams. Credit grows only as streams are
  // collected, so the peer's concurrency stays bounded.
  uint64_t max_streams_bidi() const noexcept { return local_max_bidi_; }
  uint64_t max_streams_uni() const noexcept { return local_max_uni_; }
  uint64_t max_streams_bidi_next() const noexcept { return local_max_bidi_next_; }
  uint64_t max_streams_uni_next() const noexcept { return local_max_uni_next_; }
  bool should_update_max_streams_bidi() const noexcept;
  bool should_update_max_streams_uni() const noexcept;
  void update_max_streams_bidi() noexcept { local_max_bidi_ = local_max_bidi_next_; }
  void update_max_streams_uni() noexcept { local_max_uni_ = local_max_uni_next_; }

  // Drops a complete stream and, for peer streams, grants one more.
  void collect(uint64_t id);
  bool is_collected(uint64_t id) const noexcept;
  size_t size() const noexcept { return streams_.size(); }
  bool contains(uint64_t id) const noexcept { return streams_.contains(id); }
  const Stream* find(uint64_t id) const noexcept {
    auto it = streams_.find(id);
    return it == streams_.end() ? nullptr : it->second.get();
  }

 private:
  struct Key {
    uint8_t urgency;
    bool incremental;
    uint64_t seq;
    uint64_t id;
  };
  struct KeyLess {
    bool operator()(const Key& a, const Key& b) const noexcept;
  };
  // A sorted vector: a connection schedules few streams at once, so inserts
  // and erases are short moves with no allocation (a std::set allocated a
  // node per change, several per request). A stream is in a set at most
  // once, under its current key.
  class KeySet {
   public:
    void insert(const Key& k) {
      auto it = std::lower_bound(v_.begin(), v_.end(), k, KeyLess{});
      if (it == v_.end() || it->id != k.id) v_.insert(it, k);
    }
    void erase(const Key& k) {
      auto it = std::lower_bound(v_.begin(), v_.end(), k, KeyLess{});
      if (it != v_.end() && it->id == k.id) v_.erase(it);
    }
    auto begin() const noexcept { return v_.begin(); }
    auto end() const noexcept { return v_.end(); }
    bool empty() const noexcept { return v_.empty(); }
    size_t size() const noexcept { return v_.size(); }

   private:
    std::vector<Key> v_;
  };

  static Key key_of(const Stream& s) noexcept { return Key{s.urgency_, s.incremental_, s.seq_, s.id_}; }
  static constexpr uint8_t kInReadable = 1, kInWritable = 2, kInFlushable = 4;
  static void set_member(KeySet& set, uint8_t bit, const Stream& s, bool on);

  std::unordered_map<uint64_t, std::unique_ptr<Stream>> streams_;
  // Collected stream sequence numbers (id >> 2), per stream type (id & 3).
  // Ranges merge as streams finish, and gaps are bounded by the open-stream
  // limit, so these stay small without eviction.
  std::array<RangeSet, 4> collected_;

  uint64_t peer_max_bidi_ = 0;
  uint64_t peer_max_uni_ = 0;
  uint64_t peer_opened_bidi_ = 0;
  uint64_t peer_opened_uni_ = 0;
  uint64_t local_max_bidi_;
  uint64_t local_max_bidi_next_;
  uint64_t local_max_uni_;
  uint64_t local_max_uni_next_;
  uint64_t local_opened_bidi_ = 0;
  uint64_t local_opened_uni_ = 0;

  KeySet readable_;
  KeySet writable_;
  KeySet flushable_;
  std::set<uint64_t> almost_full_;
  std::map<uint64_t, uint64_t> blocked_;
  std::map<uint64_t, std::pair<uint64_t, uint64_t>> reset_;
  std::map<uint64_t, uint64_t> stopped_;

  uint64_t max_stream_window_;
  uint64_t seq_counter_ = 0;
};

}  // namespace cq::stream
