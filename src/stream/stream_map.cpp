#include "cq/stream/stream_map.h"

#include <algorithm>
#include <cstdint>

#include "cq/wire/frame.h"

namespace cq::stream {

Stream::Stream(uint64_t id, uint64_t max_rx_data, uint64_t max_tx_data, bool local, uint64_t max_window,
               uint64_t seq)
    : recv(max_rx_data, max_window), send(max_tx_data), id_(id), seq_(seq), bidi_(is_bidi(id)), local_(local) {}

bool StreamMap::KeyLess::operator()(const Key& a, const Key& b) const noexcept {
  if (a.id == b.id) return false;
  if (a.urgency != b.urgency) return a.urgency < b.urgency;
  if (a.incremental != b.incremental) return !a.incremental;
  if (!a.incremental) return a.id < b.id;
  if (a.seq != b.seq) return a.seq < b.seq;
  return a.id < b.id;
}

StreamMap::StreamMap(uint64_t max_streams_bidi, uint64_t max_streams_uni, uint64_t max_stream_window)
    : collected_{RangeSet(SIZE_MAX), RangeSet(SIZE_MAX), RangeSet(SIZE_MAX), RangeSet(SIZE_MAX)},
      local_max_bidi_(max_streams_bidi),
      local_max_bidi_next_(max_streams_bidi),
      local_max_uni_(max_streams_uni),
      local_max_uni_next_(max_streams_uni),
      max_stream_window_(max_stream_window) {}

Stream* StreamMap::get(uint64_t id) noexcept {
  auto it = streams_.find(id);
  return it == streams_.end() ? nullptr : it->second.get();
}

bool StreamMap::is_collected(uint64_t id) const noexcept { return collected_[id & 0x3].contains(id >> 2); }

Result<Stream*> StreamMap::get_or_create(uint64_t id, const wire::TransportParams& local_params,
                                         const wire::TransportParams& peer_params, bool local, bool is_server) {
  if (Stream* s = get(id)) return s;
  if (id > kMaxVarint) return fail(Error::InvalidState);
  if (is_collected(id)) return fail(Error::Done);
  if (local != is_local(id, is_server)) return fail(Error::InvalidState);

  const bool bidi = is_bidi(id);
  uint64_t max_rx = 0;
  uint64_t max_tx = 0;
  if (local && bidi) {
    max_rx = local_params.initial_max_stream_data_bidi_local;
    max_tx = peer_params.initial_max_stream_data_bidi_remote;
  } else if (local) {
    max_tx = peer_params.initial_max_stream_data_uni;
  } else if (bidi) {
    max_rx = local_params.initial_max_stream_data_bidi_remote;
    max_tx = peer_params.initial_max_stream_data_bidi_local;
  } else {
    max_rx = local_params.initial_max_stream_data_uni;
  }

  const uint64_t opened = (id >> 2) + 1;
  uint64_t& count = local ? (bidi ? local_opened_bidi_ : local_opened_uni_)
                          : (bidi ? peer_opened_bidi_ : peer_opened_uni_);
  const uint64_t limit = local ? (bidi ? peer_max_bidi_ : peer_max_uni_) : (bidi ? local_max_bidi_ : local_max_uni_);
  const uint64_t n = std::max(count, opened);
  if (n > limit) return fail(Error::StreamLimit);
  count = n;

  auto stream = std::make_unique<Stream>(id, max_rx, max_tx, local, max_stream_window_, seq_counter_++);
  Stream* s = stream.get();
  streams_.emplace(id, std::move(stream));
  if (s->is_writable()) set_member(writable_, kInWritable, *s, true);
  return s;
}

void StreamMap::set_member(KeySet& set, uint8_t bit, const Stream& s, bool on) {
  if (((s.member_ & bit) != 0) == on) return;
  if (on) {
    set.insert(key_of(s));
    s.member_ |= bit;
  } else {
    set.erase(key_of(s));
    s.member_ &= static_cast<uint8_t>(~bit);
  }
}

void StreamMap::set_readable(const Stream& s, bool on) { set_member(readable_, kInReadable, s, on); }
void StreamMap::set_writable(const Stream& s, bool on) { set_member(writable_, kInWritable, s, on); }
void StreamMap::set_flushable(const Stream& s, bool on) { set_member(flushable_, kInFlushable, s, on); }

std::optional<uint64_t> StreamMap::peek_flushable() const noexcept {
  if (flushable_.empty()) return std::nullopt;
  return flushable_.begin()->id;
}

void StreamMap::rotate_flushable(Stream& s) {
  if (!s.incremental_) return;
  const bool was = (s.member_ & kInFlushable) != 0;
  if (was) flushable_.erase(key_of(s));
  s.seq_ = seq_counter_++;
  if (was) flushable_.insert(key_of(s));
}

void StreamMap::set_priority(Stream& s, uint8_t urgency, bool incremental) {
  if (s.urgency_ == urgency && s.incremental_ == incremental) return;
  const bool r = (s.member_ & kInReadable) != 0;
  const bool w = (s.member_ & kInWritable) != 0;
  const bool f = (s.member_ & kInFlushable) != 0;
  if (r) readable_.erase(key_of(s));
  if (w) writable_.erase(key_of(s));
  if (f) flushable_.erase(key_of(s));
  s.urgency_ = urgency;
  s.incremental_ = incremental;
  if (r) readable_.insert(key_of(s));
  if (w) writable_.insert(key_of(s));
  if (f) flushable_.insert(key_of(s));
}

std::vector<uint64_t> StreamMap::readable() const {
  std::vector<uint64_t> out;
  out.reserve(readable_.size());
  for (const Key& k : readable_) out.push_back(k.id);
  return out;
}

std::vector<uint64_t> StreamMap::writable() const {
  std::vector<uint64_t> out;
  out.reserve(writable_.size());
  for (const Key& k : writable_) out.push_back(k.id);
  return out;
}

void StreamMap::set_almost_full(uint64_t id, bool on) {
  if (on) {
    almost_full_.insert(id);
  } else {
    almost_full_.erase(id);
  }
}

void StreamMap::set_blocked(uint64_t id, std::optional<uint64_t> off) {
  if (off) {
    blocked_[id] = *off;
  } else {
    blocked_.erase(id);
  }
}

void StreamMap::set_reset(uint64_t id, std::optional<std::pair<uint64_t, uint64_t>> code_and_final_size) {
  if (code_and_final_size) {
    reset_[id] = *code_and_final_size;
  } else {
    reset_.erase(id);
  }
}

void StreamMap::set_stopped(uint64_t id, std::optional<uint64_t> code) {
  if (code) {
    stopped_[id] = *code;
  } else {
    stopped_.erase(id);
  }
}

void StreamMap::update_peer_max_streams_bidi(uint64_t v) noexcept { peer_max_bidi_ = std::max(peer_max_bidi_, v); }
void StreamMap::update_peer_max_streams_uni(uint64_t v) noexcept { peer_max_uni_ = std::max(peer_max_uni_, v); }

bool StreamMap::should_update_max_streams_bidi() const noexcept {
  return local_max_bidi_next_ != local_max_bidi_ && local_max_bidi_next_ / 2 > local_max_bidi_ - peer_opened_bidi_;
}

bool StreamMap::should_update_max_streams_uni() const noexcept {
  return local_max_uni_next_ != local_max_uni_ && local_max_uni_next_ / 2 > local_max_uni_ - peer_opened_uni_;
}

void StreamMap::collect(uint64_t id) {
  auto it = streams_.find(id);
  if (it == streams_.end()) return;
  const Stream& s = *it->second;
  if (!s.local_) {
    // MAX_STREAMS is a varint: at most 2^60 streams of each type.
    uint64_t& next = s.bidi_ ? local_max_bidi_next_ : local_max_uni_next_;
    if (next < wire::kMaxStreamsLimit) ++next;
  }
  set_member(readable_, kInReadable, s, false);
  set_member(writable_, kInWritable, s, false);
  set_member(flushable_, kInFlushable, s, false);
  almost_full_.erase(id);
  blocked_.erase(id);
  reset_.erase(id);
  stopped_.erase(id);
  collected_[id & 0x3].insert(id >> 2, (id >> 2) + 1);
  streams_.erase(it);
}

}  // namespace cq::stream
