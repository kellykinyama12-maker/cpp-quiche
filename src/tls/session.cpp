#include "cq/tls/session.h"

#include <cstdlib>
namespace cq::tls {

void Session::random(MutBytes out) const {
  if (rng_.fn != nullptr) {
    rng_.fn(rng_.ctx, out);
    return;
  }
  // The provider CSPRNG does not fail on supported platforms; a failure here
  // must not yield predictable bytes, so abort.
  if (!crypto::random_bytes(out)) std::abort();
}

TlsStatus Session::require_key_change_boundary(Level level) const {
  if (readers_[index(level)].has_partial_data()) return tls::alert(Alert::UnexpectedMessage);
  return {};
}

void Session::push_secrets(Level level, const crypto::Secret& client, const crypto::Secret& server) {
  secrets_.push_back(TrafficSecrets{level, algorithm_, client, server});
}

Status Session::on_crypto(Level level, uint64_t offset, Bytes data) {
  if (alert_) return fail(Error::TlsAlert);
  // RFC 9001 section 4.1.3: no TLS handshake data is expected at 1-RTT except
  // post-handshake messages, which this session does not accept.
  CQ_CHECK(readers_[index(level)].add(offset, data));
  for (;;) {
    CQ_TRY(auto msg, readers_[index(level)].next());
    if (!msg) return {};
    if (auto r = handle(level, *msg); !r) {
      alert_ = r.error();
      return fail(Error::TlsAlert);
    }
  }
}

std::vector<uint8_t> Session::take_crypto(Level level) {
  std::vector<uint8_t> v;
  v.swap(out_[index(level)]);
  return v;
}

std::optional<TrafficSecrets> Session::take_secrets() {
  if (secrets_.empty()) return std::nullopt;
  TrafficSecrets s = std::move(secrets_.front());
  secrets_.pop_front();
  return s;
}

}  // namespace cq::tls
