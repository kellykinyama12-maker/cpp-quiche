#include <array>
#include <cstdint>
#include <cstdlib>

#include "cq/wire/transport_params.h"

using namespace cq;
using namespace cq::wire;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  const bool local_is_server = data[0] & 1;
  auto tp = decode_transport_params(Bytes(data + 1, size - 1), local_is_server);
  if (!tp) return 0;
  // Whatever decodes must re-encode (from the peer's perspective) and decode
  // back successfully.
  std::array<uint8_t, 1024> buf{};
  auto n = encode_transport_params(*tp, !local_is_server, buf);
  if (!n) std::abort();
  auto again = decode_transport_params(Bytes(buf.data(), *n), local_is_server);
  if (!again) std::abort();
  // Fields whose zero/default values are omitted on encode are compared only
  // where omission round-trips to the same value.
  if (again->initial_max_data != tp->initial_max_data || again->max_idle_timeout != tp->max_idle_timeout ||
      again->active_conn_id_limit != tp->active_conn_id_limit ||
      again->initial_source_connection_id != tp->initial_source_connection_id)
    std::abort();
  return 0;
}
