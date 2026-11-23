#pragma once

#include <cstdint>
#include <expected>
#include <utility>

namespace cq {

// Library error codes. Mirrors the dart_quiche `QuicError` set used by the
// wire layer; see `transport_error_code` for the RFC 9000 section 20.1 mapping.
enum class Error : uint8_t {
  Done,
  BufferTooShort,
  InvalidFrame,
  InvalidPacket,
  InvalidVarint,
  InvalidTransportParam,
  InvalidState,
  InvalidVersion,
  CryptoFail,
  CryptoBufferExceeded,
  FlowControl,
  FinalSize,
  StreamLimit,
  IdLimit,
  // A TLS handshake failure; the session's alert() has the TLS alert, sent as
  // CRYPTO_ERROR 0x0100 + alert.
  TlsAlert,
  // Local stream API results. The application error code is available from
  // the stream (RecvBuf::error(), SendBuf::error()); never sent to the peer.
  StreamStopped,
  StreamReset,
  // The peer forced more reassembly state than the implementation keeps
  // (for example, too many disjoint STREAM fragments).
  ExcessiveLoad,
};

const char* to_string(Error e) noexcept;

// RFC 9000 transport error code to send in CONNECTION_CLOSE for an error
// raised while processing peer input.
uint64_t transport_error_code(Error e) noexcept;

template <class T>
using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;

inline std::unexpected<Error> fail(Error e) noexcept { return std::unexpected(e); }

}  // namespace cq

#define CQ_CONCAT_INNER_(a, b) a##b
#define CQ_CONCAT_(a, b) CQ_CONCAT_INNER_(a, b)

// CQ_TRY(auto x, expr): evaluates a Result<T>, returning its error from the
// enclosing function, otherwise binds the value.
#define CQ_TRY_IMPL_(tmp, decl, expr)                 \
  auto tmp = (expr);                                  \
  if (!tmp) [[unlikely]]                              \
    return std::unexpected(tmp.error());              \
  decl = std::move(*tmp)
#define CQ_TRY(decl, expr) CQ_TRY_IMPL_(CQ_CONCAT_(cq_try_, __LINE__), decl, expr)

// CQ_CHECK(expr): propagates the error of a Status or Result<T>. The
// temporary is uniquely named so nested uses (e.g. in lambdas) do not shadow.
#define CQ_CHECK_IMPL_(tmp, expr)                     \
  do {                                                \
    auto tmp = (expr);                                \
    if (!tmp) [[unlikely]]                            \
      return std::unexpected(tmp.error());            \
  } while (0)
#define CQ_CHECK(expr) CQ_CHECK_IMPL_(CQ_CONCAT_(cq_check_, __COUNTER__), expr)
