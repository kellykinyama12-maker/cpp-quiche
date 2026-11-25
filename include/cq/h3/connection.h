#pragma once

// HTTP/3 server on cq::Connection (RFC 9114). Port of dart_quiche
// `H3Connection` (`h3_connection.dart`, `h3_frame.dart`, `h3_stream.dart`),
// server side, with the static-only QPACK of cq/h3/qpack.h.
//
// Sans-I/O: after Connection::recv(), call process() and drain poll().
// Request bodies are read with recv_body() straight from the QUIC stream, so
// flow control reflects what the application consumed. Responses are sent
// with send_response() and send_body(); send_body() accepts what stream
// credit allows and the rest is retried later.

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <vector>

#include "cq/connection.h"
#include "cq/h3/qpack.h"

namespace cq::h3 {

// RFC 9114 section 8.1 and RFC 9204 section 6.
namespace code {
inline constexpr uint64_t kNoError = 0x100;
inline constexpr uint64_t kGeneralProtocolError = 0x101;
inline constexpr uint64_t kInternalError = 0x102;
inline constexpr uint64_t kStreamCreationError = 0x103;
inline constexpr uint64_t kClosedCriticalStream = 0x104;
inline constexpr uint64_t kFrameUnexpected = 0x105;
inline constexpr uint64_t kFrameError = 0x106;
inline constexpr uint64_t kExcessiveLoad = 0x107;
inline constexpr uint64_t kIdError = 0x108;
inline constexpr uint64_t kSettingsError = 0x109;
inline constexpr uint64_t kMissingSettings = 0x10a;
inline constexpr uint64_t kRequestRejected = 0x10b;
inline constexpr uint64_t kRequestCancelled = 0x10c;
inline constexpr uint64_t kRequestIncomplete = 0x10d;
inline constexpr uint64_t kMessageError = 0x10e;
inline constexpr uint64_t kQpackDecompressionFailed = 0x200;
inline constexpr uint64_t kQpackEncoderStreamError = 0x201;
inline constexpr uint64_t kQpackDecoderStreamError = 0x202;
}  // namespace code

// Frame and setting identifiers (RFC 9114 sections 7.2 and 7.2.4.1).
namespace frame {
inline constexpr uint64_t kData = 0x00;
inline constexpr uint64_t kHeaders = 0x01;
inline constexpr uint64_t kCancelPush = 0x03;
inline constexpr uint64_t kSettings = 0x04;
inline constexpr uint64_t kPushPromise = 0x05;
inline constexpr uint64_t kGoaway = 0x07;
inline constexpr uint64_t kMaxPushId = 0x0d;
}  // namespace frame
namespace setting {
inline constexpr uint64_t kQpackMaxTableCapacity = 0x01;
inline constexpr uint64_t kMaxFieldSectionSize = 0x06;
inline constexpr uint64_t kQpackBlockedStreams = 0x07;
}  // namespace setting

struct Settings {
  uint64_t max_field_section_size = 64 * 1024;
  // Advertised to the client: the dynamic table its encoder may use for
  // requests, and how many request streams may wait for its inserts.
  uint64_t qpack_max_table_capacity = 4096;
  uint64_t qpack_blocked_streams = 16;
  // The table this server keeps for response headers (further limited by
  // the client's SETTINGS).
  uint64_t qpack_encoder_capacity = 4096;
};

struct Event {
  enum class Type : uint8_t {
    Headers,   // request headers, or trailers when `trailers`
    Data,      // body bytes are available: call recv_body() until Done
    Finished,  // the request stream ended cleanly
    Reset,     // the peer reset the request stream
    GoAway,    // the client sent GOAWAY (it is closing); stream_id is its push ID
  };
  Type type = Type::Headers;
  uint64_t stream_id = 0;
  std::vector<Header> headers;
  bool trailers = false;
};

class ServerConnection {
 public:
  explicit ServerConnection(Connection& quic, Settings settings = {})
      : quic_(quic), settings_(settings), encoder_(settings.qpack_encoder_capacity) {}
  ServerConnection(const ServerConnection&) = delete;
  ServerConnection& operator=(const ServerConnection&) = delete;

  // Opens the control stream once the handshake is confirmed, parses
  // readable streams and flushes pending response bytes. A connection error
  // closes the QUIC connection with the HTTP/3 code (close_code()) and is
  // returned as Error::InvalidState.
  Status process();
  std::optional<Event> poll();

  // Body bytes of the current DATA frame. Error::Done when none is buffered.
  Result<size_t> recv_body(uint64_t stream_id, MutBytes out);

  Status send_response(uint64_t stream_id, std::span<const Header> headers, bool fin);
  // The same, from views (no copies of the field strings).
  Status send_response(uint64_t stream_id, std::span<const HeaderRef> headers, bool fin);
  // Sends up to body.size() bytes as one DATA frame; returns the bytes
  // accepted (possibly 0). `fin` applies only when all of `body` is accepted.
  Result<size_t> send_body(uint64_t stream_id, Bytes body, bool fin);

  // Graceful shutdown (RFC 9114 section 5.2). Sends GOAWAY: requests on
  // client streams at or above `first_rejected` are reset with
  // H3_REQUEST_REJECTED and never surface, so the client may retry them
  // elsewhere. By default every request received so far is kept. A later
  // call may only lower the ID. Error::InvalidState before the control
  // stream is open, or for an ID that is not a client bidirectional stream
  // ID or is above the previous GOAWAY.
  Status goaway(std::optional<uint64_t> first_rejected = std::nullopt);
  std::optional<uint64_t> goaway_id() const noexcept { return goaway_id_; }
  // GOAWAY was sent and acknowledged, and every request below its ID is
  // complete with its response acknowledged. Closing right away is allowed
  // (RFC 9114 section 5.2), but some clients then drop responses they have
  // not consumed yet; cq_server waits a moment first.
  bool drained() const noexcept;
  // Closes the QUIC connection with H3_NO_ERROR.
  void close() noexcept { quic_.close(code::kNoError, true); }

  // The client's SETTINGS, once received.
  const std::optional<std::map<uint64_t, uint64_t>>& peer_settings() const noexcept { return peer_settings_; }
  std::optional<uint64_t> close_code() const noexcept { return close_code_; }
  // QPACK state, for tests and statistics. decoder() is null until the
  // control stream is open.
  const QpackDecoder* decoder() const noexcept { return decoder_ ? &*decoder_ : nullptr; }
  const QpackEncoder& encoder() const noexcept { return encoder_; }

 private:
  // Incremental QUIC varint reader.
  struct VarintReader {
    std::array<uint8_t, 8> buf{};
    size_t have = 0;
    size_t need = 0;
    void reset() noexcept { have = need = 0; }
  };
  enum class Phase : uint8_t { Type, Length, Payload };
  struct FrameState {
    Phase phase = Phase::Type;
    VarintReader varint;
    uint64_t type = 0;
    uint64_t remaining = 0;
  };
  struct RequestStream {
    FrameState frame;
    std::vector<uint8_t> headers;  // HEADERS payload being collected
    int header_sections = 0;       // 0: none, 1: request, 2: trailers
    bool blocked = false;          // `headers` waits for QPACK inserts
    bool fin = false;
    bool finished = false;
    bool aborted = false;
    bool data_event_pending = false;
    std::vector<uint8_t> out;  // response bytes not yet accepted by QUIC
    bool out_fin = false;
    bool response_done = false;  // the response FIN was handed to QUIC
  };
  enum class UniKind : uint8_t { Unknown, Control, QpackEncoder, QpackDecoder, Ignored };
  struct UniStream {
    UniKind kind = UniKind::Unknown;
    VarintReader type;
    FrameState frame;
    std::vector<uint8_t> payload;  // SETTINGS payload / encoder-stream bytes
  };

  // Reads one varint; nullopt when the stream has no more bytes yet.
  Result<std::optional<uint64_t>> read_varint(uint64_t id, VarintReader& v, bool& fin);
  // Reads up to out.size() bytes; 0 when nothing is readable.
  Result<size_t> read(uint64_t id, MutBytes out, bool& fin);

  Status process_request(uint64_t id);
  Status skip_payload(uint64_t id, FrameState& f, bool& fin);
  Status collect_payload(uint64_t id, FrameState& f, std::vector<uint8_t>& into, bool& fin);
  Status process_uni(uint64_t id);
  Status on_control_frame(UniStream& s);
  Status on_encoder_stream(Bytes data);
  Status on_decoder_stream(Bytes data);
  Status on_settings(Bytes payload);
  Status validate_request(const std::vector<Header>& headers, bool trailers) const;
  void abort_request(uint64_t id, RequestStream& s, uint64_t h3_code);
  // A request stream at or above our GOAWAY: rejected unread.
  void reject_request(uint64_t id);
  Status flush(uint64_t id, RequestStream& s);
  Status open_control_stream();
  // Writes pending QPACK instructions to our encoder and decoder streams.
  Status flush_qpack();
  // Decodes the HEADERS payload in s.headers; may leave the stream blocked.
  Status decode_headers(uint64_t id, RequestStream& s);
  std::unexpected<Error> connection_error(uint64_t h3_code);

  Connection& quic_;
  Settings settings_;
  std::optional<QpackDecoder> decoder_;
  QpackEncoder encoder_;
  // Our QPACK streams (server unidirectional 7 and 11) and unsent bytes.
  bool qpack_streams_open_ = false;
  std::vector<uint8_t> encoder_out_, decoder_out_;
  std::map<uint64_t, RequestStream> requests_;
  // Request streams whose request and response are both done, by id >> 2.
  // Later bytes on them are discarded rather than parsed as a new request.
  RangeSet done_requests_{SIZE_MAX};
  // Done requests whose QUIC stream still has data to deliver; a drained
  // connection must not close before they are acknowledged.
  std::set<uint64_t> delivering_;
  std::map<uint64_t, UniStream> uni_;
  std::deque<Event> events_;
  std::optional<std::map<uint64_t, uint64_t>> peer_settings_;
  std::optional<uint64_t> control_id_, encoder_id_, decoder_id_;
  std::optional<uint64_t> max_push_id_;  // the client's MAX_PUSH_ID
  std::optional<uint64_t> peer_goaway_;  // the client's last GOAWAY push ID
  // Request streams at or above our GOAWAY, rejected once it is acknowledged.
  std::set<uint64_t> pending_rejects_;
  std::optional<uint64_t> goaway_id_;    // our last GOAWAY
  uint64_t next_request_id_ = 0;         // above every request stream seen
  std::optional<uint64_t> close_code_;
  bool control_opened_ = false;
  bool reading_body_ = false;
};

}  // namespace cq::h3
