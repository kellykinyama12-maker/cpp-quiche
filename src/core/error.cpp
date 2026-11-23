#include "cq/error.h"

namespace cq {

const char* to_string(Error e) noexcept {
  switch (e) {
    case Error::Done: return "Done";
    case Error::BufferTooShort: return "BufferTooShort";
    case Error::InvalidFrame: return "InvalidFrame";
    case Error::InvalidPacket: return "InvalidPacket";
    case Error::InvalidVarint: return "InvalidVarint";
    case Error::InvalidTransportParam: return "InvalidTransportParam";
    case Error::InvalidState: return "InvalidState";
    case Error::InvalidVersion: return "InvalidVersion";
    case Error::CryptoFail: return "CryptoFail";
    case Error::CryptoBufferExceeded: return "CryptoBufferExceeded";
    case Error::FlowControl: return "FlowControl";
    case Error::FinalSize: return "FinalSize";
    case Error::StreamLimit: return "StreamLimit";
    case Error::IdLimit: return "IdLimit";
    case Error::TlsAlert: return "TlsAlert";
    case Error::StreamStopped: return "StreamStopped";
    case Error::StreamReset: return "StreamReset";
    case Error::ExcessiveLoad: return "ExcessiveLoad";
  }
  return "Unknown";
}

uint64_t transport_error_code(Error e) noexcept {
  switch (e) {
    case Error::FlowControl: return 0x03;            // FLOW_CONTROL_ERROR
    case Error::StreamLimit: return 0x04;            // STREAM_LIMIT_ERROR
    case Error::InvalidState: return 0x05;           // STREAM_STATE_ERROR
    case Error::FinalSize: return 0x06;              // FINAL_SIZE_ERROR
    case Error::InvalidFrame:
    case Error::BufferTooShort:
    case Error::InvalidVarint: return 0x07;          // FRAME_ENCODING_ERROR
    case Error::InvalidTransportParam: return 0x08;  // TRANSPORT_PARAMETER_ERROR
    case Error::IdLimit: return 0x09;                // CONNECTION_ID_LIMIT_ERROR
    case Error::CryptoBufferExceeded: return 0x0d;   // CRYPTO_BUFFER_EXCEEDED
    case Error::TlsAlert: return 0x0150;             // CRYPTO_ERROR(internal_error); prefer the session alert
    case Error::InvalidPacket:
    case Error::InvalidVersion:
    case Error::CryptoFail:
    case Error::Done: return 0x0a;                   // PROTOCOL_VIOLATION
    case Error::StreamStopped:
    case Error::StreamReset:
    case Error::ExcessiveLoad: return 0x01;          // INTERNAL_ERROR
  }
  return 0x01;  // INTERNAL_ERROR
}

}  // namespace cq
