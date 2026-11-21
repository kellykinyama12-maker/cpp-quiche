#include "cq/tls/alert.h"

namespace cq::tls {

const char* to_string(Alert a) noexcept {
  switch (a) {
    case Alert::UnexpectedMessage: return "unexpected_message";
    case Alert::BadRecordMac: return "bad_record_mac";
    case Alert::HandshakeFailure: return "handshake_failure";
    case Alert::BadCertificate: return "bad_certificate";
    case Alert::UnsupportedCertificate: return "unsupported_certificate";
    case Alert::CertificateExpired: return "certificate_expired";
    case Alert::CertificateUnknown: return "certificate_unknown";
    case Alert::IllegalParameter: return "illegal_parameter";
    case Alert::DecodeError: return "decode_error";
    case Alert::DecryptError: return "decrypt_error";
    case Alert::ProtocolVersion: return "protocol_version";
    case Alert::InternalError: return "internal_error";
    case Alert::MissingExtension: return "missing_extension";
    case Alert::UnsupportedExtension: return "unsupported_extension";
    case Alert::UnrecognizedName: return "unrecognized_name";
    case Alert::NoApplicationProtocol: return "no_application_protocol";
  }
  return "unknown_alert";
}

}  // namespace cq::tls
