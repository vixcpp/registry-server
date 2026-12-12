#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace registry
{
  struct HttpsReply
  {
    unsigned status{};
    std::string body;
  };

  // The Vix HTTPS Domain owns transport, TLS authentication and HTTP framing.
  HttpsReply https_request(std::string_view host, std::uint16_t port,
      std::string_view path, std::string_view method,
      std::string_view body, std::vector<std::pair<std::string, std::string>> headers,
      std::string_view ca_file = {});
}
