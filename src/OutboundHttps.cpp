#include <registry/OutboundHttps.hpp>

#include <vix/http/Https.hpp>
#include <vix/Duration.hpp>

#include <arpa/inet.h>
#include <netdb.h>

#include <stdexcept>

namespace registry
{
  HttpsReply https_request(std::string_view hostname, std::uint16_t port,
      std::string_view path, std::string_view method,
      std::string_view body, std::vector<std::pair<std::string, std::string>> headers,
      std::string_view ca_file)
  {
    const std::string host{hostname};
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *addresses{};
    if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &addresses))
      throw std::runtime_error("GitHub hostname resolution failed");
    struct Retire
    {
      addrinfo *value;
      ~Retire() { ::freeaddrinfo(value); }
    } retire{addresses};
    vix::tls::TlsClientOptions tls_options;
    tls_options.expected_peer = {vix::tls::PeerIdentityKind::dns_name, host};
    if (!ca_file.empty())
    {
      tls_options.ca_file = std::string(ca_file);
      tls_options.use_system_trust = false;
    }
    auto tls = vix::tls::TlsClientConfig::create(std::move(tls_options));
    if (!tls) throw std::runtime_error("GitHub TLS client configuration failed");
    vix::http::Request request;
    request.method = method;
    request.target = path;
    request.headers.push_back({"Host", host});
    request.headers.push_back({"User-Agent", "Vix-Registry/1"});
    for (auto &header : headers)
      request.headers.push_back({std::move(header.first), std::move(header.second)});
    request.body.reserve(body.size());
    for (unsigned char byte : body) request.body.push_back(static_cast<std::byte>(byte));
    vix::http::ExchangeOptions options;
    options.operation.deadline = vix::Deadline::after(vix::Duration::seconds(10));
    options.limits.response_body_bytes = 65536;
    options.limits.total_decoded_message_bytes = 131072;
    for (auto *address = addresses; address; address = address->ai_next)
    {
      char text[INET6_ADDRSTRLEN]{};
      const void *bytes = address->ai_family == AF_INET
          ? static_cast<const void *>(&reinterpret_cast<sockaddr_in *>(address->ai_addr)->sin_addr)
          : address->ai_family == AF_INET6
              ? static_cast<const void *>(&reinterpret_cast<sockaddr_in6 *>(address->ai_addr)->sin6_addr)
              : nullptr;
      if (!bytes || !::inet_ntop(address->ai_family, bytes, text, sizeof(text))) continue;
      auto parsed = vix::network::Address::parse(text);
      if (!parsed) continue;
      auto endpoint = vix::network::Endpoint::create(parsed.take(), port);
      if (!endpoint) continue;
      auto provider = vix::network::Provider::create_cooperative();
      if (!provider) throw std::runtime_error("GitHub network provider unavailable");
      auto engine = provider.take();
      auto operation = vix::http::https_exchange(engine, endpoint.value(), request,
                                                 tls.value(), options);
      if (!operation) { (void)engine.shutdown(); continue; }
      auto completed = vix::network::run(engine, operation.take());
      (void)engine.shutdown();
      if (!completed || completed.value().status() != vix::CompletionStatus::Success)
        continue;
      auto response = completed.take().take();
      HttpsReply reply;
      reply.status = response.status_code;
      reply.body.reserve(response.body.size());
      for (const auto byte : response.body)
        reply.body.push_back(static_cast<char>(std::to_integer<unsigned char>(byte)));
      return reply;
    }
    throw std::runtime_error("GitHub HTTPS operation failed");
  }
}
