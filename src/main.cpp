#include <registry/Registry.hpp>

#include <openssl/evp.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

namespace
{
  void create_key(const char *path, const void *bytes, std::size_t count, mode_t mode)
  {
    int fd = ::open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, mode);
    if (fd < 0) throw std::runtime_error("cannot create key file");
    auto *data = static_cast<const char *>(bytes);
    while (count)
    {
      auto n = ::write(fd, data, count);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) { ::close(fd); throw std::runtime_error("cannot write key file"); }
      data += n;
      count -= static_cast<std::size_t>(n);
    }
    if (::fsync(fd) || ::close(fd)) throw std::runtime_error("cannot sync key file");
  }
}

int main(int argc, char **argv)
{
  try
  {
    if (argc == 4 && std::strcmp(argv[1], "--generate-key") == 0)
    {
      std::array<std::uint8_t, 32> public_key{};
      std::array<std::uint8_t, 32> private_key{};
      EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
      EVP_PKEY *key = nullptr;
      bool okay = context && EVP_PKEY_keygen_init(context) == 1 &&
          EVP_PKEY_keygen(context, &key) == 1;
      std::size_t private_size = private_key.size(), public_size = public_key.size();
      okay = okay && EVP_PKEY_get_raw_private_key(key, private_key.data(), &private_size) == 1 &&
          EVP_PKEY_get_raw_public_key(key, public_key.data(), &public_size) == 1 &&
          private_size == private_key.size() && public_size == public_key.size();
      EVP_PKEY_free(key);
      EVP_PKEY_CTX_free(context);
      if (!okay) throw std::runtime_error("Ed25519 key generation failed");
      create_key(argv[2], private_key.data(), private_key.size(), 0600);
      create_key(argv[3], public_key.data(), public_key.size(), 0644);
      return 0;
    }
    if (argc != 2)
    {
      std::cerr << "usage: registry_server CONFIG.toml\n"
                   "       registry_server --generate-key PRIVATE.raw PUBLIC.raw\n";
      return 2;
    }
    registry::Registry service{registry::load_config(argv[1])};
    rix::ConcurrentServerConfig server;
    server.bind_address = "127.0.0.1";
    server.max_active_connections = service.config().max_active_connections;
    server.handler_workers = service.config().handler_workers;
    server.pending_handlers = service.config().pending_handlers;
    server.operation_timeout_ms = service.config().operation_timeout_ms;
    server.keep_alive = true;
    server.port = service.config().port;
    server.max_stream_request_bytes = service.config().maximum_publication_bytes;
    server.max_stream_response_bytes = 64 * 1024 * 1024;
    rix::App app{server};
    service.register_routes(app);
    vix::tls::TlsServerOptions tls;
    tls.certificate_chain_file = service.config().certificate.string();
    tls.private_key_file = service.config().tls_key.string();

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGUSR1);
    if (pthread_sigmask(SIG_BLOCK, &signals, nullptr)) throw std::runtime_error("cannot block stop signals");
    std::thread stopper([&]
    {
      int received = 0;
      if (sigwait(&signals, &received) == 0 && received != SIGUSR1)
      {
        auto stopped = app.stop(30000);
        if (!stopped) std::cerr << "Registry stop incomplete: " << stopped.error().message() << '\n';
      }
    });
    auto result = app.run_https(service.config().port, std::move(tls));
    pthread_kill(stopper.native_handle(), SIGUSR1);
    stopper.join();
    if (!result) { std::cerr << "Registry failed: " << result.error().message() << '\n'; return 1; }
    if (result.value().last_error)
      std::cerr << "Registry operation: " << result.value().last_error->message() << '\n';
    return 0;
  }
  catch (const std::exception &error)
  {
    std::cerr << "Registry configuration or storage error: " << error.what() << '\n';
    return 2;
  }
}
