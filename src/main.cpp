#include <registry/Registry.hpp>
#include <registry/Protocol.hpp>

#include <openssl/evp.h>
#include <toml.hpp>

#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <fstream>
#include <iterator>
#include <algorithm>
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
    if (argc == 4 && std::strcmp(argv[1], "--sign-trust") == 0)
    {
      auto doc = toml::parse_file(argv[2]);
      auto registry_id = doc["registry-id"].value<std::string>();
      auto authority_id = doc["authority-id"].value<std::string>();
      auto generation = doc["generation"].value<std::int64_t>();
      auto active = doc["active-key-id"].value<std::string>();
      auto format = doc["format"].value<std::int64_t>();
      auto *entries = doc["keys"].as_array();
      if (!registry_id || !registry::valid_registry_id(*registry_id) || !authority_id ||
          !registry::valid_name(*authority_id) || !generation || *generation <= 0 ||
          !active || !registry::valid_name(*active) || !format || *format != 1 ||
          !entries || entries->empty() || entries->size() > 32 || doc["signature"])
        throw std::invalid_argument("invalid unsigned trust manifest");
      std::vector<std::pair<std::string, std::string>> keys;
      for (const auto &entry : *entries)
      {
        auto *table = entry.as_table();
        auto id = table ? (*table)["id"].value<std::string>() : std::nullopt;
        auto public_key = table ? (*table)["public-key"].value<std::string>() : std::nullopt;
        if (!table || table->size() != 2 || !id || !registry::valid_name(*id) ||
            !public_key || public_key->size() != 64 ||
            !std::all_of(public_key->begin(), public_key->end(), [](char c)
              { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
          throw std::invalid_argument("invalid unsigned trust key");
        keys.emplace_back(*id, *public_key);
      }
      if (!std::is_sorted(keys.begin(), keys.end()) ||
          std::adjacent_find(keys.begin(), keys.end(), [](const auto &a, const auto &b)
            { return a.first == b.first; }) != keys.end() ||
          std::none_of(keys.begin(), keys.end(), [&](const auto &item) { return item.first == *active; }))
        throw std::invalid_argument("trust keys must be sorted, unique and contain the active key");
      auto status = std::filesystem::symlink_status(argv[3]);
      if (!std::filesystem::is_regular_file(status) ||
          (status.permissions() & (std::filesystem::perms::group_all | std::filesystem::perms::others_all)) !=
            std::filesystem::perms::none)
        throw std::invalid_argument("recovery private key must be a private regular file");
      std::ifstream input(argv[3], std::ios::binary);
      std::string secret{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
      if (secret.size() != 32) throw std::invalid_argument("recovery private key must be 32 raw bytes");
      const auto payload = registry::trust_payload(*registry_id, *authority_id,
          static_cast<std::uint64_t>(*generation), *active, keys);
      auto *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
          reinterpret_cast<const unsigned char *>(secret.data()), secret.size());
      auto *context = EVP_MD_CTX_new();
      std::array<unsigned char, 64> signature{};
      std::size_t length = signature.size();
      const bool okay = key && context && EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key) == 1 &&
          EVP_DigestSign(context, signature.data(), &length,
              reinterpret_cast<const unsigned char *>(payload.data()), payload.size()) == 1 &&
          length == signature.size();
      EVP_MD_CTX_free(context);
      EVP_PKEY_free(key);
      if (!okay) throw std::runtime_error("trust manifest signing failed");
      std::cout << registry::hex({reinterpret_cast<const char *>(signature.data()), signature.size()}) << '\n';
      return 0;
    }
    if (argc == 5 && std::strcmp(argv[1], "--verify-state") == 0)
    {
      auto config = registry::load_config(argv[2], true);
      config.root = argv[3];
      config.private_key = argv[4];
      const auto head_path = config.root / "metadata/v1/registries" /
          config.registry_id / "head.toml";
      const auto head = toml::parse_file(head_path.string());
      const auto format = head["format"].value<std::int64_t>();
      const auto key_id = head["key-id"].value<std::string>();
      if (!format || !key_id || (*format != 1 && *format != 2))
        throw std::invalid_argument("backup signed head format or key is invalid");
      config.key_id = *key_id;
      if (*format == 2)
      {
        const auto generation = head["trust-generation"].value<std::int64_t>();
        if (!generation || *generation < 1 || config.recovery_public_key.empty())
          throw std::invalid_argument("backup recovery authority is unavailable");
        config.trust_manifest = config.root / "metadata/v1/registries" /
            config.registry_id / "trust" / (std::to_string(*generation) + ".toml");
      }
      else
      {
        config.trust_manifest.clear();
        config.recovery_public_key.clear();
      }
      registry::Registry verified{std::move(config), true};
      std::cout << "signed Registry state verified\n";
      return 0;
    }
    if (argc != 2)
    {
      std::cerr << "usage: registry_server CONFIG.toml\n"
                   "       registry_server --generate-key PRIVATE.raw PUBLIC.raw\n"
                   "       registry_server --sign-trust UNSIGNED.toml RECOVERY_PRIVATE.raw\n"
                   "       registry_server --verify-state CONFIG.toml DATA_ROOT SIGNING_KEY.raw\n";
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
