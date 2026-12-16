#include <registry/Registry.hpp>
#include <registry/Platform.hpp>
#include "PlatformUtil.hpp"

#include <toml.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace registry
{
  namespace
  {
    namespace fs = std::filesystem;
    std::atomic<std::uint64_t> temporary_id{0};
    std::string read_file(const fs::path &path)
    {
      std::ifstream input(path, std::ios::binary);
      if (!input) throw std::runtime_error("cannot read Registry state");
      std::string value{std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
      if (input.bad()) throw std::runtime_error("cannot read Registry state");
      return value;
    }
    std::string string_at(const toml::table &table, std::string_view name);
    std::uint64_t sequence_at(const toml::table &table, std::string_view name);
    std::string decode_hex(std::string_view value)
    {
      if (value.size() % 2) throw std::invalid_argument("invalid hexadecimal key material");
      std::string result;
      result.reserve(value.size() / 2);
      auto digit = [](char ch) -> int
      {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        return -1;
      };
      for (std::size_t i = 0; i < value.size(); i += 2)
      {
        auto first = digit(value[i]), second = digit(value[i + 1]);
        if (first < 0 || second < 0) throw std::invalid_argument("invalid hexadecimal key material");
        result.push_back(static_cast<char>((first << 4) | second));
      }
      return result;
    }
    bool verify_ed25519(std::string_view public_key, std::string_view signature_hex,
      std::string_view payload)
    {
      auto signature = decode_hex(signature_hex);
      if (public_key.size() != 32 || signature.size() != 64) return false;
      auto *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
        reinterpret_cast<const unsigned char *>(public_key.data()), public_key.size());
      auto *context = EVP_MD_CTX_new();
      const bool okay = key && context && EVP_DigestVerifyInit(context, nullptr, nullptr, nullptr, key) == 1 &&
        EVP_DigestVerify(context, reinterpret_cast<const unsigned char *>(signature.data()), signature.size(),
          reinterpret_cast<const unsigned char *>(payload.data()), payload.size()) == 1;
      EVP_MD_CTX_free(context);
      EVP_PKEY_free(key);
      return okay;
    }
    struct TrustManifest
    {
      std::uint64_t generation{};
      std::string active;
      std::map<std::string, std::string> keys;
    };
    TrustManifest verify_trust_manifest(std::string_view bytes, const Config &config)
    {
      if (bytes.size() > 16384) throw std::invalid_argument("trust manifest exceeds 16 KiB");
      auto document = toml::parse(bytes);
      for (const auto &[name, node] : document)
        if (name != "format" && name != "registry-id" && name != "authority-id" &&
            name != "generation" && name != "active-key-id" && name != "signature" && name != "keys")
          throw std::invalid_argument("trust manifest contains an unknown field");
      if (sequence_at(document, "format") != 1 || string_at(document, "registry-id") != config.registry_id ||
          string_at(document, "authority-id") != config.authority_id)
        throw std::invalid_argument("trust manifest identity mismatch");
      TrustManifest result;
      result.generation = sequence_at(document, "generation");
      result.active = string_at(document, "active-key-id");
      if (!result.generation || !valid_name(result.active)) throw std::invalid_argument("invalid trust generation or active key");
      auto *entries = document["keys"].as_array();
      if (!entries || entries->empty() || entries->size() > 32)
        throw std::invalid_argument("trust manifest requires 1..32 signing keys");
      std::vector<std::pair<std::string, std::string>> canonical;
      for (const auto &entry : *entries)
      {
        auto *table = entry.as_table();
        if (!table || table->size() != 2) throw std::invalid_argument("invalid trust key entry");
        auto id = string_at(*table, "id"), public_key = string_at(*table, "public-key");
        if (!valid_name(id) || public_key.size() != 64 || decode_hex(public_key).size() != 32 ||
            !result.keys.emplace(id, public_key).second)
          throw std::invalid_argument("invalid or duplicate trust key");
        canonical.emplace_back(id, public_key);
      }
      if (!std::is_sorted(canonical.begin(), canonical.end()) || !result.keys.contains(result.active))
        throw std::invalid_argument("trust keys must be sorted and contain the active key");
      auto recovery = read_file(config.recovery_public_key);
      auto signature = string_at(document, "signature");
      if (!verify_ed25519(recovery, signature,
          trust_payload(config.registry_id, config.authority_id, result.generation, result.active, canonical)))
        throw std::invalid_argument("recovery signature is invalid");
      return result;
    }
    void sync_directory(const fs::path &path)
    {
      int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (fd < 0) throw std::system_error(errno, std::generic_category(), "open Registry directory");
      int status = ::fsync(fd);
      int error = errno;
      ::close(fd);
      if (status) throw std::system_error(error, std::generic_category(), "sync Registry directory");
    }
    void sync_tree(const fs::path &root, fs::path directory)
    {
      while (true)
      {
        sync_directory(directory);
        if (directory == root) break;
        auto parent = directory.parent_path();
        if (parent == directory || parent.empty())
          throw std::runtime_error("Registry directory escaped its data root");
        directory = std::move(parent);
      }
    }
    fs::path write_temporary(const fs::path &target, std::string_view value)
    {
      auto temp = target.string() + ".pending." + std::to_string(::getpid()) + "." +
                  std::to_string(temporary_id.fetch_add(1));
      int fd = ::open(temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
      if (fd < 0) throw std::system_error(errno, std::generic_category(), "create Registry temporary file");
      try
      {
        auto remaining = value;
        while (!remaining.empty())
        {
          auto n = ::write(fd, remaining.data(), remaining.size());
          if (n < 0 && errno == EINTR) continue;
          if (n <= 0) throw std::system_error(errno, std::generic_category(), "write Registry file");
          remaining.remove_prefix(static_cast<std::size_t>(n));
        }
        if (::fsync(fd)) throw std::system_error(errno, std::generic_category(), "sync Registry file");
        if (::close(fd)) { fd = -1; throw std::system_error(errno, std::generic_category(), "close Registry file"); }
        fd = -1;
        return temp;
      }
      catch (...)
      {
        if (fd >= 0) ::close(fd);
        std::error_code ignored;
        fs::remove(temp, ignored);
        throw;
      }
    }
    std::string string_at(const toml::table &table, std::string_view name)
    {
      auto value = table[name].value<std::string>();
      if (!value) throw std::invalid_argument("missing Registry configuration or metadata field");
      return *value;
    }
    std::uint64_t sequence_at(const toml::table &table, std::string_view name)
    {
      auto value = table[name].value<std::int64_t>();
      if (!value || *value < 0) throw std::invalid_argument("invalid Registry sequence");
      return static_cast<std::uint64_t>(*value);
    }
    rix::Response status(unsigned code, std::string_view value)
    {
      rix::Response response;
      return response.status(code).json("status", value);
    }
    bool version_less(const Release &a, const Release &b)
    {
      auto split = [](std::string_view version)
      {
        std::array<std::uint64_t, 3> parts{};
        for (int i = 0; i < 3; ++i)
        {
          auto dot = version.find('.');
          auto piece = version.substr(0, dot);
          parts[i] = std::stoull(std::string(piece));
          if (i < 2) version.remove_prefix(dot + 1);
        }
        return parts;
      };
      auto av = split(a.version), bv = split(b.version);
      if (av != bv) return av < bv;
      auto ap = a.version.find('-'), bp = b.version.find('-');
      if ((ap == a.version.npos) != (bp == b.version.npos)) return ap != a.version.npos;
      return a.version.substr(ap == a.version.npos ? a.version.size() : ap + 1) <
             b.version.substr(bp == b.version.npos ? b.version.size() : bp + 1);
    }
    bool valid_origin(std::string_view value)
    {
      if (!value.starts_with("https://")) return false;
      value.remove_prefix(8);
      return !value.empty() && value.find_first_of("/?#@\\\r\n") == value.npos &&
             value.find(' ') == value.npos;
    }
    bool has_storage_capacity(const fs::path &root, std::uint64_t reserve,
                              std::uint64_t operation_bytes)
    {
      std::error_code error;
      const auto space = fs::space(root, error);
      if (error) throw fs::filesystem_error("inspect Registry storage", root, error);
      return space.available >= reserve && operation_bytes <= space.available - reserve;
    }
    std::string env_secret(const toml::table &table, std::string_view key)
    {
      auto variable = table[key].value<std::string>();
      if (!variable || variable->empty()) return {};
      auto *value = std::getenv(variable->c_str());
      if (!value || !*value) throw std::invalid_argument("configured GitHub credential environment variable is missing");
      return value;
    }
  }

  Config load_config(const fs::path &path, bool validation_only)
  {
    auto doc = toml::parse_file(path.string());
    if (sequence_at(doc, "format") != 1) throw std::invalid_argument("Registry config format must be 1");
    Config config;
    config.registry_id = string_at(doc, "registry-id");
    config.authority_id = string_at(doc, "authority-id");
    config.key_id = string_at(doc, "key-id");
    if (!valid_registry_id(config.registry_id) || !valid_name(config.authority_id) || !valid_name(config.key_id))
      throw std::invalid_argument("invalid Registry or signing identity");
    auto resolve = [&](std::string_view name)
    {
      fs::path value = string_at(doc, name);
      return value.is_absolute() ? value : fs::absolute(path.parent_path() / value);
    };
    config.root = resolve("data-root");
    config.private_key = resolve("signing-key-file");
    if (auto manifest = doc["trust-manifest-file"].value<std::string>())
      config.trust_manifest = fs::path(*manifest).is_absolute() ? fs::path(*manifest) : fs::absolute(path.parent_path() / *manifest);
    if (auto recovery = doc["recovery-public-key-file"].value<std::string>())
      config.recovery_public_key = fs::path(*recovery).is_absolute() ? fs::path(*recovery) : fs::absolute(path.parent_path() / *recovery);
    if (config.trust_manifest.empty() != config.recovery_public_key.empty())
      throw std::invalid_argument("trust manifest and recovery public key must be configured together");
    config.certificate = resolve("tls-certificate-file");
    config.tls_key = resolve("tls-private-key-file");
    auto port = sequence_at(doc, "port");
    if (!port || port > 65535) throw std::invalid_argument("invalid Registry port");
    config.port = static_cast<std::uint16_t>(port);
    if (auto limit = doc["maximum-publication-bytes"].value<std::int64_t>())
    {
      if (*limit < 1024 || *limit > 32 * 1024 * 1024)
        throw std::invalid_argument("publication limit must be 1 KiB..32 MiB");
      config.maximum_publication_bytes = static_cast<std::size_t>(*limit);
    }
    if (auto limit = doc["maximum-packages-per-publisher"].value<std::int64_t>())
    {
      if (*limit < 1 || *limit > 100000)
        throw std::invalid_argument("publisher package limit must be 1..100000");
      config.maximum_packages_per_publisher = static_cast<std::size_t>(*limit);
    }
    if (auto limit = doc["maximum-versions-per-package"].value<std::int64_t>())
    {
      if (*limit < 1 || *limit > 100000)
        throw std::invalid_argument("package version limit must be 1..100000");
      config.maximum_versions_per_package = static_cast<std::size_t>(*limit);
    }
    if (auto limit = doc["maximum-publisher-bytes"].value<std::int64_t>())
    {
      if (*limit < 1024 || *limit > 1024LL * 1024 * 1024 * 1024)
        throw std::invalid_argument("publisher byte limit must be 1 KiB..1 TiB");
      config.maximum_publisher_bytes = static_cast<std::uint64_t>(*limit);
    }
    if (auto reserve = doc["minimum-free-bytes"].value<std::int64_t>())
    {
      if (*reserve < 0 || *reserve > 1024LL * 1024 * 1024 * 1024)
        throw std::invalid_argument("minimum free storage must be 0..1 TiB");
      config.minimum_free_bytes = static_cast<std::uint64_t>(*reserve);
    }
    if (auto *server = doc["server"].as_table())
    {
      auto number = [&](std::string_view name, std::int64_t minimum, std::int64_t maximum,
                        std::size_t current) -> std::size_t
      {
        auto value = (*server)[name].value<std::int64_t>();
        if (!value) return current;
        if (*value < minimum || *value > maximum)
          throw std::invalid_argument("invalid Registry server resource limit");
        return static_cast<std::size_t>(*value);
      };
      config.max_active_connections = number("max-active-connections", 1, 1024,
                                             config.max_active_connections);
      config.handler_workers = number("handler-workers", 1, 64, config.handler_workers);
      config.pending_handlers = number("pending-handlers", 0, 1024, config.pending_handlers);
      config.operation_timeout_ms = static_cast<std::uint32_t>(number(
          "operation-timeout-ms", 1, 30000, config.operation_timeout_ms));
    }
    if (auto *tokens = doc["publisher-token-env"].as_table())
      for (const auto &[publisher, node] : *tokens)
      {
        auto variable = node.value<std::string>();
        if (!valid_name(publisher.str()) || !variable || variable->empty())
          throw std::invalid_argument("invalid publisher token mapping");
        auto *token = std::getenv(variable->c_str());
        if (!token || !*token || std::string_view(token).find_first_of("\r\n") != std::string_view::npos)
          throw std::invalid_argument("publisher token environment variable is missing or malformed");
        config.publisher_tokens.emplace(publisher.str(), token);
      }
    config.api_origin = "https://localhost:" + std::to_string(config.port);
    if (auto *web = doc["web"].as_table())
    {
      if (auto value = (*web)["public-origin"].value<std::string>()) config.public_origin = *value;
      if (auto value = (*web)["api-origin"].value<std::string>()) config.api_origin = *value;
      if (auto value = (*web)["development"].value<bool>()) config.development = *value;
      if (auto value = (*web)["administrator-github-id"].value<std::int64_t>())
      {
        if (*value <= 0) throw std::invalid_argument("administrator GitHub ID must be positive");
        config.administrator_github_id = static_cast<std::uint64_t>(*value);
      }
      if (auto value = (*web)["administrator-github-username"].value<std::string>())
      {
        if (value->empty()) throw std::invalid_argument("administrator GitHub username is empty");
        config.administrator_github_username = *value;
      }
      if (!validation_only)
      {
        config.github_client_id = env_secret(*web, "github-client-id-env");
        config.github_client_secret = env_secret(*web, "github-client-secret-env");
      }
      if (config.github_client_id.empty() != config.github_client_secret.empty())
        throw std::invalid_argument("GitHub client ID and secret must both be configured");
      if (config.development)
      {
        if (auto value = (*web)["github-authorize-url"].value<std::string>())
          config.github_authorize_url = *value;
        if (auto value = (*web)["github-token-host"].value<std::string>())
          config.github_token_host = *value;
        if (auto value = (*web)["github-token-port"].value<std::int64_t>())
        {
          if (*value <= 0 || *value > 65535) throw std::invalid_argument("invalid GitHub token port");
          config.github_token_port = static_cast<std::uint16_t>(*value);
        }
        if (auto value = (*web)["github-token-path"].value<std::string>())
          config.github_token_path = *value;
        if (auto value = (*web)["github-user-host"].value<std::string>())
          config.github_user_host = *value;
        if (auto value = (*web)["github-user-port"].value<std::int64_t>())
        {
          if (*value <= 0 || *value > 65535) throw std::invalid_argument("invalid GitHub user port");
          config.github_user_port = static_cast<std::uint16_t>(*value);
        }
        if (auto value = (*web)["github-user-path"].value<std::string>())
          config.github_user_path = *value;
        if (auto value = (*web)["github-ca-file"].value<std::string>())
          config.github_ca_file = *value;
      }
      else if ((*web)["github-authorize-url"] || (*web)["github-token-host"] ||
               (*web)["github-user-host"] || (*web)["github-ca-file"])
        throw std::invalid_argument("GitHub endpoint overrides require development mode");
    }
    if (!valid_origin(config.public_origin) || !valid_origin(config.api_origin))
      throw std::invalid_argument("Registry web origins must be exact HTTPS origins");
    return config;
  }

  Registry::Registry(Config config, bool validate_only) : config_(std::move(config))
  {
    std::error_code error;
    if (fs::is_symlink(fs::symlink_status(config_.root, error)))
      throw std::runtime_error("Registry data root cannot be a symlink");
    error.clear();
    fs::create_directories(config_.root, error);
    if (error || !fs::is_directory(config_.root)) throw std::runtime_error("cannot create Registry data root");
    fs::permissions(config_.root, fs::perms::owner_all, fs::perm_options::replace);
    sync_directory(config_.root.parent_path());
    auto key_status = fs::symlink_status(config_.private_key);
    if (!fs::is_regular_file(key_status) ||
        (key_status.permissions() & (fs::perms::group_all | fs::perms::others_all)) != fs::perms::none)
      throw std::runtime_error("signing key must be a private regular file");
    auto tls_status = fs::symlink_status(config_.tls_key);
    if (!fs::is_regular_file(tls_status) ||
        (tls_status.permissions() & (fs::perms::group_all | fs::perms::others_all)) != fs::perms::none)
      throw std::runtime_error("TLS key must be a private regular file");
    auto bytes = read_file(config_.private_key);
    if (bytes.size() != signing_key_.size()) throw std::runtime_error("Ed25519 signing key must be 32 raw bytes");
    std::copy(bytes.begin(), bytes.end(), signing_key_.begin());
    if (!config_.trust_manifest.empty())
    {
      trust_manifest_bytes_ = read_file(config_.trust_manifest);
      auto trust = verify_trust_manifest(trust_manifest_bytes_, config_);
      trust_generation_ = trust.generation;
      trust_keys_ = std::move(trust.keys);
      if (trust.active != config_.key_id)
        throw std::runtime_error("configured signing key is not active in the recovery-signed trust manifest");
      auto *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        signing_key_.data(), signing_key_.size());
      std::array<unsigned char, 32> public_key{};
      std::size_t length = public_key.size();
      const bool matches = key && EVP_PKEY_get_raw_public_key(key, public_key.data(), &length) == 1 &&
        length == public_key.size() &&
        hex({reinterpret_cast<const char *>(public_key.data()), public_key.size()}) == trust_keys_.at(config_.key_id);
      EVP_PKEY_free(key);
      if (!matches) throw std::runtime_error("active signing key does not match recovery-signed public key");
      write_immutable(fs::path("metadata/v1/registries") / config_.registry_id / "trust" /
        (std::to_string(trust_generation_) + ".toml"), trust_manifest_bytes_);
    }
    load_state();
    // Backup verification uses the same signed observation and package
    // validation as startup, without changing SQLite or starting a server.
    if (validate_only) return;
    if (sequence_ && trust_generation_)
    {
      auto head = toml::parse(read_relative(fs::path("metadata/v1/registries") / config_.registry_id / "head.toml"));
      if (sequence_at(head, "format") == 2 &&
          sequence_at(head, "trust-generation") == trust_generation_ &&
          string_at(head, "key-id") != config_.key_id)
        throw std::runtime_error("same trust generation cannot replace its active signing key");
      if (sequence_at(head, "format") != 2 || sequence_at(head, "trust-generation") < trust_generation_)
        publish_snapshot();
    }
    database_ = std::make_unique<Database>(config_.root / "platform.sqlite");
    {
      const auto saved = database_->query(
        "SELECT github_id,login FROM administrator_identity WHERE singleton=1");
      if (!saved.empty())
      {
        const auto durableId = static_cast<std::uint64_t>(detail::integer(saved[0][0]));
        const auto durableLogin = detail::text(saved[0][1]);
        if (config_.administrator_github_id && config_.administrator_github_id != durableId)
          throw std::runtime_error("configured administrator GitHub ID conflicts with persisted identity");
        if (!config_.administrator_github_username.empty() &&
            config_.administrator_github_username != durableLogin)
        {
          const auto resolved = detail::lookup_github_username(
            config_, config_.administrator_github_username);
          if (resolved.status != detail::GithubLookupStatus::found || resolved.id != durableId)
            throw std::runtime_error("configured administrator username does not match persisted GitHub identity");
          database_->execute("UPDATE administrator_identity SET login=? WHERE singleton=1",
            {resolved.login});
        }
        config_.administrator_github_id = durableId;
      }
      else if (config_.administrator_github_id || !config_.administrator_github_username.empty())
      {
        std::string resolvedLogin;
        if (!config_.administrator_github_username.empty())
        {
          const auto resolved = detail::lookup_github_username(
            config_, config_.administrator_github_username);
          if (resolved.status != detail::GithubLookupStatus::found)
            throw std::runtime_error("administrator GitHub username could not be verified during bootstrap");
          if (config_.administrator_github_id && config_.administrator_github_id != resolved.id)
            throw std::runtime_error("configured administrator GitHub ID and username identify different accounts");
          config_.administrator_github_id = resolved.id;
          resolvedLogin = resolved.login;
        }
        const auto priorAdmins = database_->query(
          "SELECT github_id FROM accounts WHERE administrator=1");
        for (const auto &row : priorAdmins)
          if (static_cast<std::uint64_t>(detail::integer(row[0])) !=
              config_.administrator_github_id)
            throw std::runtime_error("configured administrator conflicts with existing account identity");
        database_->execute("INSERT INTO administrator_identity(singleton,github_id,login) VALUES(1,?,?)",
          {std::to_string(config_.administrator_github_id), resolvedLogin});
      }
      if (config_.administrator_github_id)
      {
        database_->execute("UPDATE accounts SET administrator=0 WHERE github_id<>?",
          {std::to_string(config_.administrator_github_id)});
        database_->execute("UPDATE accounts SET administrator=1 WHERE github_id=?",
          {std::to_string(config_.administrator_github_id)});
      }
    }
    reconcile_catalog();
    platform_ = std::make_unique<Platform>(config_, *database_);
  }
  Registry::~Registry() = default;

  fs::path Registry::object_path(std::string_view digest) const
  { return fs::path("objects/sha256") / std::string(digest.substr(7, 2)) / std::string(digest.substr(9)); }
  fs::path Registry::snapshot_base(std::uint64_t sequence, std::string_view digest) const
  { return fs::path("metadata/v1/registries") / config_.registry_id / "snapshots" /
           std::to_string(sequence) / "sha256" / std::string(digest.substr(7)); }
  std::string Registry::read_relative(const fs::path &relative) const
  { return read_file(config_.root / relative); }

  void Registry::write_immutable(const fs::path &relative, std::string_view data)
  {
    auto path = config_.root / relative;
    fs::create_directories(path.parent_path());
    auto existing = fs::symlink_status(path);
    if (fs::exists(existing))
    {
      if (!fs::is_regular_file(existing)) throw std::runtime_error("immutable Registry path is not a regular file");
      if (read_file(path) != data) throw std::runtime_error("immutable Registry path collision");
      return;
    }
    auto temp = write_temporary(path, data);
    if (::link(temp.c_str(), path.c_str()))
    {
      int code = errno;
      fs::remove(temp);
      if (code == EEXIST && read_file(path) == data) return;
      throw std::system_error(code, std::generic_category(), "publish immutable Registry file");
    }
    fs::remove(temp);
    sync_tree(config_.root, path.parent_path());
  }
  void Registry::replace_head(std::string_view data)
  {
    auto path = config_.root / "metadata/v1/registries" / config_.registry_id / "head.toml";
    fs::create_directories(path.parent_path());
    auto temp = write_temporary(path, data);
    if (::rename(temp.c_str(), path.c_str()))
    {
      int code = errno;
      fs::remove(temp);
      throw std::system_error(code, std::generic_category(), "commit Registry head");
    }
    sync_tree(config_.root, path.parent_path());
  }
  std::string Registry::sign(std::string_view payload) const
  {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
        signing_key_.data(), signing_key_.size());
    if (!key) throw std::runtime_error("Registry Ed25519 key is invalid");
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    std::array<unsigned char, 64> signature{};
    std::size_t length = signature.size();
    bool okay = context && EVP_DigestSignInit(context, nullptr, nullptr, nullptr, key) == 1 &&
        EVP_DigestSign(context, signature.data(), &length,
            reinterpret_cast<const unsigned char *>(payload.data()), payload.size()) == 1 &&
        length == signature.size();
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(key);
    if (!okay) throw std::runtime_error("Registry metadata signing failed");
    return hex({reinterpret_cast<const char *>(signature.data()), signature.size()});
  }

  void Registry::publish_snapshot()
  {
    const auto next = sequence_ + 1;
    std::vector<std::tuple<std::string, std::string, std::string>> entries;
    for (const auto &[key, releases] : releases_)
    {
      for (const auto &release : releases)
      {
        auto path = config_.root / object_path(release.content_id);
        if (sha256_id(read_file(path)) != release.content_id)
          throw std::runtime_error("candidate metadata refers to corrupt content");
      }
      entries.emplace_back(key.first, key.second,
          observation_digest(config_.registry_id, key.first, key.second, next, releases));
    }
    auto snapshot = snapshot_digest(config_.registry_id, next, entries);
    auto base = snapshot_base(next, snapshot);
    std::string manifest = "format = 1\nregistry-id = " + toml_quote(config_.registry_id) +
        "\nsequence = " + std::to_string(next) + "\npackages = [";
    for (std::size_t i = 0; i < entries.size(); ++i)
    {
      if (i) manifest += ", ";
      const auto &[publisher, package, digest] = entries[i];
      manifest += "{ publisher = " + toml_quote(publisher) + ", package-name = " +
                  toml_quote(package) + ", observation-digest = " + toml_quote(digest) + " }";
    }
    manifest += "]\n";
    write_immutable(base / "snapshot.toml", manifest);
    for (const auto &[key, releases] : releases_)
    {
      std::string content = "format = 1\nregistry-id = " + toml_quote(config_.registry_id) +
          "\nsequence = " + std::to_string(next) + "\nsnapshot-digest = " + toml_quote(snapshot) +
          "\npublisher = " + toml_quote(key.first) + "\npackage-name = " + toml_quote(key.second) + "\n";
      for (const auto &release : releases)
      {
        content += "\n[[releases]]\nversion = " + toml_quote(release.version) +
                   "\ncontent-id = " + toml_quote(release.content_id) +
                   "\ncontract = " + toml_quote(release.contract) + "\n";
        if (release.state != "published")
          content += "state = " + toml_quote(release.state) + "\nreason = " + toml_quote(release.reason) + "\n";
      }
      write_immutable(base / "publishers" / key.first / "packages" / (key.second + ".toml"), content);
    }
    auto payload = trust_generation_ ? rotated_head_payload(config_.registry_id, next, snapshot,
        config_.authority_id, config_.key_id, trust_generation_) :
        head_payload(config_.registry_id, next, snapshot, config_.authority_id, config_.key_id);
    auto head = "format = " + std::to_string(trust_generation_ ? 2 : 1) + "\nregistry-id = " + toml_quote(config_.registry_id) +
        "\nsequence = " + std::to_string(next) + "\nsnapshot-digest = " + toml_quote(snapshot) +
        "\nauthority-id = " + toml_quote(config_.authority_id) + "\nkey-id = " +
        toml_quote(config_.key_id) + "\n";
    if (trust_generation_) head += "trust-generation = " + std::to_string(trust_generation_) + "\n";
    head += "signature = " + toml_quote(sign(payload)) + "\n";
    replace_head(head);
    sequence_ = next;
    snapshot_id_ = snapshot;
  }

  void Registry::load_state()
  {
    auto head_path = config_.root / "metadata/v1/registries" / config_.registry_id / "head.toml";
    if (!fs::exists(head_path)) return;
    auto head = toml::parse(read_file(head_path));
    auto registry = string_at(head, "registry-id"), authority = string_at(head, "authority-id");
    auto key = string_at(head, "key-id"), digest = string_at(head, "snapshot-digest");
    auto sequence = sequence_at(head, "sequence");
    const auto format = sequence_at(head, "format");
    const auto old_generation = format == 2 ? sequence_at(head, "trust-generation") : 0;
    if (registry != config_.registry_id || authority != config_.authority_id ||
        !valid_digest(digest) || !sequence || (format != 1 && format != 2) ||
        (format == 2 && (!trust_generation_ || !old_generation || old_generation > trust_generation_)))
      throw std::runtime_error("Registry head identity or sequence is invalid");
    const auto payload = format == 2 ? rotated_head_payload(registry, sequence, digest,
        authority, key, old_generation) : head_payload(registry, sequence, digest, authority, key);
    const auto signature = string_at(head, "signature");
    if (trust_generation_)
    {
      auto known = trust_keys_.find(key);
      if (known == trust_keys_.end() || !verify_ed25519(decode_hex(known->second), signature, payload))
        throw std::runtime_error("Registry head signature does not match a recovery-authorized key");
    }
    else if (key != config_.key_id || sign(payload) != signature)
      throw std::runtime_error("Registry head signature is invalid for configured key");
    auto base = snapshot_base(sequence, digest);
    auto manifest = toml::parse(read_relative(base / "snapshot.toml"));
    auto *entries = manifest["packages"].as_array();
    if (!entries || string_at(manifest, "registry-id") != registry ||
        sequence_at(manifest, "sequence") != sequence)
      throw std::runtime_error("Registry snapshot is invalid");
    std::vector<std::tuple<std::string, std::string, std::string>> manifest_entries;
    for (const auto &node : *entries)
    {
      auto *entry = node.as_table();
      if (!entry) throw std::runtime_error("Registry snapshot entry is invalid");
      auto publisher = string_at(*entry, "publisher"), package = string_at(*entry, "package-name");
      auto observation = string_at(*entry, "observation-digest");
      if (!valid_name(publisher) || !valid_name(package) || !valid_digest(observation))
        throw std::runtime_error("Registry snapshot identity is invalid");
      manifest_entries.emplace_back(publisher, package, observation);
      auto document = toml::parse(read_relative(base / "publishers" / publisher / "packages" / (package + ".toml")));
      if (string_at(document, "registry-id") != registry || sequence_at(document, "sequence") != sequence ||
          string_at(document, "snapshot-digest") != digest || string_at(document, "publisher") != publisher ||
          string_at(document, "package-name") != package)
        throw std::runtime_error("Registry observation binding is invalid");
      auto *releases = document["releases"].as_array();
      if (!releases) throw std::runtime_error("Registry observation has no releases");
      std::vector<Release> loaded;
      for (const auto &item : *releases)
      {
        auto *record = item.as_table();
        if (!record) throw std::runtime_error("Registry release is invalid");
        Release release{string_at(*record, "version"), string_at(*record, "content-id"), string_at(*record, "contract")};
        if (auto state = (*record)["state"].value<std::string>())
        {
          release.state = *state;
          release.reason = string_at(*record, "reason");
        }
        else if ((*record)["reason"])
          throw std::runtime_error("Registry release reason has no lifecycle state");
        if (!valid_version(release.version) || !valid_digest(release.content_id) ||
            sha256_id(read_relative(object_path(release.content_id))) != release.content_id)
          throw std::runtime_error("Registry release content is invalid");
        (void)contract_semantics(release.contract);
        loaded.push_back(std::move(release));
      }
      if (!std::is_sorted(loaded.begin(), loaded.end(), version_less) ||
          observation_digest(registry, publisher, package, sequence, loaded) != observation)
        throw std::runtime_error("Registry observation digest is invalid");
      releases_.emplace(PackageKey{publisher, package}, std::move(loaded));
    }
    if (!std::is_sorted(manifest_entries.begin(), manifest_entries.end()) ||
        snapshot_digest(registry, sequence, manifest_entries) != digest)
      throw std::runtime_error("Registry snapshot digest is invalid");
    sequence_ = sequence;
    snapshot_id_ = digest;
  }

  rix::Response Registry::publish(rix::Request &request)
  {
    const auto authorization = request.header("Authorization");
    if (!authorization.starts_with("Bearer ") || authorization.size() <= 7)
      return status(401, "unauthorized");
    std::string body;
    body.reserve(std::min(config_.maximum_publication_bytes, std::size_t{65536}));
    std::array<std::byte, 16384> buffer{};
    for (;;)
    {
      auto received = request.read_body(buffer);
      if (!received) return status(400, "invalid_package");
      auto chunk = received.take();
      if (chunk.bytes > config_.maximum_publication_bytes - body.size())
        return status(413, "invalid_package");
      body.append(reinterpret_cast<const char *>(buffer.data()), chunk.bytes);
      if (chunk.end) break;
    }
    try
    {
      auto value = rix::Json::parse(body);
      if (!value.is_object() || value.size() != 8 ||
          value.at("protocol") != "vix-package-publication-v1") return status(400, "invalid_package");
      for (auto key : {"registry", "publisher", "package", "version", "contract_toml", "content_id", "content_p10o_base64"})
        if (!value.contains(key) || !value.at(key).is_string()) return status(400, "invalid_package");
      auto registry_id = value.at("registry").get<std::string>();
      auto publisher = value.at("publisher").get<std::string>();
      auto package = value.at("package").get<std::string>();
      auto version = value.at("version").get<std::string>();
      auto content_id = value.at("content_id").get<std::string>();
      auto contract = value.at("contract_toml").get<std::string>();
      if (registry_id != config_.registry_id || !valid_name(publisher) || !valid_name(package) ||
          !valid_version(version) || !valid_digest(content_id)) return status(422, "invalid_package");
      if (!platform_->authorize_publication(authorization.substr(7), publisher,
                                            package, version, content_id, false))
        return status(401, "unauthorized");
      auto parsed = toml::parse(contract);
      auto *identity = parsed["package"].as_table();
      if (!identity || string_at(*identity, "source") != "registry" ||
          string_at(*identity, "registry") != registry_id ||
          string_at(*identity, "publisher") != publisher ||
          string_at(*identity, "name") != package ||
          string_at(*identity, "version") != version) return status(422, "invalid_package");
      const auto expected_contract_semantics = contract_semantics(contract);
      auto content = decode_base64(value.at("content_p10o_base64").get_ref<const std::string &>());
      if (!valid_package_object(content)) return status(422, "invalid_package");
      if (sha256_id(content) != content_id) return status(200, "content_mismatch");
      const auto embedded_contract = package_file_content(content, "vix.package.toml", 65536);
      if (!embedded_contract || contract_semantics(*embedded_contract) != expected_contract_semantics)
        return status(422, "invalid_package");
      std::lock_guard lock(mutex_);
      if (!storage_healthy_) return status(500, "registry_error");
      auto key = PackageKey{publisher, package};
      auto found = releases_.find(key);
      if (found != releases_.end())
      {
        auto existing = std::find_if(found->second.begin(), found->second.end(), [&](const Release &item)
          { return item.version == version; });
        if (existing != found->second.end())
        {
          if (!platform_->authorize_publication(authorization.substr(7), publisher,
                                                package, version, content_id))
            return status(401, "unauthorized");
          if (existing->content_id != content_id || existing->contract != contract)
            return status(409, "version_conflict");
          auto object = config_.root / object_path(content_id);
          if (fs::exists(object) && sha256_id(read_file(object)) != content_id)
            return status(500, "registry_error");
          write_immutable(object_path(content_id), content);
          return status(200, "already_exists_same_content");
        }
      }
      const auto existing_versions = found == releases_.end() ? 0 : found->second.size();
      if (existing_versions >= config_.maximum_versions_per_package)
        return status(429, "package_version_quota_exceeded");
      std::size_t package_count = 0;
      std::uint64_t publisher_bytes = 0;
      for (const auto &[existing_key, versions] : releases_)
      {
        if (existing_key.first != publisher) continue;
        ++package_count;
        for (const auto &release : versions)
        {
          std::error_code error;
          const auto size = fs::file_size(config_.root / object_path(release.content_id), error);
          if (error) return status(500, "registry_error");
          if (publisher_bytes > config_.maximum_publisher_bytes ||
              size > config_.maximum_publisher_bytes - publisher_bytes)
            return status(429, "publisher_storage_quota_exceeded");
          publisher_bytes += size;
        }
      }
      if (found == releases_.end() && package_count >= config_.maximum_packages_per_publisher)
        return status(429, "publisher_package_quota_exceeded");
      if (publisher_bytes > config_.maximum_publisher_bytes ||
          content.size() > config_.maximum_publisher_bytes - publisher_bytes)
        return status(429, "publisher_storage_quota_exceeded");
      // Account for object staging and the next immutable signed snapshot.
      // This is admission headroom, not a transactional disk reservation.
      if (!has_storage_capacity(config_.root, config_.minimum_free_bytes,
                                3 * content.size() + 4 * 1024 * 1024))
        return status(507, "insufficient_storage");
      if (!platform_->authorize_publication(authorization.substr(7), publisher,
                                            package, version, content_id))
        return status(401, "unauthorized");
      write_immutable(object_path(content_id), content);
      auto &releases = releases_[key];
      releases.push_back(Release{version, content_id, contract});
      std::sort(releases.begin(), releases.end(), version_less);
      try { publish_snapshot(); }
      catch (...)
      {
        // The head rename may have succeeded even if its directory sync
        // reported an error. Reconstruct the visible state before accepting
        // another publication; an unreadable state makes this process read-only.
        releases_.clear();
        sequence_ = 0;
        snapshot_id_.clear();
        try { load_state(); }
        catch (...) { storage_healthy_ = false; }
        return status(500, "registry_error");
      }
      try
      {
        database_->execute("INSERT OR IGNORE INTO release_catalog "
            "(publisher,package,version,content_id,published_at) VALUES (?,?,?,?,strftime('%s','now'))",
            {publisher, package, version, content_id});
        reconcile_catalog();
      }
      catch (const std::exception &) { /* Signed publication is already committed; reconcile on restart. */ }
      return status(201, "accepted");
    }
    catch (const std::invalid_argument &) { return status(422, "invalid_package"); }
    catch (const rix::Json::exception &) { return status(400, "invalid_package"); }
    catch (const toml::parse_error &) { return status(422, "invalid_package"); }
    catch (const std::exception &) { return status(500, "registry_error"); }
  }

  rix::Response Registry::lifecycle(const rix::Request &request)
  {
    const auto publisher = std::string(request.param("publisher"));
    const auto package = std::string(request.param("package"));
    const auto version = std::string(request.param("version"));
    if (!valid_name(publisher) || !valid_name(package) || !valid_version(version))
      return status(404, "not_found");
    const auto body = request.json_body();
    if (!body || !body->is_object() || !body->contains("state") || !(*body)["state"].is_string() ||
        !body->contains("reason") || !(*body)["reason"].is_string())
      return status(400, "invalid_lifecycle");
    const auto state = (*body)["state"].get<std::string>();
    const auto reason = (*body)["reason"].get<std::string>();
    if ((state != "published" && state != "deprecated" && state != "yanked" && state != "revoked") ||
        reason.empty() || reason.size() > 500 || reason.find_first_of("\r\n\0", 0, 3) != reason.npos)
      return status(422, "invalid_lifecycle");
    auto actor = platform_->authorize_lifecycle(request, publisher, state == "revoked");
    if (!actor) return status(403, "lifecycle_forbidden");
    std::lock_guard lock(mutex_);
    if (!storage_healthy_) return status(500, "registry_error");
    try
    {
      if (!has_storage_capacity(config_.root, config_.minimum_free_bytes, 4 * 1024 * 1024))
        return status(507, "insufficient_storage");
    }
    catch (const fs::filesystem_error &) { return status(500, "registry_error"); }
    auto found = releases_.find({publisher, package});
    if (found == releases_.end()) return status(404, "not_found");
    auto release = std::find_if(found->second.begin(), found->second.end(), [&](const Release &value)
      { return value.version == version; });
    if (release == found->second.end()) return status(404, "not_found");
    if (release->state == "revoked" && state != "revoked") return status(409, "revocation_is_terminal");
    if (release->state == state && release->reason == (state == "published" ? std::string{} : reason))
      return status(200, "unchanged");
    const auto subject = publisher + "/" + package + "@" + version + ": " + reason;
    try
    {
      database_->execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
          {std::to_string(detail::now()), std::to_string(*actor), "version.transition_requested." + state,
           subject});
    }
    catch (...) { return status(500, "registry_error"); }
    release->state = state;
    release->reason = state == "published" ? "" : reason;
    try { publish_snapshot(); }
    catch (...)
    {
      releases_.clear(); sequence_ = 0; snapshot_id_.clear();
      try { load_state(); } catch (...) { storage_healthy_ = false; }
      return status(500, "registry_error");
    }
    try
    {
      database_->execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
          {std::to_string(detail::now()), std::to_string(*actor), "version." + state,
           subject});
    }
    catch (...) { /* Actor and reason are durable in the intent record; the signed state is authoritative. */ }
    rix::Response response;
    return response.json({{"publisher", publisher}, {"package", package}, {"version", version},
                          {"state", state}, {"reason", release->reason}});
  }

  rix::Response Registry::metadata(const rix::Request &request)
  {
    if (request.param("registry") != config_.registry_id) return status(404, "not_found");
    std::lock_guard lock(mutex_);
    if (!storage_healthy_) return status(500, "registry_error");
    if (!sequence_) return status(404, "not_found");
    fs::path path;
    auto sequence = request.param("sequence"), digest = request.param("digest");
    if (sequence.empty()) path = fs::path("metadata/v1/registries") / config_.registry_id / "head.toml";
    else
    {
      if (sequence.empty() || (sequence.size() > 1 && sequence.front() == '0') ||
          !std::all_of(sequence.begin(), sequence.end(), [](char ch) { return ch >= '0' && ch <= '9'; }) ||
          !valid_digest("sha256:" + std::string(digest)))
        return status(404, "not_found");
      path = fs::path("metadata/v1/registries") / config_.registry_id /
             "snapshots" / std::string(sequence) / "sha256" / std::string(digest);
      if (request.param("publisher").empty()) path /= "snapshot.toml";
      else
      {
        auto publisher = request.param("publisher"), name = request.param("name");
        if (!valid_name(publisher) || !name.ends_with(".toml") ||
            !valid_name(name.substr(0, name.size() - 5))) return status(404, "not_found");
        path /= fs::path("publishers") / std::string(publisher) / "packages" / std::string(name);
      }
    }
    if (!fs::is_regular_file(config_.root / path)) return status(404, "not_found");
    rix::Response response;
    return response.file((config_.root / path).string(), "application/toml");
  }
  rix::Response Registry::object(const rix::Request &request)
  {
    rix::Validation fields{request};
    fields.param("prefix", 2, 2).param("digest", 62, 62);
    if (auto error = fields.error()) return *error;
    auto prefix = request.param("prefix"), suffix = request.param("digest");
    auto digest = "sha256:" + std::string(prefix) + std::string(suffix);
    if (!valid_digest(digest) || prefix.size() != 2) return status(404, "not_found");
    std::lock_guard lock(mutex_);
    if (!storage_healthy_) return status(500, "registry_error");
    auto path = config_.root / object_path(digest);
    if (!fs::is_regular_file(path)) return status(404, "not_found");
    if (sha256_file_id(path) != digest) return status(500, "registry_error");
    rix::Response response;
    return response.file(path.string(), "application/octet-stream");
  }
  void Registry::register_routes(rix::App &app)
  {
    app.use([this](rix::Request &request, rix::Next &next)
    {
      auto response = next();
      if (request.header("Origin") == config_.public_origin)
        response.header("Access-Control-Allow-Origin", config_.public_origin)
            .header("Access-Control-Allow-Credentials", "true")
            .header("Vary", "Origin");
      return response;
    });
    const auto preflight = [this](const rix::Request &request)
    {
      if (request.header("Origin") != config_.public_origin)
        return status(403, "forbidden");
      rix::Response response;
      return response.no_content()
          .header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
          .header("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token")
          .header("Access-Control-Max-Age", "600");
    };
    for (auto path : {"/api/v1/me", "/api/v1/logout", "/api/v1/publishers",
                      "/api/v1/publishers/{name}", "/api/v1/publishers/{name}/members",
                      "/api/v1/publishers/{name}/members/{id}",
                      "/api/v1/publishers/{name}/invitations", "/api/v1/invitations",
                      "/api/v1/invitations/{id}/accept", "/api/v1/tokens",
                      "/api/v1/tokens/{id}", "/api/v1/authorizations/{code}",
                      "/api/v1/authorizations/{code}/approve",
                      "/api/v1/authorizations/{code}/deny", "/api/v1/catalog",
                      "/api/v1/catalog/{publisher}/{package}",
                      "/api/v1/catalog/publishers/{name}",
                      "/api/v1/catalog/{publisher}/{package}/versions/{version}"})
      app.options(path, preflight);
    app.options("/api/v1/packages/{publisher}/{package}/versions/{version}/lifecycle", preflight);
    app.options("/api/v1/stats", preflight);
    app.options("/api/v1/sessions", preflight);
    app.options("/api/v1/sessions/{id}", preflight);
    for (auto path : {"/api/v1/admin/accounts", "/api/v1/admin/accounts/{id}/suspension",
                      "/api/v1/admin/publishers/{name}/suspension", "/api/v1/admin/audit",
                      "/api/v1/admin/packages",
                      "/api/v1/admin/packages/{publisher}/{package}/visibility"})
      app.options(path, preflight);
    auto guarded_metadata = [this](const rix::Request &request)
    {
      try { return metadata(request); }
      catch (const std::exception &) { return status(500, "registry_error"); }
    };
    app.get("/health", [] { return rix::json("status", "ok"); });
    app.get("/ready", [this]
    {
      try
      {
        std::lock_guard lock(mutex_);
        if (!storage_healthy_ || database_->query("SELECT 1").empty() ||
            !has_storage_capacity(config_.root, config_.minimum_free_bytes, 0))
          return status(503, "not_ready");
        return status(200, "ready");
      }
      catch (const std::exception &) { return status(503, "not_ready"); }
    });
    app.stream_post("/packages", [this](rix::Request &request) { return publish(request); });
    app.get("/metadata/v1/registries/{registry}/head.toml",
      guarded_metadata);
    app.get("/metadata/v1/registries/{registry}/trust.toml", [this](const rix::Request &request)
    {
      if (request.param("registry") != config_.registry_id || trust_manifest_bytes_.empty())
        return status(404, "not_found");
      rix::Response response;
      return response.text(trust_manifest_bytes_).header("Content-Type", "application/toml")
          .header("Cache-Control", "no-store");
    });
    app.get("/metadata/v1/registries/{registry}/snapshots/{sequence}/sha256/{digest}/snapshot.toml",
      guarded_metadata);
    app.get("/metadata/v1/registries/{registry}/snapshots/{sequence}/sha256/{digest}/publishers/{publisher}/packages/{name}",
      guarded_metadata);
    app.get("/objects/sha256/{prefix}/{digest}",
      [this](const rix::Request &request)
      {
        try { return object(request); }
        catch (const std::exception &) { return status(500, "registry_error"); }
      });
    app.get("/api/v1/catalog", [this](const rix::Request &request) { return catalog(request); });
    app.get("/api/v1/stats", [this] { return statistics(); });
    app.get("/api/v1/catalog/publishers/{name}",
      [this](const rix::Request &request) { return catalog_publisher(request); });
    app.get("/api/v1/catalog/{publisher}/{package}",
      [this](const rix::Request &request) { return catalog_package(request); });
    app.get("/api/v1/catalog/{publisher}/{package}/versions/{version}",
      [this](const rix::Request &request) { return catalog_version(request); });
    app.put("/api/v1/packages/{publisher}/{package}/versions/{version}/lifecycle",
      [this](const rix::Request &request) { return lifecycle(request); });
    app.get("/api/v1/catalog/{publisher}/{package}/versions/{version}/download",
      [this](const rix::Request &request) { return attributed_object(request); });
    platform_->register_routes(app);
  }
}
