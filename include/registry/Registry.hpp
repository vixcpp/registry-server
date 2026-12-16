#pragma once

#include <registry/Protocol.hpp>
#include <registry/Database.hpp>
#include <rix/rix.hpp>

#include <array>
#include <filesystem>
#include <map>
#include <mutex>
#include <memory>
#include <string>
#include <vector>

namespace registry
{
  class Platform;
  struct Config
  {
    std::string registry_id;
    std::string authority_id;
    std::string key_id;
    std::filesystem::path root;
    std::filesystem::path private_key;
    std::filesystem::path trust_manifest;
    std::filesystem::path recovery_public_key;
    std::filesystem::path certificate;
    std::filesystem::path tls_key;
    std::map<std::string, std::string> publisher_tokens;
    std::uint16_t port{8443};
    std::size_t maximum_publication_bytes{8 * 1024 * 1024};
    std::size_t maximum_packages_per_publisher{1000};
    std::size_t maximum_versions_per_package{1000};
    std::uint64_t maximum_publisher_bytes{2ULL * 1024 * 1024 * 1024};
    std::uint64_t minimum_free_bytes{256ULL * 1024 * 1024};
    std::size_t max_active_connections{32};
    std::size_t handler_workers{4};
    std::size_t pending_handlers{8};
    std::uint32_t operation_timeout_ms{30000};
    std::string public_origin{"https://registry.vixcpp.com"};
    std::string api_origin;
    std::string github_client_id;
    std::string github_client_secret;
    std::uint64_t administrator_github_id{};
    std::string administrator_github_username;
    bool development{};
    std::string github_authorize_url{"https://github.com/login/oauth/authorize"};
    std::string github_token_host{"github.com"};
    std::uint16_t github_token_port{443};
    std::string github_token_path{"/login/oauth/access_token"};
    std::string github_user_host{"api.github.com"};
    std::uint16_t github_user_port{443};
    std::string github_user_path{"/user"};
    std::string github_ca_file;
  };

  Config load_config(const std::filesystem::path &path, bool validation_only = false);

  class Registry final
  {
  public:
    explicit Registry(Config config, bool validate_only = false);
    ~Registry();
    void register_routes(rix::App &app);
    const Config &config() const noexcept { return config_; }
  private:
    using PackageKey = std::pair<std::string, std::string>;
    rix::Response publish(rix::Request &request);
    rix::Response metadata(const rix::Request &request);
    rix::Response object(const rix::Request &request);
    rix::Response catalog(const rix::Request &request);
    rix::Response catalog_package(const rix::Request &request);
    rix::Response catalog_publisher(const rix::Request &request);
    rix::Response statistics();
    rix::Response catalog_version(const rix::Request &request);
    rix::Response lifecycle(const rix::Request &request);
    rix::Response attributed_object(const rix::Request &request);
    void reconcile_catalog();
    void load_state();
    void publish_snapshot();
    void write_immutable(const std::filesystem::path &relative, std::string_view data);
    void replace_head(std::string_view data);
    std::string read_relative(const std::filesystem::path &relative) const;
    std::filesystem::path object_path(std::string_view digest) const;
    std::filesystem::path snapshot_base(std::uint64_t sequence, std::string_view digest) const;
    std::string sign(std::string_view payload) const;

    Config config_;
    std::array<std::uint8_t, 32> signing_key_{};
    std::string trust_manifest_bytes_;
    std::map<std::string, std::string> trust_keys_;
    std::uint64_t trust_generation_{};
    std::map<PackageKey, std::vector<Release>> releases_;
    std::uint64_t sequence_{};
    std::string snapshot_id_;
    bool storage_healthy_{true};
    std::mutex mutex_;
    std::unique_ptr<Database> database_;
    std::unique_ptr<Platform> platform_;
  };
}
