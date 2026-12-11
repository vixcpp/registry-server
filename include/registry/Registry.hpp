#pragma once

#include <registry/Protocol.hpp>
#include <rix/rix.hpp>

#include <array>
#include <filesystem>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace registry
{
  struct Config
  {
    std::string registry_id;
    std::string authority_id;
    std::string key_id;
    std::filesystem::path root;
    std::filesystem::path private_key;
    std::filesystem::path certificate;
    std::filesystem::path tls_key;
    std::map<std::string, std::string> publisher_tokens;
    std::uint16_t port{8443};
    std::size_t maximum_publication_bytes{8 * 1024 * 1024};
  };

  Config load_config(const std::filesystem::path &path);

  class Registry final
  {
  public:
    explicit Registry(Config config);
    void register_routes(rix::App &app);
    const Config &config() const noexcept { return config_; }
  private:
    using PackageKey = std::pair<std::string, std::string>;
    rix::Response publish(rix::Request &request);
    rix::Response metadata(const rix::Request &request);
    rix::Response object(const rix::Request &request);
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
    std::map<PackageKey, std::vector<Release>> releases_;
    std::uint64_t sequence_{};
    std::string snapshot_id_;
    bool storage_healthy_{true};
    std::mutex mutex_;
  };
}
