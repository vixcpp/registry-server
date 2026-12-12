#pragma once

#include <registry/Database.hpp>
#include <rix/rix.hpp>

#include <string>
#include <string_view>
#include <optional>
#include <cstdint>

namespace registry
{
  struct Config;

  class Platform final
  {
  public:
    Platform(const Config &config, Database &database)
      : config_(config), database_(database) {}
    void register_routes(rix::App &app);
    bool authorize_publication(std::string_view token, std::string_view publisher,
                               std::string_view package, std::string_view version,
                               std::string_view content_id, bool consume = true);
    std::optional<std::int64_t> authorize_lifecycle(const rix::Request &request,
      std::string_view publisher, bool administrator_only);
  private:
    struct Account
    {
      std::int64_t id{};
      std::uint64_t github_id{};
      std::string login;
      std::string display_name;
      std::string avatar_url;
      std::string csrf_token;
      bool administrator{};
    };
    std::optional<Account> account(const rix::Request &request);
    bool csrf_valid(const rix::Request &request, const Account &account) const;
    std::string role(std::int64_t account_id, std::string_view publisher);
    void register_auth_routes(rix::App &app);
    void register_publisher_routes(rix::App &app);
    void register_token_routes(rix::App &app);
    void register_authorization_routes(rix::App &app);
    void register_admin_routes(rix::App &app);
    const Config &config_;
    Database &database_;
  };
}
