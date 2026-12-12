#include <registry/Platform.hpp>
#include <registry/Registry.hpp>
#include <registry/OutboundHttps.hpp>
#include "PlatformUtil.hpp"

#include <limits>
#include <algorithm>

namespace registry
{
  namespace detail
  {
    GithubLookupResult lookup_github_username(const Config &config, std::string_view username)
    {
      if (username.empty() || username.size() > 39 || username.front() == '-' || username.back() == '-')
        return {GithubLookupStatus::invalid_username};
      for (char ch : username)
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-'))
          return {GithubLookupStatus::invalid_username};
      try
      {
        const auto reply = https_request(config.github_user_host, config.github_user_port,
          "/users/" + std::string(username), "GET", "",
          {{"Accept", "application/vnd.github+json"}}, config.github_ca_file);
        if (reply.status == 404) return {GithubLookupStatus::not_found};
        if (reply.status == 429) return {GithubLookupStatus::rate_limited};
        if (reply.status != 200) return {GithubLookupStatus::unavailable};
        const auto body = rix::Json::parse(reply.body, nullptr, false);
        if (!body.is_object() || !body.contains("id") ||
            !(body["id"].is_number_integer() || body["id"].is_number_unsigned()) ||
            !body.contains("login") || !body["login"].is_string())
          return {GithubLookupStatus::unavailable};
        const auto id = body["id"].get<std::int64_t>();
        const auto login = body["login"].get<std::string>();
        if (id <= 0 || login.empty() || login.size() > 128)
          return {GithubLookupStatus::unavailable};
        std::string avatar;
        if (body.contains("avatar_url") && body["avatar_url"].is_string())
          avatar = body["avatar_url"].get<std::string>().substr(0, 512);
        return {GithubLookupStatus::found, static_cast<std::uint64_t>(id), login, avatar};
      }
      catch (const std::exception &) { return {GithubLookupStatus::unavailable}; }
    }
  }

  std::optional<Platform::Account> Platform::account(const rix::Request &request)
  {
    const auto secret = detail::cookie(request.header("Cookie"), "vix_registry_session");
    if (secret.size() != 64) return std::nullopt;
    auto rows = database_.query(
        "SELECT a.id,a.github_id,a.login,a.display_name,a.avatar_url,s.csrf_token "
        "FROM sessions s JOIN accounts a ON a.id=s.account_id "
        "WHERE s.secret_hash=? AND s.expires_at>? AND s.revoked_at IS NULL AND a.suspended=0",
        {sha256_id(secret), std::to_string(detail::now())});
    if (rows.empty()) return std::nullopt;
    const auto &row = rows.front();
    return Account{detail::integer(row[0]), static_cast<std::uint64_t>(detail::integer(row[1])),
                   detail::text(row[2]), detail::text(row[3]), detail::text(row[4]),
                   detail::text(row[5]),
                   static_cast<std::uint64_t>(detail::integer(row[1])) == config_.administrator_github_id};
  }

  bool Platform::csrf_valid(const rix::Request &request, const Account &user) const
  {
    return request.header("Origin") == config_.public_origin &&
           detail::equal_secret(request.header("X-CSRF-Token"), user.csrf_token);
  }

  void Platform::register_auth_routes(rix::App &app)
  {
    app.get("/auth/github/start", [this](const rix::Request &request)
    {
      if (config_.github_client_id.empty()) return detail::error(503, "github_auth_unconfigured");
      std::string return_path = "/dashboard";
      if (auto code = request.query("authorization_code"); !code.empty())
      {
        if (code.size() != 11 || code[4] != '-' ||
            !std::all_of(code.begin(), code.end(), [](char ch)
              { return (ch >= 'A' && ch <= 'F') || (ch >= '0' && ch <= '9') || ch == '-'; }))
          return detail::error(400, "invalid_authorization_code");
        return_path = "/authorize?code=" + std::string(code);
      }
      const auto state = detail::random_hex();
      database_.execute("INSERT INTO oauth_states(secret_hash,expires_at,return_path) VALUES(?,?,?)",
                        {sha256_id(state), std::to_string(detail::now() + 600), return_path});
      auto url = config_.github_authorize_url + "?client_id=" +
          detail::form_encode(config_.github_client_id) + "&redirect_uri=" +
          detail::form_encode(config_.api_origin + "/auth/github/callback") +
          "&state=" + detail::form_encode(state);
      return detail::redirect(std::move(url),
          detail::fixed_cookie("vix_registry_oauth", state, 600));
    });

    app.get("/auth/github/callback", [this](const rix::Request &request)
    {
      try
      {
        if (config_.github_client_id.empty()) return detail::error(503, "github_auth_unconfigured");
        const auto state = request.query("state"), code = request.query("code");
        const auto saved = detail::cookie(request.header("Cookie"), "vix_registry_oauth");
        if (state.size() != 64 || code.empty() || code.size() > 256 ||
            !detail::equal_secret(state, saved)) return detail::error(400, "invalid_oauth_state");
        for (const char ch : code)
          if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'))
            return detail::error(400, "invalid_oauth_code");
        std::string return_path;
        {
          auto tx = database_.transaction();
          auto state_row = tx.query("SELECT return_path FROM oauth_states WHERE secret_hash=? AND expires_at>?",
                                    {sha256_id(state), std::to_string(detail::now())});
          if (state_row.empty()) return detail::error(400, "invalid_oauth_state");
          return_path = detail::text(state_row[0][0]);
          if (tx.execute("DELETE FROM oauth_states WHERE secret_hash=?",
                         {sha256_id(state)}) != 1)
            return detail::error(400, "invalid_oauth_state");
          tx.commit();
        }
        const auto form = "client_id=" + detail::form_encode(config_.github_client_id) +
            "&client_secret=" + detail::form_encode(config_.github_client_secret) +
            "&code=" + detail::form_encode(code) + "&redirect_uri=" +
            detail::form_encode(config_.api_origin + "/auth/github/callback");
        auto token_reply = https_request(config_.github_token_host, config_.github_token_port,
            config_.github_token_path, "POST", form,
            {{"Accept", "application/json"},
             {"Content-Type", "application/x-www-form-urlencoded"}}, config_.github_ca_file);
        if (token_reply.status != 200) return detail::error(502, "github_token_exchange_failed");
        auto token_json = rix::Json::parse(token_reply.body, nullptr, false);
        if (!token_json.is_object() || !token_json.contains("access_token") ||
            !token_json["access_token"].is_string())
          return detail::error(502, "github_token_exchange_failed");
        const auto token = token_json["access_token"].get<std::string>();
        if (token.empty() || token.size() > 4096)
          return detail::error(502, "github_token_exchange_failed");
        auto user_reply = https_request(config_.github_user_host, config_.github_user_port,
            config_.github_user_path, "GET", "",
            {{"Accept", "application/vnd.github+json"}, {"Authorization", "Bearer " + token}},
            config_.github_ca_file);
        if (user_reply.status != 200) return detail::error(502, "github_identity_failed");
        auto identity = rix::Json::parse(user_reply.body, nullptr, false);
        if (!identity.is_object() || !identity.contains("id") ||
            !(identity["id"].is_number_unsigned() || identity["id"].is_number_integer()) ||
            !identity.contains("login") || !identity["login"].is_string())
          return detail::error(502, "github_identity_failed");
        const auto github_id = identity["id"].get<std::int64_t>();
        const auto login = identity["login"].get<std::string>();
        if (github_id <= 0 || login.empty() || login.size() > 128)
          return detail::error(502, "github_identity_failed");
        auto display = identity.value("name", rix::Json{});
        auto avatar = identity.value("avatar_url", rix::Json{});
        const std::string display_name = display.is_string() ?
            display.get<std::string>().substr(0, 256) : "";
        const std::string avatar_url = avatar.is_string() ?
            avatar.get<std::string>().substr(0, 512) : "";
        const auto session = detail::random_hex(), csrf = detail::random_hex();
        auto tx = database_.transaction();
        tx.execute("INSERT INTO accounts(github_id,login,display_name,avatar_url,administrator,created_at,updated_at) "
                   "VALUES(?,?,?,?,?,?,?) ON CONFLICT(github_id) DO UPDATE SET "
                   "login=excluded.login,display_name=excluded.display_name,"
                   "avatar_url=excluded.avatar_url,updated_at=excluded.updated_at",
                   {std::to_string(github_id), login, display_name, avatar_url,
                    static_cast<std::uint64_t>(github_id) == config_.administrator_github_id ? "1" : "0",
                    std::to_string(detail::now()), std::to_string(detail::now())});
        const auto found = tx.query("SELECT id,suspended FROM accounts WHERE github_id=?",
                                    {std::to_string(github_id)});
        if (found.size() != 1 || detail::integer(found[0][1]))
          return detail::error(403, "account_suspended");
        tx.execute("INSERT INTO sessions(secret_hash,account_id,csrf_token,expires_at,created_at) "
                   "VALUES(?,?,?,?,?)",
                   {sha256_id(session), detail::text(found[0][0]), csrf,
                    std::to_string(detail::now() + 7 * 86400), std::to_string(detail::now())});
        tx.commit();
        return detail::redirect(config_.public_origin + return_path,
                        detail::fixed_cookie("vix_registry_session", session, 7 * 86400));
      }
      catch (const std::exception &)
      { return detail::error(502, "github_auth_failed"); }
    });

    app.get("/api/v1/me", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      rix::Response response;
      return response.header("Cache-Control", "no-store").json(rix::json(
          "id", user->id, "github_id", user->github_id, "login", user->login,
          "display_name", user->display_name, "avatar_url", user->avatar_url,
          "administrator", user->administrator, "csrf_token", user->csrf_token));
    });
    app.post("/api/v1/logout", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      const auto secret = detail::cookie(request.header("Cookie"), "vix_registry_session");
      database_.execute("UPDATE sessions SET revoked_at=? WHERE secret_hash=?",
                        {std::to_string(detail::now()), sha256_id(secret)});
      rix::Response response;
      return response.no_content().header("Set-Cookie",
          detail::fixed_cookie("vix_registry_session", "", 0));
    });
    app.get("/api/v1/sessions", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      auto secret = detail::cookie(request.header("Cookie"), "vix_registry_session");
      auto current = sha256_id(secret);
      auto rows = database_.query("SELECT secret_hash,created_at,expires_at FROM sessions "
          "WHERE account_id=? AND revoked_at IS NULL AND expires_at>? "
          "ORDER BY created_at DESC LIMIT 100",
          {std::to_string(user->id), std::to_string(detail::now())});
      auto sessions = rix::Json::array();
      for (const auto &row : rows)
      {
        auto hash = detail::text(row[0]);
        sessions.push_back(rix::json("id", hash.substr(7),
            "created_at", detail::integer(row[1]),
            "expires_at", detail::integer(row[2]), "current", hash == current));
      }
      rix::Response response;
      return response.header("Cache-Control", "no-store").json(rix::json("sessions", sessions));
    });
    app.del("/api/v1/sessions/{id}", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      auto id = request.param("id");
      if (id.size() != 64 || !std::all_of(id.begin(), id.end(), [](char ch)
            { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); }))
        return detail::error(404, "session_not_found");
      if (database_.execute("UPDATE sessions SET revoked_at=? WHERE secret_hash=? "
          "AND account_id=? AND revoked_at IS NULL",
          {std::to_string(detail::now()), "sha256:" + std::string(id),
           std::to_string(user->id)}) != 1)
        return detail::error(404, "session_not_found");
      rix::Response response;
      return response.no_content();
    });
  }
}
