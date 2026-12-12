#include <registry/Platform.hpp>
#include <registry/Registry.hpp>
#include <registry/Protocol.hpp>
#include "PlatformUtil.hpp"

#include <algorithm>
#include <cctype>
#include <mutex>

namespace registry
{
  namespace
  {
    // A bounded process-local throttle protects the short public user code.
    // The code carries 40 random bits and expires after ten minutes.
    bool code_attempt_allowed()
    {
      static std::mutex mutex;
      static std::int64_t window{};
      static unsigned attempts{};
      std::lock_guard lock(mutex);
      const auto minute = detail::now() / 60;
      if (minute != window) { window = minute; attempts = 0; }
      return ++attempts <= 120;
    }

    std::string user_code()
    {
      auto raw = detail::random_hex(5);
      std::transform(raw.begin(), raw.end(), raw.begin(),
          [](unsigned char ch) { return static_cast<char>(std::toupper(ch)); });
      return raw.substr(0, 4) + '-' + raw.substr(4);
    }

    std::string grant_for(std::string_view poll_secret)
    { return "vixp_" + sha256_id("grant:" + std::string(poll_secret)).substr(7); }
  }

  void Platform::register_authorization_routes(rix::App &app)
  {
    app.post("/api/v1/authorizations", [this](const rix::Request &request)
    {
      if (!code_attempt_allowed()) return detail::error(429, "authorization_rate_limited");
      auto body = request.json_body();
      if (!body || !body->is_object()) return detail::error(400, "invalid_authorization");
      for (const auto key : {"registry", "publisher", "package", "version", "content_id"})
        if (!body->contains(key) || !(*body)[key].is_string())
          return detail::error(400, "invalid_authorization");
      const auto registry_id = (*body)["registry"].get<std::string>();
      const auto publisher = (*body)["publisher"].get<std::string>();
      const auto package = (*body)["package"].get<std::string>();
      const auto version = (*body)["version"].get<std::string>();
      const auto content_id = (*body)["content_id"].get<std::string>();
      if (registry_id != config_.registry_id || !valid_name(publisher) ||
          !valid_name(package) || !valid_version(version) || !valid_digest(content_id))
        return detail::error(422, "invalid_authorization");
      auto exists = database_.query("SELECT name FROM publishers WHERE name=? AND suspended=0", {publisher});
      if (exists.empty()) return detail::error(404, "publisher_not_found");
      const auto id = detail::random_hex(16);
      const auto code = user_code();
      const auto poll = "vixpoll_" + detail::random_hex();
      const auto grant = grant_for(poll);
      const auto expiry = detail::now() + 600;
      database_.execute("INSERT INTO authorizations(id,code_hash,poll_hash,grant_hash,publisher,"
          "package,version,content_id,expires_at,state) VALUES(?,?,?,?,?,?,?,?,?,'pending')",
          {id, sha256_id(code), sha256_id(poll), sha256_id(grant), publisher,
           package, version, content_id, std::to_string(expiry)});
      rix::Response response;
      return response.created().header("Cache-Control", "no-store").json(rix::json(
          "authorization_url", config_.public_origin + "/authorize?code=" + code,
          "package_url", config_.public_origin + "/" + publisher + "/" + package,
          "code", code, "poll_token", poll, "expires_in", 600, "interval", 2));
    });

    app.post("/api/v1/authorizations/poll", [this](const rix::Request &request)
    {
      auto body = request.json_body();
      if (!body || !body->is_object() || !body->contains("poll_token") ||
          !(*body)["poll_token"].is_string()) return detail::error(400, "invalid_poll");
      const auto poll = (*body)["poll_token"].get<std::string>();
      if (!poll.starts_with("vixpoll_") || poll.size() != 72)
        return detail::error(404, "authorization_not_found");
      auto tx = database_.transaction();
      auto rows = tx.query("SELECT id,state,expires_at,last_polled_at FROM authorizations WHERE poll_hash=?",
                           {sha256_id(poll)});
      if (rows.empty()) return detail::error(404, "authorization_not_found");
      const auto id = detail::text(rows[0][0]);
      const auto state = detail::text(rows[0][1]);
      const auto expiry = detail::integer(rows[0][2]);
      const auto last = detail::integer(rows[0][3]);
      if (expiry <= detail::now()) return detail::error(410, "authorization_expired");
      if (state == "pending" && last && detail::now() - last < 2)
        return detail::error(429, "poll_slow_down");
      tx.execute("UPDATE authorizations SET last_polled_at=? WHERE id=?",
                 {std::to_string(detail::now()), id});
      tx.commit();
      rix::Response response;
      response.header("Cache-Control", "no-store");
      if (state == "approved") return response.json(rix::json("status", state,
          "publication_token", grant_for(poll)));
      return response.json(rix::json("status", state));
    });

    app.get("/api/v1/authorizations/{code}", [this](const rix::Request &request)
    {
      if (!code_attempt_allowed()) return detail::error(429, "authorization_rate_limited");
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      const auto code = request.param("code");
      if (code.size() != 11) return detail::error(404, "authorization_not_found");
      auto rows = database_.query("SELECT publisher,package,version,content_id,expires_at,state "
                                  "FROM authorizations WHERE code_hash=?", {sha256_id(code)});
      if (rows.empty() || detail::integer(rows[0][4]) <= detail::now())
        return detail::error(404, "authorization_not_found");
      const auto publisher = detail::text(rows[0][0]);
      const auto membership = role(user->id, publisher);
      if (membership != "owner" && membership != "maintainer")
        return detail::error(403, "publisher_permission_denied");
      rix::Response response;
      return response.header("Cache-Control", "no-store").json(rix::json(
          "publisher", publisher, "package", detail::text(rows[0][1]),
          "version", detail::text(rows[0][2]), "content_id", detail::text(rows[0][3]),
          "expires_at", detail::integer(rows[0][4]), "status", detail::text(rows[0][5])));
    });

    auto decide = [this](const rix::Request &request, std::string_view decision)
    {
      if (!code_attempt_allowed()) return detail::error(429, "authorization_rate_limited");
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      const auto code = request.param("code");
      if (code.size() != 11) return detail::error(404, "authorization_not_found");
      auto tx = database_.transaction();
      auto rows = tx.query("SELECT id,publisher,state,expires_at FROM authorizations WHERE code_hash=?",
                           {sha256_id(code)});
      if (rows.empty() || detail::integer(rows[0][3]) <= detail::now())
        return detail::error(404, "authorization_not_found");
      if (detail::text(rows[0][2]) != "pending")
        return detail::error(409, "authorization_already_decided");
      const auto publisher = detail::text(rows[0][1]);
      auto membership = tx.query("SELECT m.role FROM memberships m JOIN publishers p "
          "ON p.name=m.publisher WHERE m.publisher=? AND m.account_id=? AND p.suspended=0",
          {publisher, std::to_string(user->id)});
      if (membership.empty() ||
          (detail::text(membership[0][0]) != "owner" && detail::text(membership[0][0]) != "maintainer"))
        return detail::error(403, "publisher_permission_denied");
      tx.execute("UPDATE authorizations SET state=?,approved_by=? WHERE id=? AND state='pending'",
                 {decision, std::to_string(user->id), detail::text(rows[0][0])});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(user->id),
                  decision == "approved" ? "authorization.approve" : "authorization.deny",
                  publisher});
      tx.commit();
      rix::Response response;
      return response.json(rix::json("status", decision));
    };
    app.post("/api/v1/authorizations/{code}/approve",
             [decide](const rix::Request &request) { return decide(request, "approved"); });
    app.post("/api/v1/authorizations/{code}/deny",
             [decide](const rix::Request &request) { return decide(request, "denied"); });
  }
}
