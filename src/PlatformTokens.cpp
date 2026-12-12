#include <registry/Platform.hpp>
#include <registry/Registry.hpp>
#include <registry/Protocol.hpp>
#include "PlatformUtil.hpp"

namespace registry
{
  bool Platform::authorize_publication(std::string_view token,
      std::string_view publisher, std::string_view package,
      std::string_view version, std::string_view content_id, bool consume)
  {
    for (const auto &[name, configured] : config_.publisher_tokens)
      if (name == publisher && detail::equal_secret(token, configured))
      {
        auto state = database_.query("SELECT suspended FROM publishers WHERE name=?", {publisher});
        return state.empty() || detail::integer(state[0][0]) == 0;
      }
    if (token.size() > 128) return false;
    if (token.starts_with("vixr_"))
    {
      auto tx = database_.transaction();
      auto rows = tx.query(
          "SELECT t.id FROM access_tokens t JOIN accounts a ON a.id=t.owner_id "
          "JOIN publishers p ON p.name=t.publisher "
          "JOIN memberships m ON m.publisher=p.name AND m.account_id=a.id "
          "WHERE t.secret_hash=? AND t.publisher=? AND (t.package IS NULL OR t.package=?) "
          "AND t.permission='publish' AND t.expires_at>? AND t.revoked_at IS NULL "
          "AND a.suspended=0 AND p.suspended=0 AND m.role IN ('owner','maintainer')",
          {sha256_id(token), publisher, package, std::to_string(detail::now())});
      if (rows.empty()) return false;
      if (consume)
        tx.execute("UPDATE access_tokens SET last_used_at=? WHERE id=?",
                   {std::to_string(detail::now()), detail::text(rows[0][0])});
      tx.commit();
      return true;
    }
    if (token.starts_with("vixp_"))
    {
      auto tx = database_.transaction();
      auto rows = tx.query(
          "SELECT z.id FROM authorizations z JOIN publishers p ON p.name=z.publisher "
          "JOIN accounts a ON a.id=z.approved_by "
          "JOIN memberships m ON m.publisher=p.name AND m.account_id=a.id "
          "WHERE z.grant_hash=? AND z.publisher=? AND z.package=? "
          "AND z.version=? AND z.content_id=? AND z.state='approved' AND z.expires_at>? "
          "AND p.suspended=0 AND a.suspended=0 AND m.role IN ('owner','maintainer')",
          {sha256_id(token), publisher, package, version, content_id,
           std::to_string(detail::now())});
      if (rows.empty()) return false;
      if (consume)
        tx.execute("UPDATE authorizations SET state='consumed' WHERE id=? AND state='approved'",
                   {detail::text(rows[0][0])});
      tx.commit();
      return true;
    }
    return false;
  }

  void Platform::register_token_routes(rix::App &app)
  {
    app.get("/api/v1/tokens", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      auto rows = database_.query(
          "SELECT id,name,publisher,package,permission,created_at,expires_at,"
          "revoked_at,last_used_at FROM access_tokens WHERE owner_id=? "
          "ORDER BY created_at DESC LIMIT 100", {std::to_string(user->id)});
      auto result = rix::Json::array();
      for (const auto &row : rows)
      {
        rix::Json token = {
            {"id", detail::text(row[0])}, {"name", detail::text(row[1])},
            {"publisher", detail::text(row[2])}, {"permission", detail::text(row[4])},
            {"created_at", detail::integer(row[5])},
            {"expires_at", detail::integer(row[6])},
            {"revoked", row[7].has_value()}};
        token["package"] = row[3] ? rix::Json(*row[3]) : rix::Json(nullptr);
        token["last_used_at"] = row[8] ? rix::Json(detail::integer(row[8])) : rix::Json(nullptr);
        result.push_back(std::move(token));
      }
      rix::Response response;
      return response.header("Cache-Control", "no-store").json(rix::json("tokens", result));
    });

    app.post("/api/v1/tokens", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      auto body = request.json_body();
      if (!body || !body->is_object() || !body->contains("name") ||
          !(*body)["name"].is_string() || !body->contains("publisher") ||
          !(*body)["publisher"].is_string()) return detail::error(400, "invalid_token_request");
      const auto name = (*body)["name"].get<std::string>();
      const auto publisher = (*body)["publisher"].get<std::string>();
      if (name.empty() || name.size() > 80 || !valid_name(publisher))
        return detail::error(422, "invalid_token_request");
      std::string package;
      if (body->contains("package") && !(*body)["package"].is_null())
      {
        if (!(*body)["package"].is_string()) return detail::error(422, "invalid_token_request");
        package = (*body)["package"].get<std::string>();
        if (!valid_name(package)) return detail::error(422, "invalid_token_request");
      }
      int days = 30;
      if (body->contains("expires_in_days"))
      {
        if (!(*body)["expires_in_days"].is_number_integer())
          return detail::error(422, "invalid_token_request");
        days = (*body)["expires_in_days"].get<int>();
      }
      if (days < 1 || days > 90) return detail::error(422, "invalid_token_expiration");
      const auto membership = role(user->id, publisher);
      if (membership != "owner" && membership != "maintainer")
        return detail::error(403, "publisher_permission_denied");
      const auto id = detail::random_hex(12);
      const auto raw = "vixr_" + detail::random_hex();
      const auto expires = detail::now() + static_cast<std::int64_t>(days) * 86400;
      try
      {
        auto tx = database_.transaction();
        tx.execute("INSERT INTO access_tokens(id,secret_hash,owner_id,name,publisher,package,"
                   "permission,expires_at,created_at) VALUES(?,?,?,?,?,NULLIF(?,''),'publish',?,?)",
                   {id, sha256_id(raw), std::to_string(user->id), name, publisher, package,
                    std::to_string(expires), std::to_string(detail::now())});
        tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                   {std::to_string(detail::now()), std::to_string(user->id),
                    "token.create", publisher});
        tx.commit();
      }
      catch (const std::exception &) { return detail::error(500, "storage_error"); }
      rix::Response response;
      return response.created().header("Cache-Control", "no-store").json(rix::json(
          "id", id, "token", raw, "name", name, "publisher", publisher,
          "package", package.empty() ? rix::Json(nullptr) : rix::Json(package),
          "permission", "publish", "expires_at", expires));
    });

    app.del("/api/v1/tokens/{id}", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      if (request.param("id").size() != 24) return detail::error(404, "token_not_found");
      auto tx = database_.transaction();
      const auto changed = tx.execute("UPDATE access_tokens SET revoked_at=? WHERE id=? AND owner_id=? "
                                      "AND revoked_at IS NULL",
          {std::to_string(detail::now()), request.param("id"), std::to_string(user->id)});
      if (changed != 1) return detail::error(404, "token_not_found");
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(user->id),
                  "token.revoke", request.param("id")});
      tx.commit();
      rix::Response response;
      return response.no_content();
    });
  }
}
