#include <registry/Platform.hpp>
#include <registry/Protocol.hpp>
#include "PlatformUtil.hpp"

#include <charconv>

namespace registry
{
  namespace
  {
    std::string account_id(std::string_view value)
    {
      std::uint64_t parsed{};
      auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
      if (result.ec != std::errc{} || result.ptr != value.data() + value.size() ||
          !parsed || value.size() > 19) return {};
      return std::string(value);
    }
  }

  void Platform::register_admin_routes(rix::App &app)
  {
    app.get("/api/v1/admin/accounts", [this](const rix::Request &request)
    {
      auto actor = account(request);
      if (!actor || !actor->administrator) return detail::error(403, "administrator_required");
      auto rows = database_.query("SELECT id,github_id,login,suspended,created_at FROM accounts "
                                  "ORDER BY id DESC LIMIT 100");
      rix::Json items = rix::Json::array();
      for (const auto &row : rows)
        items.push_back({{"id", detail::integer(row[0])},
                         {"github_id", detail::integer(row[1])},
                         {"login", detail::text(row[2])},
                         {"suspended", detail::integer(row[3]) != 0},
                         {"created_at", detail::integer(row[4])}});
      rix::Response response;
      return response.header("Cache-Control", "no-store").json({{"accounts", items}});
    });

    app.put("/api/v1/admin/accounts/{id}/suspension", [this](const rix::Request &request)
    {
      auto actor = account(request);
      if (!actor || !actor->administrator) return detail::error(403, "administrator_required");
      if (!csrf_valid(request, *actor)) return detail::error(403, "csrf_rejected");
      auto id = account_id(request.param("id"));
      auto body = request.json_body();
      if (id.empty() || !body || !body->is_object() || !body->contains("suspended") ||
          !(*body)["suspended"].is_boolean()) return detail::error(400, "invalid_suspension");
      const bool suspended = (*body)["suspended"].get<bool>();
      if (id == std::to_string(actor->id) && suspended)
        return detail::error(409, "cannot_suspend_self");
      auto tx = database_.transaction();
      if (tx.execute("UPDATE accounts SET suspended=? WHERE id=?",
                     {suspended ? "1" : "0", id}) != 1)
        return detail::error(404, "account_not_found");
      if (suspended)
      {
        tx.execute("UPDATE sessions SET revoked_at=? WHERE account_id=? AND revoked_at IS NULL",
                   {std::to_string(detail::now()), id});
        tx.execute("UPDATE access_tokens SET revoked_at=? WHERE owner_id=? AND revoked_at IS NULL",
                   {std::to_string(detail::now()), id});
      }
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(actor->id),
                  suspended ? "account.suspend" : "account.restore", id});
      tx.commit();
      rix::Response response;
      return response.json({{"id", id}, {"suspended", suspended}});
    });

    app.put("/api/v1/admin/publishers/{name}/suspension", [this](const rix::Request &request)
    {
      auto actor = account(request);
      if (!actor || !actor->administrator) return detail::error(403, "administrator_required");
      if (!csrf_valid(request, *actor)) return detail::error(403, "csrf_rejected");
      auto name = request.param("name");
      auto body = request.json_body();
      if (!valid_name(name) || !body || !body->is_object() ||
          !body->contains("suspended") || !(*body)["suspended"].is_boolean())
        return detail::error(400, "invalid_suspension");
      const bool suspended = (*body)["suspended"].get<bool>();
      auto tx = database_.transaction();
      if (tx.execute("UPDATE publishers SET suspended=? WHERE name=?",
                     {suspended ? "1" : "0", name}) != 1)
        return detail::error(404, "publisher_not_found");
      if (suspended)
        tx.execute("UPDATE access_tokens SET revoked_at=? WHERE publisher=? AND revoked_at IS NULL",
                   {std::to_string(detail::now()), name});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(actor->id),
                  suspended ? "publisher.suspend" : "publisher.restore", name});
      tx.commit();
      rix::Response response;
      return response.json({{"name", name}, {"suspended", suspended}});
    });

    app.get("/api/v1/admin/audit", [this](const rix::Request &request)
    {
      auto actor = account(request);
      if (!actor || !actor->administrator) return detail::error(403, "administrator_required");
      auto rows = database_.query("SELECT id,at,actor_id,action,subject FROM audit_events "
                                  "ORDER BY id DESC LIMIT 100");
      rix::Json events = rix::Json::array();
      for (const auto &row : rows)
        events.push_back({{"id", detail::integer(row[0])}, {"at", detail::integer(row[1])},
                          {"actor_id", row[2] ? rix::Json(detail::integer(row[2])) : rix::Json(nullptr)},
                          {"action", detail::text(row[3])}, {"subject", detail::text(row[4])}});
      rix::Response response;
      return response.header("Cache-Control", "no-store").json({{"events", events}});
    });

    app.get("/api/v1/admin/packages", [this](const rix::Request &request)
    {
      auto actor = account(request);
      if (!actor || !actor->administrator) return detail::error(403, "administrator_required");
      auto rows = database_.query("SELECT publisher,package,reason,updated_at FROM package_visibility "
                                  "WHERE hidden=1 ORDER BY updated_at DESC LIMIT 100");
      rix::Json packages = rix::Json::array();
      for (const auto &row : rows)
        packages.push_back({{"publisher", detail::text(row[0])}, {"package", detail::text(row[1])},
                            {"reason", detail::text(row[2])}, {"updated_at", detail::integer(row[3])}});
      rix::Response response;
      return response.header("Cache-Control", "no-store").json({{"packages", packages}});
    });

    app.put("/api/v1/admin/packages/{publisher}/{package}/visibility",
            [this](const rix::Request &request)
    {
      auto actor = account(request);
      if (!actor || !actor->administrator) return detail::error(403, "administrator_required");
      if (!csrf_valid(request, *actor)) return detail::error(403, "csrf_rejected");
      auto publisher = request.param("publisher"), package = request.param("package");
      auto body = request.json_body();
      if (!valid_name(publisher) || !valid_name(package) || !body || !body->is_object() ||
          !body->contains("hidden") || !(*body)["hidden"].is_boolean())
        return detail::error(400, "invalid_visibility");
      const bool hide = (*body)["hidden"].get<bool>();
      if (body->contains("reason") && !(*body)["reason"].is_string())
        return detail::error(422, "invalid_visibility");
      const auto reason = body->value("reason", std::string{});
      if (reason.size() > 500 || (hide && reason.empty()))
        return detail::error(422, "invalid_visibility");
      auto tx = database_.transaction();
      if (tx.query("SELECT 1 FROM release_catalog WHERE publisher=? AND package=? LIMIT 1",
                   {publisher, package}).empty())
        return detail::error(404, "package_not_found");
      tx.execute("INSERT INTO package_visibility(publisher,package,hidden,reason,updated_at,updated_by) "
                 "VALUES(?,?,?,?,?,?) ON CONFLICT(publisher,package) DO UPDATE SET "
                 "hidden=excluded.hidden,reason=excluded.reason,updated_at=excluded.updated_at,"
                 "updated_by=excluded.updated_by",
                 {publisher, package, hide ? "1" : "0", reason,
                  std::to_string(detail::now()), std::to_string(actor->id)});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(actor->id),
                  hide ? "package.hide" : "package.restore", std::string(publisher) + "/" + std::string(package)});
      tx.commit();
      rix::Response response;
      return response.json({{"publisher", publisher}, {"package", package}, {"hidden", hide}});
    });
  }
}
