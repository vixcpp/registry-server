#include <registry/Platform.hpp>
#include <registry/Registry.hpp>
#include <registry/Protocol.hpp>
#include "PlatformUtil.hpp"

#include <algorithm>
#include <cctype>

namespace registry
{
  std::string Platform::role(std::int64_t account_id, std::string_view publisher)
  {
    auto rows = database_.query(
        "SELECT m.role FROM memberships m JOIN publishers p ON p.name=m.publisher "
        "WHERE m.account_id=? AND m.publisher=? AND p.suspended=0",
        {std::to_string(account_id), publisher});
    return rows.empty() ? "" : detail::text(rows[0][0]);
  }

  std::optional<std::int64_t> Platform::authorize_lifecycle(const rix::Request &request,
      std::string_view publisher, bool administrator_only)
  {
    auto actor = account(request);
    if (!actor || !csrf_valid(request, *actor)) return std::nullopt;
    if (actor->administrator) return actor->id;
    if (administrator_only) return std::nullopt;
    const auto membership = role(actor->id, publisher);
    if (membership != "owner" && membership != "maintainer") return std::nullopt;
    return actor->id;
  }

  void Platform::register_publisher_routes(rix::App &app)
  {
    app.get("/api/v1/publishers", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      auto rows = database_.query(
          "SELECT p.name,p.kind,m.role,p.description,p.suspended FROM publishers p "
          "JOIN memberships m ON m.publisher=p.name WHERE m.account_id=? "
          "ORDER BY p.name LIMIT 100", {std::to_string(user->id)});
      auto result = rix::Json::array();
      for (const auto &row : rows)
        result.push_back(rix::json("name", detail::text(row[0]), "kind", detail::text(row[1]),
            "role", detail::text(row[2]), "description", detail::text(row[3]),
            "suspended", detail::integer(row[4]) != 0));
      rix::Response response;
      return response.json(rix::json("publishers", result));
    });

    app.post("/api/v1/publishers", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      auto body = request.json_body();
      if (!body || !body->is_object() || !body->contains("name") ||
          !(*body)["name"].is_string() || !body->contains("kind") ||
          !(*body)["kind"].is_string()) return detail::error(400, "invalid_publisher");
      const auto name = (*body)["name"].get<std::string>();
      const auto kind = (*body)["kind"].get<std::string>();
      if (!valid_name(name) || name.size() > 64 ||
          (kind != "personal" && kind != "organization"))
        return detail::error(422, "invalid_publisher");
      if ((name == "vix" || name == "rix" || name == "vixcpp" || name == "admin") &&
          !user->administrator) return detail::error(403, "reserved_publisher");
      std::string login = user->login;
      std::transform(login.begin(), login.end(), login.begin(),
          [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
      if (kind == "personal" && name != login) return detail::error(403, "personal_name_mismatch");
      try
      {
        auto tx = database_.transaction();
        if (!tx.query("SELECT name FROM publishers WHERE name=?", {name}).empty())
          return detail::error(409, "publisher_exists");
        tx.execute("INSERT INTO publishers(name,kind,creator_id,created_at) VALUES(?,?,?,?)",
                   {name, kind, std::to_string(user->id), std::to_string(detail::now())});
        tx.execute("INSERT INTO memberships(publisher,account_id,role) VALUES(?,?,'owner')",
                   {name, std::to_string(user->id)});
        tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                   {std::to_string(detail::now()), std::to_string(user->id),
                    "publisher.create", name});
        tx.commit();
        rix::Response response;
        return response.created().json(rix::json("name", name, "kind", kind, "role", "owner"));
      }
      catch (const std::exception &) { return detail::error(500, "storage_error"); }
    });

    app.get("/api/v1/publishers/{name}", [this](const rix::Request &request)
    {
      const auto name = request.param("name");
      if (!valid_name(name)) return detail::error(404, "not_found");
      auto rows = database_.query("SELECT kind,description,created_at,suspended "
                                  "FROM publishers WHERE name=?", {name});
      if (rows.empty() || detail::integer(rows[0][3])) return detail::error(404, "not_found");
      rix::Response response;
      return response.json(rix::json("name", name, "kind", detail::text(rows[0][0]),
          "description", detail::text(rows[0][1]),
          "created_at", detail::integer(rows[0][2])));
    });
    app.put("/api/v1/publishers/{name}", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      const auto name = request.param("name");
      if (role(user->id, name) != "owner") return detail::error(403, "publisher_permission_denied");
      auto body = request.json_body();
      if (!body || !body->is_object() || !body->contains("description") ||
          !(*body)["description"].is_string()) return detail::error(400, "invalid_publisher_profile");
      auto description = (*body)["description"].get<std::string>();
      if (description.size() > 2000 || description.find('\0') != description.npos)
        return detail::error(422, "invalid_publisher_profile");
      auto tx = database_.transaction();
      tx.execute("UPDATE publishers SET description=? WHERE name=?", {description, name});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(user->id),
                  "publisher.profile", name});
      tx.commit();
      rix::Response response;
      return response.json(rix::json("name", name, "description", description));
    });

    app.get("/api/v1/publishers/{name}/members", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      const auto name = request.param("name");
      if (role(user->id, name).empty()) return detail::error(403, "publisher_permission_denied");
      auto rows = database_.query("SELECT a.id,a.github_id,a.login,m.role FROM memberships m "
          "JOIN accounts a ON a.id=m.account_id WHERE m.publisher=? ORDER BY a.login LIMIT 200", {name});
      auto result = rix::Json::array();
      for (const auto &row : rows)
        result.push_back(rix::json("id", detail::integer(row[0]),
            "github_id", detail::integer(row[1]), "login", detail::text(row[2]),
            "role", detail::text(row[3])));
      rix::Response response;
      return response.json(rix::json("members", result));
    });

    app.post("/api/v1/publishers/{name}/invitations", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      const auto name = request.param("name");
      if (role(user->id, name) != "owner") return detail::error(403, "publisher_permission_denied");
      auto kind = database_.query("SELECT kind FROM publishers WHERE name=?", {name});
      if (kind.empty() || detail::text(kind[0][0]) != "organization")
        return detail::error(422, "organization_required");
      auto body = request.json_body();
      if (!body || !body->is_object() || !body->contains("github_username") ||
          !(*body)["github_username"].is_string() || !body->contains("role") ||
          !(*body)["role"].is_string()) return detail::error(400, "invalid_invitation");
      const auto username = (*body)["github_username"].get<std::string>();
      const auto invited_role = (*body)["role"].get<std::string>();
      if (invited_role != "maintainer" && invited_role != "member")
        return detail::error(422, "invalid_invitation");
      const auto resolved = detail::lookup_github_username(config_, username);
      if (resolved.status == detail::GithubLookupStatus::invalid_username)
        return detail::error(422, "invalid_github_username");
      if (resolved.status == detail::GithubLookupStatus::not_found)
        return detail::error(404, "github_account_not_found");
      if (resolved.status == detail::GithubLookupStatus::rate_limited)
        return detail::error(503, "github_rate_limited");
      if (resolved.status != detail::GithubLookupStatus::found)
        return detail::error(502, "github_identity_unavailable");
      const auto target = std::to_string(resolved.id);
      auto tx = database_.transaction();
      if (!tx.query("SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id "
            "WHERE m.publisher=? AND a.github_id=?", {name, target}).empty())
        return detail::error(409, "already_a_member");
      if (!tx.query("SELECT 1 FROM invitations WHERE publisher=? AND target_github_id=? "
            "AND accepted_at IS NULL AND expires_at>?", {name, target, std::to_string(detail::now())}).empty())
        return detail::error(409, "invitation_already_pending");
      auto id = detail::random_hex(16);
      tx.execute("INSERT INTO invitations(id,publisher,target_github_id,role,expires_at,created_by) "
                        "VALUES(?,?,?,?,?,?)",
                        {id, name, target, invited_role,
                         std::to_string(detail::now() + 7 * 86400), std::to_string(user->id)});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
        {std::to_string(detail::now()), std::to_string(user->id),
         "publisher.invite", std::string(name) + ":" + target});
      tx.commit();
      rix::Response response;
      return response.created().json(rix::json("id", id, "publisher", name,
          "github_username", resolved.login, "avatar_url", resolved.avatar_url,
          "role", invited_role));
    });

    app.get("/api/v1/invitations", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      auto rows = database_.query("SELECT id,publisher,role,expires_at FROM invitations "
          "WHERE target_github_id=? AND accepted_at IS NULL AND expires_at>? "
          "ORDER BY expires_at LIMIT 100",
          {std::to_string(user->github_id), std::to_string(detail::now())});
      auto result = rix::Json::array();
      for (const auto &row : rows)
        result.push_back(rix::json("id", detail::text(row[0]),
            "publisher", detail::text(row[1]), "role", detail::text(row[2]),
            "expires_at", detail::integer(row[3])));
      rix::Response response;
      return response.json(rix::json("invitations", result));
    });

    app.post("/api/v1/invitations/{id}/accept", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      auto tx = database_.transaction();
      auto rows = tx.query("SELECT i.publisher,i.role FROM invitations i JOIN publishers p "
          "ON p.name=i.publisher WHERE i.id=? AND i.target_github_id=? AND "
          "i.accepted_at IS NULL AND i.expires_at>? AND p.suspended=0",
          {request.param("id"), std::to_string(user->github_id), std::to_string(detail::now())});
      if (rows.empty()) return detail::error(404, "invitation_unavailable");
      const auto publisher = detail::text(rows[0][0]), accepted_role = detail::text(rows[0][1]);
      tx.execute("INSERT OR IGNORE INTO memberships(publisher,account_id,role) VALUES(?,?,?)",
                 {publisher, std::to_string(user->id), accepted_role});
      tx.execute("UPDATE invitations SET accepted_at=? WHERE id=?",
                 {std::to_string(detail::now()), request.param("id")});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(user->id),
                  "invitation.accept", publisher});
      const auto membership = tx.query("SELECT role FROM memberships WHERE publisher=? AND account_id=?",
                                       {publisher, std::to_string(user->id)});
      const auto actual_role = detail::text(membership[0][0]);
      tx.commit();
      rix::Response response;
      return response.json(rix::json("publisher", publisher, "role", actual_role));
    });

    app.put("/api/v1/publishers/{name}/members/{id}", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      const auto name = request.param("name");
      if (role(user->id, name) != "owner") return detail::error(403, "publisher_permission_denied");
      auto body = request.json_body();
      if (!body || !body->is_object() || !body->contains("role") ||
          !(*body)["role"].is_string()) return detail::error(400, "invalid_role");
      const auto requested = (*body)["role"].get<std::string>();
      if (requested != "owner" && requested != "maintainer" && requested != "member")
        return detail::error(422, "invalid_role");
      auto tx = database_.transaction();
      auto current = tx.query("SELECT role FROM memberships WHERE publisher=? AND account_id=?",
          {name, request.param("id")});
      if (current.empty()) return detail::error(404, "member_not_found");
      if (detail::text(current[0][0]) == "owner" && requested != "owner")
      {
        auto owners = tx.query("SELECT count(*) FROM memberships WHERE publisher=? AND role='owner'", {name});
        if (detail::integer(owners[0][0]) <= 1) return detail::error(409, "last_owner");
      }
      tx.execute("UPDATE memberships SET role=? WHERE publisher=? AND account_id=?",
                 {requested, name, request.param("id")});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(user->id), "member.role", name});
      tx.commit();
      rix::Response response;
      return response.json(rix::json("role", requested));
    });

    app.del("/api/v1/publishers/{name}/members/{id}", [this](const rix::Request &request)
    {
      auto user = account(request);
      if (!user) return detail::error(401, "authentication_required");
      if (!csrf_valid(request, *user)) return detail::error(403, "csrf_rejected");
      const auto name = request.param("name");
      if (role(user->id, name) != "owner" && request.param("id") != std::to_string(user->id))
        return detail::error(403, "publisher_permission_denied");
      auto tx = database_.transaction();
      auto current = tx.query("SELECT role FROM memberships WHERE publisher=? AND account_id=?",
          {name, request.param("id")});
      if (current.empty()) return detail::error(404, "member_not_found");
      if (detail::text(current[0][0]) == "owner")
      {
        auto owners = tx.query("SELECT count(*) FROM memberships WHERE publisher=? AND role='owner'", {name});
        if (detail::integer(owners[0][0]) <= 1) return detail::error(409, "last_owner");
      }
      tx.execute("DELETE FROM memberships WHERE publisher=? AND account_id=?",
                 {name, request.param("id")});
      tx.execute("INSERT INTO audit_events(at,actor_id,action,subject) VALUES(?,?,?,?)",
                 {std::to_string(detail::now()), std::to_string(user->id), "member.remove", name});
      tx.commit();
      rix::Response response;
      return response.no_content();
    });
  }
}
