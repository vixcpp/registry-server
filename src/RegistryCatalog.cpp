#include <registry/Registry.hpp>

#include <toml.hpp>

#include <algorithm>
#include <charconv>
#include <ctime>
#include <filesystem>
#include <string>

namespace registry
{
  namespace
  {
    rix::Response failure(unsigned code, std::string_view name)
    { rix::Response result; return result.status(code).json("error", name); }

    std::size_t page_number(std::string_view value)
    {
      if (value.empty()) return 1;
      std::size_t parsed{};
      auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
      if (result.ec != std::errc{} || result.ptr != value.data() + value.size() ||
          parsed < 1 || parsed > 10000) return 0;
      return parsed;
    }

    rix::Json release_json(const Release &release, const Database::Rows &catalog,
                           const Database::Rows &downloads)
    {
      rix::Json item = {{"version", release.version}, {"content_id", release.content_id},
                        {"published_at", nullptr}, {"downloads", 0},
                        {"dependencies", rix::Json::array()}};
      if (!catalog.empty() && catalog[0].size() > 0 && catalog[0][0])
        item["published_at"] = std::stoll(*catalog[0][0]);
      if (!downloads.empty() && !downloads[0].empty() && downloads[0][0])
        item["downloads"] = std::stoull(*downloads[0][0]);
      auto document = toml::parse(release.contract);
      if (auto *dependencies = document["packages"].as_array())
        for (const auto &node : *dependencies)
        {
          auto *dependency = node.as_table();
          if (!dependency) continue;
          rix::Json dep = { {"alias", (*dependency)["alias"].value_or("")},
                            {"source", (*dependency)["source"].value_or("")} };
          for (auto name : {"publisher", "name", "repository", "registry"})
            if (auto value = (*dependency)[name].value<std::string>()) dep[name] = *value;
          if (auto *requirement = (*dependency)["requirement"].as_table())
          {
            if (auto value = (*requirement)["exact"].value<std::string>()) dep["exact"] = *value;
            if (auto value = (*requirement)["compatible"].value<std::string>()) dep["compatible"] = *value;
          }
          item["dependencies"].push_back(std::move(dep));
        }
      return item;
    }
  }

  void Registry::reconcile_catalog()
  {
    auto tx = database_->transaction();
    for (const auto &[key, releases] : releases_)
      for (const auto &release : releases)
        tx.execute("INSERT OR IGNORE INTO release_catalog(publisher,package,version,content_id) "
                   "VALUES(?,?,?,?)", {key.first, key.second, release.version, release.content_id});
    tx.commit();
  }

  rix::Response Registry::catalog(const rix::Request &request)
  {
    try
    {
      auto page = page_number(request.query("page"));
      auto query = std::string(request.query("q"));
      auto sort = std::string(request.query("sort"));
      if (!page || query.size() > 100 || (sort != "" && sort != "popular" &&
          sort != "recent" && sort != "updated")) return failure(400, "invalid_query");
      std::lock_guard lock(mutex_);
      rix::Json packages = rix::Json::array();
      for (const auto &[key, releases] : releases_)
      {
        if (releases.empty()) continue;
        auto identity = key.first + "/" + key.second;
        if (!query.empty() && identity.find(query) == std::string::npos) continue;
        auto latest = releases.back();
        auto totals = database_->query("SELECT COALESCE(SUM(count),0), "
            "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-6 THEN count END),0), "
            "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-29 THEN count END),0) "
            "FROM download_days WHERE publisher=? AND package=?", {key.first, key.second});
        auto stamp = database_->query("SELECT published_at FROM release_catalog "
            "WHERE publisher=? AND package=? AND version=?", {key.first, key.second, latest.version});
        rix::Json row = {{"publisher", key.first}, {"name", key.second},
                         {"identity", identity}, {"latest_version", latest.version},
                         {"description", nullptr}, {"published_at", nullptr},
                         {"downloads", 0}, {"downloads_7d", 0}, {"downloads_30d", 0}};
        if (!stamp.empty() && stamp[0][0]) row["published_at"] = std::stoll(*stamp[0][0]);
        if (!totals.empty() && totals[0].size() == 3)
        {
          row["downloads"] = std::stoull(totals[0][0].value_or("0"));
          row["downloads_7d"] = std::stoull(totals[0][1].value_or("0"));
          row["downloads_30d"] = std::stoull(totals[0][2].value_or("0"));
        }
        packages.push_back(std::move(row));
      }
      std::sort(packages.begin(), packages.end(), [&](const rix::Json &a, const rix::Json &b)
      {
        if (sort == "popular" && a["downloads"] != b["downloads"])
          return a["downloads"].get<std::uint64_t>() > b["downloads"].get<std::uint64_t>();
        if ((sort == "recent" || sort == "updated") && a["published_at"] != b["published_at"])
          return a["published_at"].is_number() &&
              (!b["published_at"].is_number() || a["published_at"] > b["published_at"]);
        return a["identity"] < b["identity"];
      });
      const auto total = packages.size();
      const auto start = std::min((page - 1) * std::size_t{20}, total);
      rix::Json selected = rix::Json::array();
      for (std::size_t i = start; i < std::min(start + 20, total); ++i)
        selected.push_back(packages[i]);
      rix::Response response;
      return response.json({{"packages", selected}, {"total", total}, {"page", page},
                            {"page_size", 20}});
    }
    catch (const std::exception &) { return failure(500, "catalog_error"); }
  }

  rix::Response Registry::catalog_package(const rix::Request &request)
  {
    try
    {
      auto publisher = std::string(request.param("publisher"));
      auto package = std::string(request.param("package"));
      if (!valid_name(publisher) || !valid_name(package)) return failure(404, "not_found");
      std::lock_guard lock(mutex_);
      auto found = releases_.find({publisher, package});
      if (found == releases_.end()) return failure(404, "not_found");
      rix::Json versions = rix::Json::array();
      for (const auto &release : found->second)
      {
        auto stamp = database_->query("SELECT published_at FROM release_catalog "
            "WHERE publisher=? AND package=? AND version=?", {publisher, package, release.version});
        auto downloads = database_->query("SELECT COALESCE(SUM(count),0) FROM download_days "
            "WHERE publisher=? AND package=? AND version=?", {publisher, package, release.version});
        versions.push_back(release_json(release, stamp, downloads));
      }
      auto history = database_->query("SELECT day,SUM(count) FROM download_days "
          "WHERE publisher=? AND package=? GROUP BY day ORDER BY day DESC LIMIT 30", {publisher, package});
      rix::Json days = rix::Json::array();
      for (const auto &row : history)
        days.push_back({{"day", std::stoll(*row[0])}, {"count", std::stoull(*row[1])}});
      auto totals = database_->query("SELECT COALESCE(SUM(count),0), "
          "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-6 THEN count END),0), "
          "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-29 THEN count END),0) "
          "FROM download_days WHERE publisher=? AND package=?", {publisher, package});
      auto owner = database_->query("SELECT kind,description FROM publishers WHERE name=?", {publisher});
      rix::Json result = {{"publisher", publisher}, {"name", package},
          {"identity", publisher + "/" + package}, {"latest_version", found->second.back().version},
          {"description", nullptr}, {"readme", nullptr}, {"license", nullptr},
          {"repository", nullptr}, {"versions", versions}, {"download_history", days},
          {"downloads", std::stoull(totals[0][0].value_or("0"))},
          {"downloads_7d", std::stoull(totals[0][1].value_or("0"))},
          {"downloads_30d", std::stoull(totals[0][2].value_or("0"))}};
      if (!owner.empty())
        result["publisher_profile"] = {{"kind", owner[0][0].value_or("")},
                                       {"description", owner[0][1].value_or("")}};
      rix::Response response;
      return response.json(result);
    }
    catch (const std::exception &) { return failure(500, "catalog_error"); }
  }

  rix::Response Registry::catalog_version(const rix::Request &request)
  {
    try
    {
      auto publisher = std::string(request.param("publisher"));
      auto package = std::string(request.param("package"));
      auto version = std::string(request.param("version"));
      if (!valid_name(publisher) || !valid_name(package) || !valid_version(version))
        return failure(404, "not_found");
      std::lock_guard lock(mutex_);
      auto found = releases_.find({publisher, package});
      if (found == releases_.end()) return failure(404, "not_found");
      auto release = std::find_if(found->second.begin(), found->second.end(),
          [&](const Release &item) { return item.version == version; });
      if (release == found->second.end()) return failure(404, "not_found");
      auto stamp = database_->query("SELECT published_at FROM release_catalog "
          "WHERE publisher=? AND package=? AND version=?", {publisher, package, version});
      auto downloads = database_->query("SELECT COALESCE(SUM(count),0) FROM download_days "
          "WHERE publisher=? AND package=? AND version=?", {publisher, package, version});
      rix::Response response;
      return response.json(release_json(*release, stamp, downloads));
    }
    catch (const std::exception &) { return failure(500, "catalog_error"); }
  }

  rix::Response Registry::attributed_object(const rix::Request &request)
  {
    try
    {
      auto publisher = std::string(request.param("publisher"));
      auto package = std::string(request.param("package"));
      auto version = std::string(request.param("version"));
      if (!valid_name(publisher) || !valid_name(package) || !valid_version(version))
        return failure(404, "not_found");
      std::lock_guard lock(mutex_);
      auto found = releases_.find({publisher, package});
      if (found == releases_.end()) return failure(404, "not_found");
      auto release = std::find_if(found->second.begin(), found->second.end(),
          [&](const Release &item) { return item.version == version; });
      if (release == found->second.end()) return failure(404, "not_found");
      auto path = config_.root / object_path(release->content_id);
      if (!std::filesystem::is_regular_file(path) ||
          sha256_id(read_relative(object_path(release->content_id))) != release->content_id)
        return failure(500, "registry_error");
      rix::Response response;
      return response.file(path.string(), "application/octet-stream")
          .on_complete([this, publisher, package, version]
          {
            try
            {
              database_->execute("INSERT INTO download_days(publisher,package,version,day,count) "
                  "VALUES(?,?,?,CAST(strftime('%s','now') AS INTEGER)/86400,1) "
                  "ON CONFLICT(publisher,package,version,day) DO UPDATE SET count=count+1",
                  {publisher, package, version});
            }
            catch (const std::exception &) { /* Transfer success is independent of statistics. */ }
          });
    }
    catch (const std::exception &) { return failure(500, "registry_error"); }
  }
}
