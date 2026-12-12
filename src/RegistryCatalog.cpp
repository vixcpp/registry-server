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

    bool hidden(Database &database, std::string_view publisher, std::string_view package)
    {
      auto rows = database.query("SELECT hidden FROM package_visibility WHERE publisher=? AND package=?",
                                 {publisher, package});
      return !rows.empty() && rows[0][0].value_or("0") == "1";
    }

    std::size_t page_number(std::string_view value)
    {
      if (value.empty()) return 1;
      std::size_t parsed{};
      auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
      if (result.ec != std::errc{} || result.ptr != value.data() + value.size() ||
          parsed < 1 || parsed > 10000) return 0;
      return parsed;
    }

    std::string query_text(std::string_view value)
    {
      std::string result;
      result.reserve(value.size());
      auto digit = [](char ch) -> int
      {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
        if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
        return -1;
      };
      for (std::size_t i = 0; i < value.size(); ++i)
      {
        if (value[i] == '+') result.push_back(' ');
        else if (value[i] == '%' && i + 2 < value.size())
        {
          const int a = digit(value[i + 1]), b = digit(value[i + 2]);
          if (a < 0 || b < 0) throw std::invalid_argument("invalid query encoding");
          result.push_back(static_cast<char>((a << 4) | b));
          i += 2;
        }
        else result.push_back(value[i]);
      }
      if (result.find('\0') != result.npos) throw std::invalid_argument("invalid query value");
      return result;
    }

    rix::Json release_json(const Release &release, const Database::Rows &catalog,
                           const Database::Rows &downloads)
    {
      rix::Json item = {{"version", release.version}, {"content_id", release.content_id},
                        {"state", release.state}, {"reason", release.reason.empty() ? rix::Json(nullptr) : rix::Json(release.reason)},
                        {"published_at", nullptr}, {"downloads", 0},
                        {"description", nullptr}, {"readme", nullptr},
                        {"license_text", nullptr}, {"license", nullptr},
                        {"repository", nullptr}, {"homepage", nullptr},
                        {"keywords", rix::Json::array()},
                        {"dependencies", rix::Json::array()}};
      if (!catalog.empty() && catalog[0].size() > 0 && catalog[0][0])
        item["published_at"] = std::stoll(*catalog[0][0]);
      if (!catalog.empty() && catalog[0].size() >= 4)
      {
        for (std::size_t i = 2; i < 4; ++i)
          if (catalog[0][i] && !catalog[0][i]->empty())
            item[i == 2 ? "readme" : "license_text"] = *catalog[0][i];
      }
      if (!downloads.empty() && !downloads[0].empty() && downloads[0][0])
        item["downloads"] = std::stoull(*downloads[0][0]);
      auto document = toml::parse(release.contract);
      const auto &package = *document["package"].as_table();
      for (auto key : {"description", "license", "repository", "homepage"})
        if (auto value = package[key].value<std::string>()) item[key] = *value;
      if (auto *keywords = package["keywords"].as_array())
        for (const auto &keyword : *keywords)
          if (auto value = keyword.value<std::string>()) item["keywords"].push_back(*value);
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
      {
        tx.execute("INSERT OR IGNORE INTO release_catalog(publisher,package,version,content_id) "
                   "VALUES(?,?,?,?)", {key.first, key.second, release.version, release.content_id});
        auto row = tx.query("SELECT readme FROM release_catalog WHERE publisher=? AND package=? "
                            "AND version=? AND content_id=?",
                            {key.first, key.second, release.version, release.content_id});
        if (row.empty()) throw std::runtime_error("catalog content identity differs from signed release");
        if (row[0][0]) continue;
        auto object = read_relative(object_path(release.content_id));
        if (sha256_id(object) != release.content_id)
          throw std::runtime_error("catalog source object failed integrity verification");
        auto readme = package_file_content(object, "README.md", 65536);
        if (!readme) readme = package_file_content(object, "README", 65536);
        auto license = package_file_content(object, "LICENSE", 32768);
        if (!license) license = package_file_content(object, "LICENSE.md", 32768);
        std::string summary;
        if (readme)
        {
          auto remaining = std::string_view(*readme);
          while (!remaining.empty())
          {
            const auto end = remaining.find('\n');
            auto line = remaining.substr(0, end);
            while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
              line.remove_prefix(1);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
              line.remove_suffix(1);
            if (!line.empty() && line.front() != '#' && line.front() != '`' &&
                line.front() != '[' && line.front() != '!' && line.front() != '<')
            { summary = std::string(line.substr(0, 240)); break; }
            if (end == remaining.npos) break;
            remaining.remove_prefix(end + 1);
          }
        }
        tx.execute("UPDATE release_catalog SET description=?,readme=?,license_text=? "
                   "WHERE publisher=? AND package=? AND version=?",
                   {summary, readme.value_or(""), license.value_or(""),
                    key.first, key.second, release.version});
      }
    tx.commit();
  }

  rix::Response Registry::catalog(const rix::Request &request)
  {
    try
    {
      auto page = page_number(request.query("page"));
      auto query = query_text(request.query("q"));
      auto publisher_filter = query_text(request.query("publisher"));
      auto sort = std::string(request.query("sort"));
      if (!page || query.size() > 100 ||
          (!publisher_filter.empty() && !valid_name(publisher_filter)) ||
          (sort != "" && sort != "popular" &&
          sort != "recent" && sort != "updated")) return failure(400, "invalid_query");
      std::lock_guard lock(mutex_);
      rix::Json packages = rix::Json::array();
      for (const auto &[key, releases] : releases_)
      {
        if (releases.empty()) continue;
        if (hidden(*database_, key.first, key.second)) continue;
        if (!publisher_filter.empty() && key.first != publisher_filter) continue;
        auto identity = key.first + "/" + key.second;
        auto eligible = std::find_if(releases.rbegin(), releases.rend(), [](const Release &release)
        { return release.state != "yanked" && release.state != "revoked"; });
        const auto &latest = eligible == releases.rend() ? releases.back() : *eligible;
        auto stamp = database_->query("SELECT published_at,description FROM release_catalog "
            "WHERE publisher=? AND package=? AND version=?", {key.first, key.second, latest.version});
        auto latest_metadata = toml::parse(latest.contract);
        const auto &package_metadata = *latest_metadata["package"].as_table();
        auto declared_description = package_metadata["description"].value<std::string>();
        bool matches = identity.find(query) != std::string::npos ||
          (declared_description && declared_description->find(query) != std::string::npos);
        if (!matches)
          if (auto *keywords = package_metadata["keywords"].as_array())
            for (const auto &keyword : *keywords)
              if (auto value = keyword.value<std::string>(); value && value->find(query) != std::string::npos)
                { matches = true; break; }
        if (!query.empty() && !matches)
          for (const auto &release : releases)
          {
            auto document = toml::parse(release.contract);
            const auto &metadata = *document["package"].as_table();
            if (auto description = metadata["description"].value<std::string>();
                description && description->find(query) != std::string::npos)
              { matches = true; break; }
            if (auto *keywords = metadata["keywords"].as_array())
              for (const auto &keyword : *keywords)
                if (auto value = keyword.value<std::string>(); value && value->find(query) != std::string::npos)
                  { matches = true; break; }
            if (matches) break;
          }
        if (!query.empty() && !matches) continue;
        auto totals = database_->query("SELECT COALESCE(SUM(count),0), "
            "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-6 THEN count END),0), "
            "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-29 THEN count END),0) "
            "FROM download_days WHERE publisher=? AND package=?", {key.first, key.second});
        rix::Json row = {{"publisher", key.first}, {"name", key.second},
                         {"identity", identity}, {"latest_version", latest.version},
                         {"latest_state", latest.state},
                         {"description", nullptr}, {"published_at", nullptr},
                         {"downloads", 0}, {"downloads_7d", 0}, {"downloads_30d", 0}};
        if (!stamp.empty() && stamp[0][0]) row["published_at"] = std::stoll(*stamp[0][0]);
        if (declared_description) row["description"] = *declared_description;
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
    catch (const std::invalid_argument &) { return failure(400, "invalid_query"); }
    catch (const std::exception &) { return failure(500, "catalog_error"); }
  }

  rix::Response Registry::statistics()
  {
    try
    {
      std::lock_guard lock(mutex_);
      const auto total = database_->query("SELECT COALESCE(SUM(count),0) FROM download_days");
      std::size_t versions = 0;
      std::size_t publishers = 0;
      std::string previous;
      for (const auto &[key, releases] : releases_)
      {
        versions += releases.size();
        if (previous != key.first) { ++publishers; previous = key.first; }
      }
      rix::Response response;
      return response.json({{"packages", releases_.size()}, {"versions", versions},
                            {"publishers", publishers},
                            {"downloads", std::stoull(total[0][0].value_or("0"))}});
    }
    catch (const std::exception &) { return failure(500, "catalog_error"); }
  }

  rix::Response Registry::catalog_publisher(const rix::Request &request)
  {
    try
    {
      auto name = std::string(request.param("name"));
      if (!valid_name(name)) return failure(404, "not_found");
      std::lock_guard lock(mutex_);
      std::size_t packages = 0;
      for (const auto &[key, releases] : releases_)
        if (key.first == name && !releases.empty() && !hidden(*database_, key.first, key.second)) ++packages;
      auto profile = database_->query("SELECT kind,description,created_at,suspended "
          "FROM publishers WHERE name=?", {name});
      if (!packages && profile.empty()) return failure(404, "not_found");
      auto downloads = database_->query("SELECT COALESCE(SUM(count),0) FROM download_days "
          "WHERE publisher=?", {name});
      rix::Json item = {{"name", name}, {"kind", nullptr}, {"description", nullptr},
                        {"created_at", nullptr}, {"packages", packages},
                        {"downloads", std::stoull(downloads[0][0].value_or("0"))},
                        {"suspended", !profile.empty() && profile[0][3].value_or("0") == "1"}};
      if (!profile.empty())
      {
        item["kind"] = profile[0][0].value_or("");
        if (profile[0][1] && !profile[0][1]->empty()) item["description"] = *profile[0][1];
        item["created_at"] = std::stoll(profile[0][2].value_or("0"));
      }
      rix::Response response;
      return response.json(item);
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
      if (found == releases_.end() || hidden(*database_, publisher, package))
        return failure(404, "not_found");
      rix::Json versions = rix::Json::array();
      for (const auto &release : found->second)
      {
        auto stamp = database_->query("SELECT published_at,description,readme,license_text FROM release_catalog "
            "WHERE publisher=? AND package=? AND version=?", {publisher, package, release.version});
        auto downloads = database_->query("SELECT COALESCE(SUM(count),0) FROM download_days "
            "WHERE publisher=? AND package=? AND version=?", {publisher, package, release.version});
        versions.push_back(release_json(release, stamp, downloads));
      }
      auto history = database_->query("SELECT day,SUM(count) FROM download_days "
          "WHERE publisher=? AND package=? AND day>=CAST(strftime('%s','now') AS INTEGER)/86400-29 "
          "GROUP BY day ORDER BY day", {publisher, package});
      rix::Json days = rix::Json::array();
      const auto today = static_cast<std::int64_t>(std::time(nullptr) / 86400);
      std::size_t history_index = 0;
      for (auto day = today - 29; day <= today; ++day)
      {
        std::uint64_t value = 0;
        if (history_index < history.size() && std::stoll(*history[history_index][0]) == day)
          value = std::stoull(*history[history_index++][1]);
        days.push_back({{"day", day}, {"count", value}});
      }
      auto totals = database_->query("SELECT COALESCE(SUM(count),0), "
          "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-6 THEN count END),0), "
          "COALESCE(SUM(CASE WHEN day >= CAST(strftime('%s','now') AS INTEGER)/86400-29 THEN count END),0) "
          "FROM download_days WHERE publisher=? AND package=?", {publisher, package});
      auto owner = database_->query("SELECT kind,description FROM publishers WHERE name=?", {publisher});
      auto eligible = std::find_if(found->second.rbegin(), found->second.rend(), [](const Release &release)
      { return release.state != "yanked" && release.state != "revoked"; });
      const auto &latest = eligible == found->second.rend() ? found->second.back() : *eligible;
      auto content = database_->query("SELECT description,readme,license_text FROM release_catalog "
          "WHERE publisher=? AND package=? AND version=?",
          {publisher, package, latest.version});
      rix::Json result = {{"publisher", publisher}, {"name", package},
          {"identity", publisher + "/" + package}, {"latest_version", latest.version},
          {"description", nullptr}, {"readme", nullptr}, {"license", nullptr},
          {"repository", nullptr}, {"homepage", nullptr}, {"keywords", rix::Json::array()},
          {"versions", versions}, {"download_history", days},
          {"downloads", std::stoull(totals[0][0].value_or("0"))},
          {"downloads_7d", std::stoull(totals[0][1].value_or("0"))},
          {"downloads_30d", std::stoull(totals[0][2].value_or("0"))}};
      if (!content.empty())
      {
        if (content[0][1] && !content[0][1]->empty()) result["readme"] = *content[0][1];
        if (content[0][2] && !content[0][2]->empty()) result["license_text"] = *content[0][2];
      }
      if (!versions.empty())
        for (auto key : {"description", "license", "repository", "homepage", "keywords"})
        {
          auto selected = std::find_if(versions.begin(), versions.end(), [&](const rix::Json &version)
          { return version["version"] == latest.version; });
          if (selected != versions.end()) result[key] = (*selected)[key];
        }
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
      if (found == releases_.end() || hidden(*database_, publisher, package))
        return failure(404, "not_found");
      auto release = std::find_if(found->second.begin(), found->second.end(),
          [&](const Release &item) { return item.version == version; });
      if (release == found->second.end()) return failure(404, "not_found");
      auto stamp = database_->query("SELECT published_at,description,readme,license_text FROM release_catalog "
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
      if (release->state == "revoked") return failure(410, "version_revoked");
      auto path = config_.root / object_path(release->content_id);
      if (!std::filesystem::is_regular_file(path) ||
          sha256_file_id(path) != release->content_id)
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
