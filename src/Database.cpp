#include <registry/Database.hpp>

#include <sqlite3.h>
#include <dlfcn.h>

#include <stdexcept>
#include <system_error>
#include <utility>

namespace registry
{
  namespace
  {
    struct SqliteApi
    {
      void *library{};
      decltype(&sqlite3_open_v2) open{};
      decltype(&sqlite3_close) close{};
      decltype(&sqlite3_prepare_v2) prepare{};
      decltype(&sqlite3_bind_text) bind_text{};
      decltype(&sqlite3_step) step{};
      decltype(&sqlite3_finalize) finalize{};
      decltype(&sqlite3_column_count) column_count{};
      decltype(&sqlite3_column_type) column_type{};
      decltype(&sqlite3_column_text) column_text{};
      decltype(&sqlite3_column_bytes) column_bytes{};
      decltype(&sqlite3_changes) changes{};
      decltype(&sqlite3_errmsg) errmsg{};
      decltype(&sqlite3_busy_timeout) busy_timeout{};

      SqliteApi()
      {
        library = ::dlopen("libsqlite3.so.0", RTLD_NOW | RTLD_LOCAL);
        if (!library) throw std::runtime_error("SQLite runtime libsqlite3.so.0 is unavailable");
#define REGISTRY_SQLITE_SYMBOL(field, name) \
        field = reinterpret_cast<decltype(field)>(::dlsym(library, name)); \
        if (!field) throw std::runtime_error("SQLite runtime is missing " name)
        REGISTRY_SQLITE_SYMBOL(open, "sqlite3_open_v2");
        REGISTRY_SQLITE_SYMBOL(close, "sqlite3_close");
        REGISTRY_SQLITE_SYMBOL(prepare, "sqlite3_prepare_v2");
        REGISTRY_SQLITE_SYMBOL(bind_text, "sqlite3_bind_text");
        REGISTRY_SQLITE_SYMBOL(step, "sqlite3_step");
        REGISTRY_SQLITE_SYMBOL(finalize, "sqlite3_finalize");
        REGISTRY_SQLITE_SYMBOL(column_count, "sqlite3_column_count");
        REGISTRY_SQLITE_SYMBOL(column_type, "sqlite3_column_type");
        REGISTRY_SQLITE_SYMBOL(column_text, "sqlite3_column_text");
        REGISTRY_SQLITE_SYMBOL(column_bytes, "sqlite3_column_bytes");
        REGISTRY_SQLITE_SYMBOL(changes, "sqlite3_changes");
        REGISTRY_SQLITE_SYMBOL(errmsg, "sqlite3_errmsg");
        REGISTRY_SQLITE_SYMBOL(busy_timeout, "sqlite3_busy_timeout");
#undef REGISTRY_SQLITE_SYMBOL
      }
      ~SqliteApi() { if (library) ::dlclose(library); }
    };

    SqliteApi &api()
    {
      static SqliteApi instance;
      return instance;
    }

    void migrate(Database &database)
    {
      const auto version = database.query("PRAGMA user_version");
      if (version.size() != 1 || version[0].size() != 1 || !version[0][0])
        throw std::runtime_error("SQLite schema version is unavailable");
      if (*version[0][0] == "5") return;
      if (*version[0][0] != "0" && *version[0][0] != "1" &&
          *version[0][0] != "2" && *version[0][0] != "3" && *version[0][0] != "4")
        throw std::runtime_error("unsupported Registry database schema version");
      auto tx = database.transaction();
      if (*version[0][0] == "0")
      {
      tx.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, github_id INTEGER NOT NULL UNIQUE, "
                 "login TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '', avatar_url TEXT NOT NULL DEFAULT '', "
                 "suspended INTEGER NOT NULL DEFAULT 0, administrator INTEGER NOT NULL DEFAULT 0, "
                 "created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)");
      tx.execute("CREATE TABLE sessions (secret_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL "
                 "REFERENCES accounts(id), csrf_token TEXT NOT NULL, expires_at INTEGER NOT NULL, "
                 "revoked_at INTEGER, created_at INTEGER NOT NULL)");
      tx.execute("CREATE INDEX sessions_account ON sessions(account_id, expires_at)");
      tx.execute("CREATE TABLE oauth_states (secret_hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, "
                 "return_path TEXT NOT NULL)");
      tx.execute("CREATE TABLE publishers (name TEXT PRIMARY KEY, kind TEXT NOT NULL "
                 "CHECK(kind IN ('personal','organization')), creator_id INTEGER NOT NULL "
                 "REFERENCES accounts(id), description TEXT NOT NULL DEFAULT '', "
                 "suspended INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)");
      tx.execute("CREATE TABLE memberships (publisher TEXT NOT NULL REFERENCES publishers(name), "
                 "account_id INTEGER NOT NULL REFERENCES accounts(id), role TEXT NOT NULL "
                 "CHECK(role IN ('owner','maintainer','member')), PRIMARY KEY(publisher,account_id))");
      tx.execute("CREATE INDEX memberships_account ON memberships(account_id)");
      tx.execute("CREATE TABLE invitations (id TEXT PRIMARY KEY, publisher TEXT NOT NULL "
                 "REFERENCES publishers(name), target_github_id INTEGER NOT NULL, "
                 "role TEXT NOT NULL CHECK(role IN ('maintainer','member')), expires_at INTEGER NOT NULL, "
                 "created_by INTEGER NOT NULL REFERENCES accounts(id), accepted_at INTEGER)");
      tx.execute("CREATE TABLE access_tokens (id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL UNIQUE, "
                 "owner_id INTEGER NOT NULL "
                 "REFERENCES accounts(id), name TEXT NOT NULL, publisher TEXT NOT NULL REFERENCES publishers(name), "
                 "package TEXT, permission TEXT NOT NULL CHECK(permission IN ('publish')), "
                 "expires_at INTEGER NOT NULL, revoked_at INTEGER, created_at INTEGER NOT NULL, last_used_at INTEGER)");
      tx.execute("CREATE INDEX access_tokens_owner ON access_tokens(owner_id)");
      tx.execute("CREATE TABLE authorizations (id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, "
                 "poll_hash TEXT NOT NULL UNIQUE, grant_hash TEXT NOT NULL UNIQUE, "
                 "publisher TEXT NOT NULL, package TEXT NOT NULL, "
                 "version TEXT NOT NULL, content_id TEXT NOT NULL, expires_at INTEGER NOT NULL, "
                 "state TEXT NOT NULL CHECK(state IN ('pending','approved','denied','consumed')), "
                 "approved_by INTEGER REFERENCES accounts(id), attempts INTEGER NOT NULL DEFAULT 0, "
                 "last_polled_at INTEGER NOT NULL DEFAULT 0)");
      tx.execute("CREATE TABLE download_days (publisher TEXT NOT NULL, package TEXT NOT NULL, "
                 "version TEXT NOT NULL, day INTEGER NOT NULL, count INTEGER NOT NULL DEFAULT 0, "
                 "PRIMARY KEY(publisher,package,version,day))");
      tx.execute("CREATE TABLE audit_events (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, "
                 "actor_id INTEGER, action TEXT NOT NULL, subject TEXT NOT NULL)");
      }
      if (*version[0][0] == "0" || *version[0][0] == "1")
      {
        tx.execute("CREATE TABLE release_catalog (publisher TEXT NOT NULL, package TEXT NOT NULL, "
                   "version TEXT NOT NULL, content_id TEXT NOT NULL, published_at INTEGER, "
                   "PRIMARY KEY(publisher,package,version))");
        tx.execute("CREATE INDEX release_catalog_recent ON release_catalog(published_at)");
      }
      if (*version[0][0] != "3" && *version[0][0] != "4")
      {
        tx.execute("ALTER TABLE release_catalog ADD COLUMN description TEXT");
        tx.execute("ALTER TABLE release_catalog ADD COLUMN readme TEXT");
        tx.execute("ALTER TABLE release_catalog ADD COLUMN license_text TEXT");
      }
      if (*version[0][0] != "4") tx.execute("CREATE TABLE package_visibility (publisher TEXT NOT NULL, package TEXT NOT NULL, "
                 "hidden INTEGER NOT NULL CHECK(hidden IN (0,1)), reason TEXT NOT NULL, "
                 "updated_at INTEGER NOT NULL, updated_by INTEGER NOT NULL REFERENCES accounts(id), "
                 "PRIMARY KEY(publisher,package))");
      tx.execute("CREATE TABLE administrator_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                 "github_id INTEGER NOT NULL, login TEXT NOT NULL)");
      tx.execute("PRAGMA user_version=5");
      tx.commit();
    }
  }

  Database::Database(const std::filesystem::path &path)
  {
    const auto status = std::filesystem::symlink_status(path);
    if (std::filesystem::is_symlink(status))
      throw std::runtime_error("Registry SQLite database cannot be a symbolic link");
    auto &driver = api();
    if (driver.open(path.c_str(), &handle_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                    SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW, nullptr) != SQLITE_OK)
    {
      const std::string detail = handle_ ? driver.errmsg(handle_) : "SQLite open failed";
      if (handle_) { driver.close(handle_); handle_ = nullptr; }
      throw std::runtime_error("Registry SQLite database: " + detail);
    }
    try
    {
      if (driver.busy_timeout(handle_, 5000) != SQLITE_OK)
        throw std::runtime_error("Registry SQLite busy timeout failed");
      execute("PRAGMA foreign_keys=ON");
      execute("PRAGMA journal_mode=WAL");
      execute("PRAGMA synchronous=FULL");
      migrate(*this);
      std::filesystem::permissions(path, std::filesystem::perms::owner_read |
          std::filesystem::perms::owner_write, std::filesystem::perm_options::replace);
    }
    catch (...)
    {
      driver.close(handle_);
      handle_ = nullptr;
      throw;
    }
  }

  Database::~Database() { if (handle_) api().close(handle_); }

  Database::Rows Database::run(std::string_view sql,
                               std::initializer_list<std::string_view> params, int *changed)
  {
    auto &driver = api();
    sqlite3_stmt *statement{};
    const std::string query{sql};
    if (driver.prepare(handle_, query.c_str(), -1, &statement, nullptr) != SQLITE_OK)
      throw std::runtime_error(std::string("Registry SQLite prepare: ") + driver.errmsg(handle_));
    struct Finalize
    {
      sqlite3_stmt *statement;
      ~Finalize() { api().finalize(statement); }
    } finalizer{statement};
    int index = 1;
    for (const auto value : params)
    {
      if (driver.bind_text(statement, index++, value.data(), static_cast<int>(value.size()),
                           SQLITE_TRANSIENT) != SQLITE_OK)
        throw std::runtime_error("Registry SQLite parameter binding failed");
    }
    Rows rows;
    for (;;)
    {
      const int result = driver.step(statement);
      if (result == SQLITE_DONE) break;
      if (result != SQLITE_ROW)
        throw std::runtime_error(std::string("Registry SQLite operation: ") + driver.errmsg(handle_));
      if (rows.size() == 10000) throw std::runtime_error("Registry SQLite query result limit exceeded");
      Row row;
      const int columns = driver.column_count(statement);
      for (int column = 0; column < columns; ++column)
      {
        if (driver.column_type(statement, column) == SQLITE_NULL) { row.emplace_back(); continue; }
        const auto bytes = driver.column_bytes(statement, column);
        if (bytes < 0 || bytes > 1024 * 1024)
          throw std::runtime_error("Registry SQLite cell limit exceeded");
        const auto *value = driver.column_text(statement, column);
        row.emplace_back(std::string(reinterpret_cast<const char *>(value),
                                     static_cast<std::size_t>(bytes)));
      }
      rows.push_back(std::move(row));
    }
    if (changed) *changed = driver.changes(handle_);
    return rows;
  }

  Database::Rows Database::query(std::string_view sql,
                                 std::initializer_list<std::string_view> params)
  {
    std::lock_guard lock(mutex_);
    return run(sql, params);
  }
  int Database::execute(std::string_view sql, std::initializer_list<std::string_view> params)
  {
    std::lock_guard lock(mutex_);
    int changed = 0;
    (void)run(sql, params, &changed);
    return changed;
  }

  Database::Transaction::Transaction(Database &database)
      : database_(database), lock_(database.mutex_)
  { (void)database_.run("BEGIN IMMEDIATE", {}); }
  Database::Transaction::~Transaction()
  {
    if (active_)
      try { (void)database_.run("ROLLBACK", {}); } catch (...) {}
  }
  Database::Rows Database::Transaction::query(
      std::string_view sql, std::initializer_list<std::string_view> params)
  { return database_.run(sql, params); }
  int Database::Transaction::execute(
      std::string_view sql, std::initializer_list<std::string_view> params)
  {
    int changed = 0;
    (void)database_.run(sql, params, &changed);
    return changed;
  }
  void Database::Transaction::commit()
  {
    (void)database_.run("COMMIT", {});
    active_ = false;
  }
}
