#include <registry/Database.hpp>

#include <cassert>
#include <filesystem>
#include <string>
#include <unistd.h>

int main()
{
  namespace fs = std::filesystem;
  const auto root = fs::temp_directory_path() /
      ("registry-db-contract-" + std::to_string(::getpid()));
  fs::create_directory(root);
  const auto path = root / "platform.sqlite";
  try
  {
    {
      registry::Database database{path};
      assert(*database.query("PRAGMA user_version")[0][0] == "5");
      {
        auto tx = database.transaction();
        tx.execute("INSERT INTO accounts(github_id,login,created_at,updated_at) "
                   "VALUES(?,?,?,?)", {"42", "first", "1", "1"});
        tx.commit();
      }
      {
        auto tx = database.transaction();
        tx.execute("INSERT INTO accounts(github_id,login,created_at,updated_at) "
                   "VALUES(?,?,?,?)", {"43", "rolled-back", "1", "1"});
      }
      const auto rows = database.query("SELECT login FROM accounts ORDER BY github_id");
      assert(rows.size() == 1 && rows[0][0] == "first");
      assert(database.execute("UPDATE accounts SET login=? WHERE github_id=?",
                              {"updated", "42"}) == 1);
    }
    {
      registry::Database reopened{path};
      const auto rows = reopened.query("SELECT login FROM accounts WHERE github_id=?", {"42"});
      assert(rows.size() == 1 && rows[0][0] == "updated");
      // Simulate the previous durable schema and verify the additive migration.
      reopened.execute("DROP TABLE package_visibility");
      reopened.execute("DROP TABLE administrator_identity");
      reopened.execute("PRAGMA user_version=3");
    }
    {
      registry::Database migrated{path};
      assert(*migrated.query("PRAGMA user_version")[0][0] == "5");
      assert(migrated.query("SELECT login FROM accounts WHERE github_id=?", {"42"})[0][0] == "updated");
      assert(migrated.query("SELECT * FROM package_visibility").empty());
      assert(migrated.query("SELECT * FROM administrator_identity").empty());
      migrated.execute("DROP TABLE administrator_identity");
      migrated.execute("PRAGMA user_version=4");
    }
    {
      registry::Database migrated{path};
      assert(*migrated.query("PRAGMA user_version")[0][0] == "5");
      assert(migrated.query("SELECT * FROM administrator_identity").empty());
    }
    fs::remove_all(root);
  }
  catch (...)
  {
    fs::remove_all(root);
    throw;
  }
}
