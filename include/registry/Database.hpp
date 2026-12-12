#pragma once

#include <filesystem>
#include <initializer_list>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace registry
{
  // SQLite is an operating-system runtime requirement. Loading it at runtime
  // keeps the native Vix manifest independent of build-system linker flags.
  class Database final
  {
  public:
    using Cell = std::optional<std::string>;
    using Row = std::vector<Cell>;
    using Rows = std::vector<Row>;

    explicit Database(const std::filesystem::path &path);
    ~Database();
    Database(const Database &) = delete;
    Database &operator=(const Database &) = delete;

    class Transaction final
    {
    public:
      explicit Transaction(Database &database);
      ~Transaction();
      Transaction(const Transaction &) = delete;
      Transaction &operator=(const Transaction &) = delete;
      Rows query(std::string_view sql, std::initializer_list<std::string_view> params = {});
      int execute(std::string_view sql, std::initializer_list<std::string_view> params = {});
      void commit();
    private:
      Database &database_;
      std::unique_lock<std::mutex> lock_;
      bool active_{true};
    };

    Rows query(std::string_view sql, std::initializer_list<std::string_view> params = {});
    int execute(std::string_view sql, std::initializer_list<std::string_view> params = {});
    [[nodiscard]] Transaction transaction() { return Transaction{*this}; }

  private:
    friend class Transaction;
    Rows run(std::string_view sql, std::initializer_list<std::string_view> params,
             int *changed = nullptr);
    sqlite3 *handle_{};
    std::mutex mutex_;
  };
}
