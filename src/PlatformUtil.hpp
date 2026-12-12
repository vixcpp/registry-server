#pragma once

#include <registry/Database.hpp>
#include <registry/Protocol.hpp>
#include <rix/rix.hpp>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <array>
#include <charconv>
#include <ctime>
#include <stdexcept>

namespace registry { struct Config; }

namespace registry::detail
{
  enum class GithubLookupStatus { found, invalid_username, not_found, rate_limited, unavailable };
  struct GithubLookupResult
  {
    GithubLookupStatus status{GithubLookupStatus::unavailable};
    std::uint64_t id{};
    std::string login;
    std::string avatar_url;
  };
  GithubLookupResult lookup_github_username(const Config &config, std::string_view username);
  inline std::int64_t now() { return static_cast<std::int64_t>(std::time(nullptr)); }

  inline std::string random_hex(std::size_t bytes = 32)
  {
    std::array<unsigned char, 32> value{};
    if (bytes > value.size() || RAND_bytes(value.data(), static_cast<int>(bytes)) != 1)
      throw std::runtime_error("secure random generation failed");
    return hex({reinterpret_cast<const char *>(value.data()), bytes});
  }

  inline bool equal_secret(std::string_view left, std::string_view right)
  {
    return left.size() == right.size() &&
        CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
  }

  inline std::string cookie(std::string_view header, std::string_view key)
  {
    while (!header.empty())
    {
      auto end = header.find(';');
      auto piece = header.substr(0, end);
      while (!piece.empty() && piece.front() == ' ') piece.remove_prefix(1);
      if (piece.starts_with(key) && piece.size() > key.size() && piece[key.size()] == '=')
        return std::string(piece.substr(key.size() + 1));
      if (end == header.npos) break;
      header.remove_prefix(end + 1);
    }
    return {};
  }

  inline std::string form_encode(std::string_view value)
  {
    constexpr char digits[] = "0123456789ABCDEF";
    std::string result;
    for (unsigned char byte : value)
    {
      if ((byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
          (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' || byte == '.')
        result.push_back(static_cast<char>(byte));
      else
      {
        result.push_back('%');
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
      }
    }
    return result;
  }

  inline std::string text(const Database::Cell &cell) { return cell.value_or(""); }

  inline std::int64_t integer(const Database::Cell &cell)
  {
    if (!cell) throw std::runtime_error("Registry database integer is absent");
    std::int64_t value{};
    auto parsed = std::from_chars(cell->data(), cell->data() + cell->size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != cell->data() + cell->size())
      throw std::runtime_error("Registry database integer is invalid");
    return value;
  }

  inline rix::Response error(unsigned status, std::string_view code)
  {
    rix::Response response;
    return response.status(status).json("error", code);
  }

  inline std::string fixed_cookie(std::string_view name, std::string_view value,
                                  std::int64_t lifetime)
  {
    return std::string(name) + "=" + std::string(value) +
        "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=" + std::to_string(lifetime);
  }

  inline rix::Response redirect(std::string url, std::string cookie_value = {})
  {
    rix::Response response;
    response.status(302).header("Location", std::move(url))
        .header("Cache-Control", "no-store");
    if (!cookie_value.empty()) response.header("Set-Cookie", std::move(cookie_value));
    return response;
  }
}
