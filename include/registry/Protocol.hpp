#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <optional>
#include <tuple>
#include <vector>

namespace registry
{
  struct Release
  {
    std::string version;
    std::string content_id;
    std::string contract;
    std::string state{"published"};
    std::string reason;
  };

  struct Publication
  {
    std::string publisher;
    std::string package;
    Release release;
    std::string content;
  };

  bool valid_name(std::string_view value);
  bool valid_registry_id(std::string_view value);
  bool valid_version(std::string_view value);
  bool valid_digest(std::string_view value);
  std::string sha256_id(std::string_view bytes);
  std::string sha256_file_id(const std::filesystem::path &path);
  std::string hex(std::string_view bytes);
  std::string decode_base64(std::string_view bytes);
  bool valid_package_object(std::string_view bytes);
  std::optional<std::string> package_file_content(std::string_view bytes,
      std::string_view path, std::size_t maximum_bytes);
  std::string contract_semantics(std::string_view contract);
  std::string observation_digest(std::string_view registry, std::string_view publisher,
      std::string_view package, std::uint64_t sequence, const std::vector<Release> &releases);
  std::string snapshot_digest(std::string_view registry, std::uint64_t sequence,
      const std::vector<std::tuple<std::string, std::string, std::string>> &entries);
  std::string head_payload(std::string_view registry, std::uint64_t sequence,
      std::string_view snapshot, std::string_view authority, std::string_view key);
  std::string trust_payload(std::string_view registry, std::string_view authority,
      std::uint64_t generation, std::string_view active_key,
      const std::vector<std::pair<std::string, std::string>> &keys);
  std::string rotated_head_payload(std::string_view registry, std::uint64_t sequence,
      std::string_view snapshot, std::string_view authority, std::string_view key,
      std::uint64_t trust_generation);
  std::string toml_quote(std::string_view value);
}
