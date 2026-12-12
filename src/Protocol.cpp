#include <registry/Protocol.hpp>

#include <rix/Json.hpp>
#include <toml.hpp>
#include <openssl/sha.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cctype>
#include <fstream>
#include <functional>
#include <limits>
#include <set>
#include <stdexcept>

namespace registry
{
  namespace
  {
    using Table = toml::table;
    void field(std::string &out, std::string_view name, std::string_view value)
    {
      out += std::to_string(name.size()) + ':';
      out += name;
      out += std::to_string(value.size()) + ':';
      out += value;
    }
    void number(std::string &out, std::string_view name, std::uint64_t value)
    { field(out, name, std::to_string(value)); }
    bool valid_url(std::string_view value)
    {
      if (value.size() > 2048 || (!value.starts_with("https://") && !value.starts_with("http://"))) return false;
      auto rest = value.substr(value.find("://") + 3);
      auto host = rest.substr(0, rest.find_first_of("/?#"));
      if (host.empty() || host.front() == '.' || host.back() == '.' || host.find("..") != host.npos ||
          host.find('@') != host.npos) return false;
      auto hostname = host;
      if (hostname.front() == '[')
      {
        auto bracket = hostname.find(']');
        if (bracket == hostname.npos || bracket < 2) return false;
        hostname = hostname.substr(bracket + 1);
        if (!hostname.empty() && hostname.front() != ':') return false;
      }
      else
      {
        auto colon = hostname.find(':');
        if (colon != hostname.npos) hostname = hostname.substr(0, colon);
        if (hostname.empty() || !std::all_of(hostname.begin(), hostname.end(), [](unsigned char c)
            { return std::isalnum(c) || c == '.' || c == '-'; })) return false;
      }
      auto port_start = host.front() == '[' ? host.find(']') + 1 : hostname.size();
      if (port_start < host.size())
      {
        auto port = host.substr(port_start);
        if (port.empty() || port.front() != ':' || port.size() < 2 || port.size() > 6 ||
            !std::all_of(port.begin() + 1, port.end(), [](unsigned char c) { return c >= '0' && c <= '9'; }))
          return false;
        unsigned number = 0;
        for (std::size_t i = 1; i < port.size(); ++i) number = number * 10 + static_cast<unsigned>(port[i] - '0');
        if (number == 0 || number > 65535) return false;
      }
      for (unsigned char c : value)
        if (c <= 0x20 || c == 0x7f || c == '\\' || c == '<' || c == '>') return false;
      return true;
    }
    bool valid_spdx(std::string_view value)
    {
      if (value.empty() || value.size() > 256) return false;
      std::size_t pos{};
      auto spaces = [&] { while (pos < value.size() && value[pos] == ' ') ++pos; };
      auto token = [&]() -> std::string_view
      {
        spaces(); auto start = pos;
        while (pos < value.size() && value[pos] != ' ' && value[pos] != '(' && value[pos] != ')') ++pos;
        return value.substr(start, pos - start);
      };
      auto identifier = [](std::string_view item)
      {
        if (item.empty() || item == "AND" || item == "OR" || item == "WITH") return false;
        for (unsigned char c : item)
          if (!(std::isalnum(c) || c == '-' || c == '.' || c == '+' || c == ':')) return false;
        return std::isalnum(static_cast<unsigned char>(item.front())) != 0;
      };
      std::function<bool(unsigned)> expression;
      expression = [&](unsigned depth) -> bool
      {
        if (depth > 16) return false;
        auto term = [&]() -> bool
        {
          spaces();
          if (pos < value.size() && value[pos] == '(')
          {
            ++pos; if (!expression(depth + 1)) return false;
            spaces(); return pos < value.size() && value[pos++] == ')';
          }
          if (!identifier(token())) return false;
          auto before = pos;
          if (token() == "WITH") return identifier(token());
          pos = before;
          return true;
        };
        if (!term()) return false;
        while (true)
        {
          auto before = pos; auto op = token();
          if (op != "AND" && op != "OR") { pos = before; return true; }
          if (!term()) return false;
        }
      };
      if (!expression(0)) return false;
      spaces(); return pos == value.size();
    }
    std::string required(const Table &table, std::string_view key)
    {
      auto value = table[key].value<std::string>();
      if (!value) throw std::invalid_argument("missing or invalid TOML string");
      return *value;
    }
    const Table &table_at(const Table &table, std::string_view key)
    {
      auto *value = table[key].as_table();
      if (!value) throw std::invalid_argument("missing TOML table");
      return *value;
    }
    void keys(const Table &table, std::initializer_list<std::string_view> allowed)
    {
      for (const auto &[key, value] : table)
      {
        (void)value;
        if (std::find(allowed.begin(), allowed.end(), key.str()) == allowed.end())
          throw std::invalid_argument("unexpected TOML key");
      }
    }
    std::string version_semantics(std::string_view version)
    {
      if (!valid_version(version)) throw std::invalid_argument("invalid version");
      std::string out;
      auto dash = version.find('-');
      auto core = version.substr(0, dash);
      std::array<std::uint64_t, 3> parts{};
      for (std::size_t i = 0; i < 3; ++i)
      {
        auto dot = core.find('.');
        auto piece = core.substr(0, dot);
        auto result = std::from_chars(piece.data(), piece.data() + piece.size(), parts[i]);
        if (result.ec != std::errc{}) throw std::invalid_argument("version overflow");
        if (i < 2) core.remove_prefix(dot + 1);
      }
      number(out, "major", parts[0]); number(out, "minor", parts[1]); number(out, "patch", parts[2]);
      field(out, "prerelease", dash == version.npos ? "" : version.substr(dash + 1));
      return out;
    }
    std::uint64_t decimal(std::string_view text)
    {
      if (text.empty() || (text.size() > 1 && text.front() == '0'))
        throw std::invalid_argument("noncanonical decimal");
      std::uint64_t value{};
      auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
      if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size())
        throw std::invalid_argument("invalid decimal");
      return value;
    }
    class Cursor
    {
    public:
      explicit Cursor(std::string_view data) : data_(data) {}
      void literal(std::string_view expected)
      {
        if (!data_.substr(offset_).starts_with(expected)) throw std::invalid_argument("invalid P10O framing");
        offset_ += expected.size();
      }
      bool starts(std::string_view value) const { return data_.substr(offset_).starts_with(value); }
      std::string_view sized()
      {
        auto colon = data_.find(':', offset_);
        if (colon == data_.npos) throw std::invalid_argument("truncated P10O length");
        auto size = decimal(data_.substr(offset_, colon - offset_));
        if (size > data_.size() - colon - 1) throw std::invalid_argument("truncated P10O value");
        offset_ = colon + 1;
        auto result = data_.substr(offset_, static_cast<std::size_t>(size));
        offset_ += static_cast<std::size_t>(size);
        return result;
      }
      std::uint64_t line_number()
      {
        auto end = data_.find('\n', offset_);
        if (end == data_.npos) throw std::invalid_argument("truncated P10O count");
        auto value = decimal(data_.substr(offset_, end - offset_));
        offset_ = end + 1;
        return value;
      }
      bool end() const { return offset_ == data_.size(); }
    private:
      std::string_view data_;
      std::size_t offset_{};
    };
    bool safe_path(std::string_view value)
    {
      if (value.empty() || value.front() == '/' || value.find('\\') != value.npos ||
          value.find('\0') != value.npos) return false;
      std::size_t from = 0;
      while (from < value.size())
      {
        auto end = value.find('/', from);
        auto part = value.substr(from, end == value.npos ? value.npos : end - from);
        if (part.empty() || part == "." || part == "..") return false;
        if (end == value.npos) break;
        from = end + 1;
      }
      return value.back() != '/';
    }
    bool valid_utf8(std::string_view value)
    {
      std::size_t index = 0;
      while (index < value.size())
      {
        auto first = static_cast<unsigned char>(value[index]);
        if (first <= 0x7f) { ++index; continue; }
        std::size_t count = 0;
        std::uint32_t code = 0;
        if (first >= 0xc2 && first <= 0xdf) { count = 2; code = first & 0x1f; }
        else if (first >= 0xe0 && first <= 0xef) { count = 3; code = first & 0x0f; }
        else if (first >= 0xf0 && first <= 0xf4) { count = 4; code = first & 0x07; }
        else return false;
        if (count > value.size() - index) return false;
        for (std::size_t offset = 1; offset < count; ++offset)
        {
          auto next = static_cast<unsigned char>(value[index + offset]);
          if ((next & 0xc0) != 0x80) return false;
          code = (code << 6) | (next & 0x3f);
        }
        if ((count == 3 && code < 0x800) || (count == 4 && code < 0x10000) ||
            (code >= 0xd800 && code <= 0xdfff) || code > 0x10ffff) return false;
        index += count;
      }
      return true;
    }
    bool bytewise_less(std::string_view left, std::string_view right)
    {
      for (std::size_t i = 0; i < std::min(left.size(), right.size()); ++i)
      {
        auto a = static_cast<unsigned char>(left[i]), b = static_cast<unsigned char>(right[i]);
        if (a != b) return a < b;
      }
      return left.size() < right.size();
    }
  }

  bool valid_name(std::string_view value)
  {
    if (value.empty() || value.front() == '-' || value.back() == '-' || value.find("--") != value.npos)
      return false;
    for (char ch : value)
      if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
    return true;
  }
  bool valid_registry_id(std::string_view value)
  {
    if (value.empty()) return false;
    while (true)
    {
      auto dot = value.find('.');
      if (!valid_name(value.substr(0, dot))) return false;
      if (dot == value.npos) return true;
      value.remove_prefix(dot + 1);
    }
  }
  bool valid_version(std::string_view value)
  {
    auto dash = value.find('-');
    auto core = value.substr(0, dash);
    for (int i = 0; i < 3; ++i)
    {
      auto dot = core.find('.');
      if ((i < 2 && dot == core.npos) || (i == 2 && dot != core.npos)) return false;
      auto part = core.substr(0, dot);
      if (part.empty() || (part.size() > 1 && part.front() == '0') ||
          !std::all_of(part.begin(), part.end(), [](char c) { return c >= '0' && c <= '9'; })) return false;
      std::uint64_t number{};
      if (std::from_chars(part.data(), part.data() + part.size(), number).ec != std::errc{}) return false;
      if (i < 2) core.remove_prefix(dot + 1);
    }
    if (dash == value.npos) return true;
    auto pre = value.substr(dash + 1);
    if (pre.empty()) return false;
    while (true)
    {
      auto dot = pre.find('.');
      auto part = pre.substr(0, dot);
      if (part.empty()) return false;
      bool numeric = true;
      for (char ch : part)
      {
        if (ch < '0' || ch > '9') numeric = false;
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '-')) return false;
      }
      if (numeric && part.size() > 1 && part.front() == '0') return false;
      if (dot == pre.npos) return true;
      pre.remove_prefix(dot + 1);
    }
  }
  bool valid_digest(std::string_view value)
  {
    return value.size() == 71 && value.starts_with("sha256:") &&
      std::all_of(value.begin() + 7, value.end(), [](char c)
        { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
  }
  std::string sha256_id(std::string_view bytes)
  {
    std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
    if (!SHA256(reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size(), digest.data()))
      throw std::runtime_error("SHA-256 failed");
    return "sha256:" + hex({reinterpret_cast<const char *>(digest.data()), digest.size()});
  }
  std::string sha256_file_id(const std::filesystem::path &path)
  {
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("cannot read Registry object");
    auto *context = EVP_MD_CTX_new();
    if (!context) throw std::runtime_error("cannot create Registry hash context");
    try
    {
      if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1)
        throw std::runtime_error("cannot initialize Registry hash");
      std::array<char, 65536> buffer{};
      while (input)
      {
        input.read(buffer.data(), buffer.size());
        auto count = input.gcount();
        if (count > 0 && EVP_DigestUpdate(context, buffer.data(),
                                          static_cast<std::size_t>(count)) != 1)
          throw std::runtime_error("cannot hash Registry object");
      }
      if (input.bad()) throw std::runtime_error("cannot read Registry object");
      std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
      unsigned int length{};
      if (EVP_DigestFinal_ex(context, digest.data(), &length) != 1 ||
          length != SHA256_DIGEST_LENGTH)
        throw std::runtime_error("cannot finish Registry hash");
      EVP_MD_CTX_free(context);
      return "sha256:" + hex({reinterpret_cast<const char *>(digest.data()), length});
    }
    catch (...)
    {
      EVP_MD_CTX_free(context);
      throw;
    }
  }
  std::string hex(std::string_view bytes)
  {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out(bytes.size() * 2, '\0');
    for (std::size_t i = 0; i < bytes.size(); ++i)
    {
      auto value = static_cast<unsigned char>(bytes[i]);
      out[2 * i] = digits[value >> 4];
      out[2 * i + 1] = digits[value & 15];
    }
    return out;
  }
  std::string decode_base64(std::string_view bytes)
  {
    if (bytes.size() % 4) throw std::invalid_argument("invalid base64 length");
    std::string out;
    out.reserve(bytes.size() / 4 * 3);
    auto digit = [](char ch) -> int
    {
      if (ch >= 'A' && ch <= 'Z') return ch - 'A';
      if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
      if (ch >= '0' && ch <= '9') return ch - '0' + 52;
      if (ch == '+') return 62;
      if (ch == '/') return 63;
      return -1;
    };
    for (std::size_t i = 0; i < bytes.size(); i += 4)
    {
      bool last = i + 4 == bytes.size();
      int a = digit(bytes[i]), b = digit(bytes[i + 1]);
      int c = bytes[i + 2] == '=' ? 0 : digit(bytes[i + 2]);
      int d = bytes[i + 3] == '=' ? 0 : digit(bytes[i + 3]);
      if (a < 0 || b < 0 || c < 0 || d < 0 ||
          (bytes[i + 2] == '=' && bytes[i + 3] != '=') ||
          (!last && (bytes[i + 2] == '=' || bytes[i + 3] == '=')) ||
          (bytes[i + 2] == '=' && (b & 15)) ||
          (bytes[i + 3] == '=' && bytes[i + 2] != '=' && (c & 3)))
        throw std::invalid_argument("invalid base64 encoding");
      out.push_back(static_cast<char>((a << 2) | (b >> 4)));
      if (bytes[i + 2] != '=') out.push_back(static_cast<char>((b << 4) | (c >> 2)));
      if (bytes[i + 3] != '=') out.push_back(static_cast<char>((c << 6) | d));
    }
    return out;
  }
  bool valid_package_object(std::string_view bytes)
  {
    try
    {
      Cursor cursor{bytes};
      cursor.literal("VIX-PACKAGE-CONTENT-v1\nentry-count=");
      auto count = cursor.line_number();
      if (count > 100000) return false;
      std::set<std::string_view> paths;
      std::string_view previous;
      for (std::uint64_t i = 0; i < count; ++i)
      {
        cursor.literal("entry\npath=");
        auto path = cursor.sized(); cursor.literal("\n");
        if (!safe_path(path) || !valid_utf8(path) ||
            (i && !bytewise_less(previous, path))) return false;
        previous = path; paths.insert(path);
        if (cursor.starts("type=4:file\n"))
        {
          cursor.literal("type=4:file\nexecutable=1:");
          if (cursor.starts("0\n")) cursor.literal("0\n");
          else cursor.literal("1\n");
          cursor.literal("content="); (void)cursor.sized(); cursor.literal("\n");
        }
        else if (cursor.starts("type=7:symlink\n"))
        {
          cursor.literal("type=7:symlink\ntarget=");
          auto target = cursor.sized(); cursor.literal("\n");
          if (target.empty() || !valid_utf8(target) || target.front() == '/' || target.front() == '\\' ||
              target.find('\0') != target.npos ||
              (target.size() >= 2 && target[1] == ':')) return false;
          std::vector<std::string_view> resolved;
          auto slash = path.rfind('/');
          auto parent = slash == path.npos ? std::string_view{} : path.substr(0, slash);
          while (!parent.empty())
          {
            auto next = parent.find('/');
            resolved.push_back(parent.substr(0, next));
            if (next == parent.npos) break;
            parent.remove_prefix(next + 1);
          }
          while (!target.empty())
          {
            auto next = target.find('/');
            auto part = target.substr(0, next);
            if (part == "..") { if (resolved.empty()) return false; resolved.pop_back(); }
            else if (!part.empty() && part != ".") resolved.push_back(part);
            if (next == target.npos) break;
            target.remove_prefix(next + 1);
          }
        }
        else return false;
      }
      if (!cursor.end()) return false;
      for (auto path : paths)
      {
        for (auto slash = path.find('/'); slash != path.npos; slash = path.find('/', slash + 1))
          if (paths.contains(path.substr(0, slash))) return false;
      }
      return true;
    }
    catch (const std::exception &) { return false; }
  }
  std::optional<std::string> package_file_content(std::string_view bytes,
      std::string_view wanted, std::size_t maximum_bytes)
  {
    if (!valid_package_object(bytes)) return std::nullopt;
    Cursor cursor{bytes};
    cursor.literal("VIX-PACKAGE-CONTENT-v1\nentry-count=");
    const auto count = cursor.line_number();
    for (std::uint64_t i = 0; i < count; ++i)
    {
      cursor.literal("entry\npath=");
      const auto path = cursor.sized(); cursor.literal("\n");
      if (cursor.starts("type=4:file\n"))
      {
        cursor.literal("type=4:file\nexecutable=1:");
        if (cursor.starts("0\n")) cursor.literal("0\n");
        else cursor.literal("1\n");
        cursor.literal("content=");
        const auto content = cursor.sized(); cursor.literal("\n");
        if (path == wanted && content.size() <= maximum_bytes && valid_utf8(content))
          return std::string(content);
      }
      else
      {
        cursor.literal("type=7:symlink\ntarget=");
        (void)cursor.sized(); cursor.literal("\n");
      }
    }
    return std::nullopt;
  }
  std::string contract_semantics(std::string_view contract)
  {
    auto doc = toml::parse(contract);
    keys(doc, {"format", "package", "packages", "integration", "exports"});
    if (doc["format"].value<std::int64_t>() != 1) throw std::invalid_argument("invalid contract format");
    auto &identity = table_at(doc, "package");
    keys(identity, {"source", "registry", "publisher", "name", "version", "description", "license", "repository", "homepage", "keywords"});
    if (required(identity, "source") != "registry") throw std::invalid_argument("not a Registry package");
    auto registry = required(identity, "registry"), publisher = required(identity, "publisher");
    auto package = required(identity, "name"), version = required(identity, "version");
    if (!valid_registry_id(registry) || !valid_name(publisher) || !valid_name(package) || !valid_version(version))
      throw std::invalid_argument("invalid contract identity");
    std::string out;
    number(out, "format", 1); field(out, "identity-source", "registry");
    field(out, "registry", registry); field(out, "publisher", publisher); field(out, "package", package);
    field(out, "version", version_semantics(version));
    for (auto name : {"description", "license", "repository", "homepage"})
      if (identity.contains(name) && !identity[name].value<std::string>())
        throw std::invalid_argument("package metadata field must be a string");
    if (identity.contains("keywords") && !identity["keywords"].as_array())
      throw std::invalid_argument("package keywords must be an array");
    if (auto description = identity["description"].value<std::string>())
    {
      if (description->empty() || description->size() > 240 ||
          description->find_first_of("\r\n\0", 0, 3) != description->npos)
        throw std::invalid_argument("invalid package description");
      field(out, "description", *description);
    }
    if (auto license = identity["license"].value<std::string>())
    {
      if (!valid_spdx(*license)) throw std::invalid_argument("invalid SPDX license expression");
      field(out, "license", *license);
    }
    for (auto name : {"repository", "homepage"})
      if (auto url = identity[name].value<std::string>())
      {
        if (!valid_url(*url)) throw std::invalid_argument("invalid package URL");
        field(out, name == std::string_view{"repository"} ? "repository-url" : "homepage", *url);
      }
    if (auto *keywords = identity["keywords"].as_array())
    {
      if (keywords->size() > 12) throw std::invalid_argument("too many package keywords");
      std::set<std::string> seen;
      if (!keywords->empty()) number(out, "keyword-count", keywords->size());
      for (const auto &node : *keywords)
      {
        auto value = node.value<std::string>();
        if (!value || value->empty() || value->size() > 32 ||
            !std::all_of(value->begin(), value->end(), [](unsigned char c)
              { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'; }) ||
            !seen.insert(*value).second) throw std::invalid_argument("invalid package keyword");
        field(out, "keyword", *value);
      }
    }
    auto *dependencies = doc["packages"].as_array();
    number(out, "dependency-count", dependencies ? dependencies->size() : 0);
    if (dependencies) for (const auto &node : *dependencies)
    {
      auto *dep = node.as_table(); if (!dep) throw std::invalid_argument("invalid dependency");
      auto alias = required(*dep, "alias"), source = required(*dep, "source");
      if (!valid_name(alias)) throw std::invalid_argument("invalid dependency alias");
      std::string semantic; field(semantic, "alias", alias);
      if (source == "registry")
      {
        keys(*dep, {"alias", "source", "registry", "publisher", "name", "requirement"});
        auto reg = required(*dep, "registry"), pub = required(*dep, "publisher"), name = required(*dep, "name");
        if (!valid_registry_id(reg) || !valid_name(pub) || !valid_name(name))
          throw std::invalid_argument("invalid Registry dependency");
        auto &requirement = table_at(*dep, "requirement");
        keys(requirement, {"exact", "compatible"});
        auto kind = requirement["exact"].value<std::string>() ? "exact" : "compatible";
        if (requirement.size() != 1) throw std::invalid_argument("invalid Registry requirement");
        auto ver = required(requirement, kind);
        field(semantic, "source", "registry"); field(semantic, "registry", reg);
        field(semantic, "publisher", pub); field(semantic, "package", name);
        field(semantic, "version-kind", kind); field(semantic, "version", version_semantics(ver));
      }
      else if (source == "git")
      {
        keys(*dep, {"alias", "source", "repository", "revision"});
        auto repository = required(*dep, "repository");
        auto &revision = table_at(*dep, "revision");
        keys(revision, {"branch", "tag", "commit"});
        if (revision.size() != 1) throw std::invalid_argument("invalid Git revision");
        std::string kind, value;
        for (const auto &[key, node] : revision)
        { kind = key.str(); value = node.value<std::string>().value_or(""); }
        if (repository.empty() || value.empty()) throw std::invalid_argument("invalid Git dependency");
        field(semantic, "source", "git"); field(semantic, "repository", repository);
        field(semantic, "repository-root", "true"); field(semantic, "revision-kind", kind);
        field(semantic, "revision", value);
      }
      else throw std::invalid_argument("invalid dependency source");
      field(out, "dependency", semantic);
    }
    auto &integration = table_at(doc, "integration");
    auto type = required(integration, "type");
    if (type == "native-vix")
    {
      keys(integration, {"type", "include-roots"});
      auto *roots = integration["include-roots"].as_array();
      if (!roots) throw std::invalid_argument("missing include roots");
      field(out, "integration", "native-vix"); number(out, "include-root-count", roots->size());
      for (const auto &root : *roots)
      {
        auto text = root.value<std::string>();
        if (!text || !safe_path(*text)) throw std::invalid_argument("invalid include root");
        field(out, "include-root", *text);
      }
    }
    else if (type == "cmake-config")
    {
      keys(integration, {"type", "config-name"});
      auto name = required(integration, "config-name");
      if (name.empty()) throw std::invalid_argument("invalid CMake config name");
      field(out, "integration", "cmake-config:" + name);
    }
    else throw std::invalid_argument("invalid integration");
    auto *exports = doc["exports"].as_array();
    if (!exports || exports->empty()) throw std::invalid_argument("missing exports");
    number(out, "export-count", exports->size());
    for (const auto &node : *exports)
    {
      auto *exp = node.as_table(); if (!exp) throw std::invalid_argument("invalid export");
      if (type == "native-vix") keys(*exp, {"name", "project-target"});
      else keys(*exp, {"name", "cmake-target"});
      auto name = required(*exp, "name");
      if (!valid_name(name)) throw std::invalid_argument("invalid export name");
      field(out, "export-name", name);
      field(out, "export-target", required(*exp, type == "native-vix" ? "project-target" : "cmake-target"));
    }
    return out;
  }
  std::string observation_digest(std::string_view registry, std::string_view publisher,
      std::string_view package, std::uint64_t sequence, const std::vector<Release> &releases)
  {
    std::string out = "VIX-REGISTRY-OBSERVATION-CONTENT-v1\n";
    number(out, "format", 1); field(out, "registry-id", registry); number(out, "sequence", sequence);
    field(out, "publisher", publisher); field(out, "package-name", package);
    number(out, "release-count", releases.size());
    for (const auto &release : releases)
    {
      field(out, "release-registry", registry); field(out, "release-publisher", publisher);
      field(out, "release-package", package); field(out, "version", version_semantics(release.version));
      field(out, "content-id", release.content_id);
      field(out, "contract", contract_semantics(release.contract));
      if (release.state != "published")
      {
        if ((release.state != "deprecated" && release.state != "yanked" && release.state != "revoked") ||
            release.reason.empty() || release.reason.size() > 500)
          throw std::invalid_argument("invalid signed package lifecycle");
        field(out, "lifecycle-state", release.state);
        field(out, "lifecycle-reason", release.reason);
      }
    }
    return sha256_id(out);
  }
  std::string snapshot_digest(std::string_view registry, std::uint64_t sequence,
      const std::vector<std::tuple<std::string, std::string, std::string>> &entries)
  {
    std::string out = "VIX-REGISTRY-SNAPSHOT-v1\n";
    number(out, "format", 1); field(out, "registry-id", registry); number(out, "sequence", sequence);
    number(out, "package-count", entries.size());
    for (const auto &[publisher, package, digest] : entries)
    { field(out, "publisher", publisher); field(out, "package-name", package); field(out, "observation-digest", digest); }
    return sha256_id(out);
  }
  std::string head_payload(std::string_view registry, std::uint64_t sequence,
      std::string_view snapshot, std::string_view authority, std::string_view key)
  {
    std::string out = "VIX-REGISTRY-HEAD-v1\n";
    number(out, "format", 1); field(out, "registry-id", registry); number(out, "sequence", sequence);
    field(out, "snapshot-digest", snapshot); field(out, "authority-id", authority); field(out, "key-id", key);
    return out;
  }
  std::string trust_payload(std::string_view registry, std::string_view authority,
      std::uint64_t generation, std::string_view active_key,
      const std::vector<std::pair<std::string, std::string>> &keys)
  {
    std::string out = "VIX-REGISTRY-TRUST-v1\n";
    number(out, "format", 1); field(out, "registry-id", registry);
    field(out, "authority-id", authority); number(out, "generation", generation);
    field(out, "active-key-id", active_key); number(out, "key-count", keys.size());
    for (const auto &[id, public_key] : keys)
    { field(out, "key-id", id); field(out, "public-key", public_key); }
    return out;
  }
  std::string rotated_head_payload(std::string_view registry, std::uint64_t sequence,
      std::string_view snapshot, std::string_view authority, std::string_view key,
      std::uint64_t trust_generation)
  {
    std::string out = "VIX-REGISTRY-HEAD-v2\n";
    number(out, "format", 2); field(out, "registry-id", registry); number(out, "sequence", sequence);
    field(out, "snapshot-digest", snapshot); field(out, "authority-id", authority);
    field(out, "key-id", key); number(out, "trust-generation", trust_generation);
    return out;
  }
  std::string toml_quote(std::string_view value)
  { return rix::Json(std::string(value)).dump(); }
}
