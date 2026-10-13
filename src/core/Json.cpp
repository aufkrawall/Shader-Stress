// Json.cpp - Minimal JSON reader/writer (see Json.h). Recursive descent with
// a depth limit; rejects anything RFC 8259 does not allow.
#include "core/Json.h"
#include <cstring>

namespace {
constexpr int kMaxDepth = 32;
constexpr size_t kMaxInput = 64u << 20;

class Parser {
public:
  explicit Parser(const std::string &s) : s_(s) {}

  bool Document(JsonValue &out) {
    Ws();
    if (!Value(out, 0)) return false;
    Ws();
    if (pos_ != s_.size()) return Fail("trailing characters");
    return true;
  }
  std::string error;

private:
  bool Fail(const char *why) {
    if (error.empty()) error = std::string(why) + " at offset " + std::to_string(pos_);
    return false;
  }
  void Ws() {
    while (pos_ < s_.size() &&
           (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r'))
      ++pos_;
  }
  bool Literal(const char *word) {
    const size_t n = std::strlen(word);
    if (s_.compare(pos_, n, word) != 0) return Fail("invalid literal");
    pos_ += n;
    return true;
  }

  bool Value(JsonValue &out, int depth) {
    if (depth > kMaxDepth) return Fail("nesting too deep");
    if (pos_ >= s_.size()) return Fail("unexpected end");
    const char c = s_[pos_];
    if (c == '{') return Object(out, depth);
    if (c == '[') return Array(out, depth);
    if (c == '"') {
      out.type = JsonValue::Type::String;
      return String(out.text);
    }
    if (c == 't' || c == 'f') {
      out.type = JsonValue::Type::Bool;
      out.boolean = c == 't';
      return Literal(c == 't' ? "true" : "false");
    }
    if (c == 'n') {
      out.type = JsonValue::Type::Null;
      return Literal("null");
    }
    return Number(out);
  }

  bool Object(JsonValue &out, int depth) {
    out.type = JsonValue::Type::Object;
    ++pos_;
    Ws();
    if (pos_ < s_.size() && s_[pos_] == '}') {
      ++pos_;
      return true;
    }
    for (;;) {
      Ws();
      if (pos_ >= s_.size() || s_[pos_] != '"') return Fail("expected member name");
      std::string key;
      if (!String(key)) return false;
      for (const auto &m : out.members)
        if (m.first == key) return Fail("duplicate member name");
      Ws();
      if (pos_ >= s_.size() || s_[pos_] != ':') return Fail("expected ':'");
      ++pos_;
      Ws();
      out.members.emplace_back(std::move(key), JsonValue());
      if (!Value(out.members.back().second, depth + 1)) return false;
      Ws();
      if (pos_ < s_.size() && s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < s_.size() && s_[pos_] == '}') {
        ++pos_;
        return true;
      }
      return Fail("expected ',' or '}'");
    }
  }

  bool Array(JsonValue &out, int depth) {
    out.type = JsonValue::Type::Array;
    ++pos_;
    Ws();
    if (pos_ < s_.size() && s_[pos_] == ']') {
      ++pos_;
      return true;
    }
    for (;;) {
      Ws();
      out.items.emplace_back();
      if (!Value(out.items.back(), depth + 1)) return false;
      Ws();
      if (pos_ < s_.size() && s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < s_.size() && s_[pos_] == ']') {
        ++pos_;
        return true;
      }
      return Fail("expected ',' or ']'");
    }
  }

  bool Hex4(uint32_t &cp) {
    if (pos_ + 4 > s_.size()) return Fail("truncated \\u escape");
    cp = 0;
    for (int i = 0; i < 4; ++i) {
      const char h = s_[pos_++];
      cp <<= 4;
      if (h >= '0' && h <= '9') cp |= (uint32_t)(h - '0');
      else if (h >= 'a' && h <= 'f') cp |= (uint32_t)(h - 'a' + 10);
      else if (h >= 'A' && h <= 'F') cp |= (uint32_t)(h - 'A' + 10);
      else return Fail("invalid \\u escape");
    }
    return true;
  }

  static void AppendUtf8(std::string &out, uint32_t cp) {
    if (cp < 0x80) {
      out += (char)cp;
    } else if (cp < 0x800) {
      out += (char)(0xC0 | (cp >> 6));
      out += (char)(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
      out += (char)(0xE0 | (cp >> 12));
      out += (char)(0x80 | ((cp >> 6) & 0x3F));
      out += (char)(0x80 | (cp & 0x3F));
    } else {
      out += (char)(0xF0 | (cp >> 18));
      out += (char)(0x80 | ((cp >> 12) & 0x3F));
      out += (char)(0x80 | ((cp >> 6) & 0x3F));
      out += (char)(0x80 | (cp & 0x3F));
    }
  }

  bool String(std::string &out) {
    ++pos_; // opening quote
    out.clear();
    while (pos_ < s_.size()) {
      const unsigned char c = (unsigned char)s_[pos_++];
      if (c == '"') return true;
      if (c < 0x20) return Fail("control character in string");
      if (c != '\\') {
        out += (char)c; // UTF-8 bytes pass through unchanged
        continue;
      }
      if (pos_ >= s_.size()) break;
      const char e = s_[pos_++];
      switch (e) {
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'u': {
        uint32_t cp;
        if (!Hex4(cp)) return false;
        if (cp >= 0xD800 && cp <= 0xDBFF) {
          uint32_t lo;
          if (s_.compare(pos_, 2, "\\u") != 0) return Fail("unpaired surrogate");
          pos_ += 2;
          if (!Hex4(lo)) return false;
          if (lo < 0xDC00 || lo > 0xDFFF) return Fail("unpaired surrogate");
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
          return Fail("unpaired surrogate");
        }
        AppendUtf8(out, cp);
        break;
      }
      default: return Fail("invalid escape");
      }
    }
    return Fail("unterminated string");
  }

  bool Number(JsonValue &out) {
    const size_t start = pos_;
    auto digit = [&] { return pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9'; };
    if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
    if (!digit()) return Fail("invalid value");
    if (s_[pos_] == '0') ++pos_;
    else while (digit()) ++pos_;
    if (pos_ < s_.size() && s_[pos_] == '.') {
      ++pos_;
      if (!digit()) return Fail("invalid number");
      while (digit()) ++pos_;
    }
    if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
      ++pos_;
      if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
      if (!digit()) return Fail("invalid number");
      while (digit()) ++pos_;
    }
    out.type = JsonValue::Type::Number;
    out.text = s_.substr(start, pos_ - start);
    return true;
  }

  const std::string &s_;
  size_t pos_ = 0;
};
} // namespace

const JsonValue *JsonValue::Find(const std::string &key) const {
  if (type != Type::Object) return nullptr;
  for (const auto &m : members)
    if (m.first == key) return &m.second;
  return nullptr;
}

bool JsonValue::GetU64(uint64_t &out) const {
  if (type != Type::Number || text.empty() || text.size() > 20) return false;
  uint64_t v = 0;
  for (char c : text) {
    if (c < '0' || c > '9') return false; // sign, fraction or exponent
    const uint64_t d = (uint64_t)(c - '0');
    if (v > (UINT64_MAX - d) / 10) return false;
    v = v * 10 + d;
  }
  out = v;
  return true;
}

bool JsonValue::GetHexU64(uint64_t &out) const {
  if (type != Type::String || text.empty() || text.size() > 16) return false;
  uint64_t v = 0;
  for (char c : text) {
    v <<= 4;
    if (c >= '0' && c <= '9') v |= (uint64_t)(c - '0');
    else if (c >= 'a' && c <= 'f') v |= (uint64_t)(c - 'a' + 10);
    else return false;
  }
  out = v;
  return true;
}

bool ParseJson(const std::string &input, JsonValue &out, std::string *error) {
  out = JsonValue();
  if (input.size() > kMaxInput) {
    if (error) *error = "input larger than 64 MiB";
    return false;
  }
  Parser p(input);
  const bool ok = p.Document(out);
  if (!ok && error) *error = p.error;
  return ok;
}

std::string JsonQuote(const std::string &utf8) {
  static const char *kHex = "0123456789abcdef";
  std::string out = "\"";
  for (unsigned char c : utf8) {
    switch (c) {
    case '"': out += "\\\""; break;
    case '\\': out += "\\\\"; break;
    case '\n': out += "\\n"; break;
    case '\r': out += "\\r"; break;
    case '\t': out += "\\t"; break;
    default:
      if (c < 0x20) {
        out += "\\u00";
        out += kHex[c >> 4];
        out += kHex[c & 0xF];
      } else {
        out += (char)c;
      }
    }
  }
  return out + "\"";
}

std::string JsonHex64(uint64_t v) {
  static const char *kHex = "0123456789abcdef";
  std::string s(16, '0');
  for (int i = 15; i >= 0; --i, v >>= 4) s[(size_t)i] = kHex[v & 0xF];
  return JsonQuote(s);
}
