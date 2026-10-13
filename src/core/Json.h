// Json.h - Minimal JSON reader/writer for benchmark result files.
// Numbers keep their source text (no locale-dependent float parsing; 64-bit
// integers stay exact); protocol values that must be bit-exact (seeds,
// checksums, digests) are hex strings.
#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

struct JsonValue {
  enum class Type { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text; // String: decoded UTF-8; Number: source text
  std::vector<JsonValue> items;
  std::vector<std::pair<std::string, JsonValue>> members; // insertion order

  bool IsNull() const { return type == Type::Null; }
  // Member lookup (objects only); nullptr when absent.
  const JsonValue *Find(const std::string &key) const;
  // Strict accessors: false on a type mismatch or an out-of-range value.
  bool GetU64(uint64_t &out) const;    // non-negative integer number
  bool GetHexU64(uint64_t &out) const; // string of 1..16 lower-case hex digits
};

// Parses a complete document (trailing garbage, depth > 32 or input over
// 64 MiB are errors). On failure returns false and a reason with the offset.
bool ParseJson(const std::string &input, JsonValue &out, std::string *error = nullptr);

// Writer helpers: a quoted, escaped JSON string; a 16-digit hex string.
std::string JsonQuote(const std::string &utf8);
std::string JsonHex64(uint64_t v);
