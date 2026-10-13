// Sha256.h - Portable SHA-256 (FIPS 180-4) for the benchmark work proof.
// Not on any hot path: hashes once per finished job record at the end of a run.
#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

struct Sha256Digest {
  uint8_t b[32] = {};
  bool operator==(const Sha256Digest &o) const;
  bool operator!=(const Sha256Digest &o) const { return !(*this == o); }
  // First 8 bytes, little-endian (sampling / seed derivation).
  uint64_t Low64() const;
};

class Sha256 {
public:
  Sha256();
  void Update(const void *data, size_t len);
  void UpdateU64(uint64_t v); // 8 bytes little-endian
  void UpdateByte(uint8_t v) { Update(&v, 1); }
  Sha256Digest Final(); // the object must not be updated afterwards

private:
  void Block(const uint8_t *p);
  uint32_t h_[8];
  uint8_t buf_[64];
  size_t bufLen_ = 0;
  uint64_t total_ = 0;
};

Sha256Digest Sha256Of(const void *data, size_t len);
// Lower-case hex (64 chars) and its strict inverse.
std::string DigestHex(const Sha256Digest &d);
bool DigestFromHex(const std::string &hex, Sha256Digest &out);
