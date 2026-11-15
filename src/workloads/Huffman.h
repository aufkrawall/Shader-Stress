// Huffman.h - Canonical Huffman coding of byte streams for the decompression
// workload: length-limited codes (kHuffMaxBits), one-level table decoding with
// a 64-bit LSB-first bit buffer, four interleaved streams per block (the
// decoder works on four independent bit buffers at once, like Huff0/zstd).
// Integer-only and deterministic: identical output on every compiler.
#pragma once
#include <cstddef>
#include <cstdint>

constexpr int kHuffMaxBits = 11;
constexpr size_t kHuffTableSize = (size_t)1 << kHuffMaxBits;
constexpr size_t kHuffHeaderBytes = 128 + 4 * 4; // nibble-packed lengths + 4 stream sizes

// Code lengths (0 = unused, <= kHuffMaxBits) for the symbol counts; Kraft sum
// <= 1. Returns the number of used symbols.
int HuffCodeLengths(const uint32_t counts[256], uint8_t lengths[256]);

// Worst-case encoded size of `n` symbols.
size_t HuffEncodeBound(size_t n);
// Encodes src[0, n): header, then four streams (symbol quarters). Returns the
// encoded size, 0 when `cap` is too small.
size_t HuffEncode4(const uint8_t *src, size_t n, uint8_t *dst, size_t cap);

// Decoding table: entry = symbol | length << 8 (length 0: no code maps here).
struct HuffDecoder {
  uint16_t table[kHuffTableSize];
};
// Decodes exactly `n` symbols of an encoded block. Returns the bytes of `src`
// the block occupies, or SIZE_MAX for malformed input (bad lengths, unused
// code, a stream running past its end). Never reads src beyond srcLen or
// writes dst beyond n.
size_t HuffDecode4(const uint8_t *src, size_t srcLen, uint8_t *dst, size_t n, HuffDecoder &dec);
