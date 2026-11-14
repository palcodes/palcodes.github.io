// gzip.cpp — LZ77 + fixed-Huffman DEFLATE, wrapped as gzip.
//
// How it works, in four steps:
//   1. Walk the input. At each position look back up to 32 KiB for the longest
//      earlier run of identical bytes (found through a hash of the next three
//      bytes, with a short chain of candidates per hash).
//   2. A run of 3..258 bytes becomes a (length, distance) pair; anything else
//      stays a literal byte.
//   3. Literals and pairs are written with DEFLATE's fixed Huffman codes,
//      least-significant bit first, ending with the end-of-block symbol.
//   4. A gzip header and a CRC-32 + length trailer wrap the stream.
#include "gzip.hpp"

#include <cstdint>
#include <vector>

namespace {

struct BitWriter {
    std::string out;
    uint32_t acc = 0;
    int nbits = 0;

    // Append `bits` bits of `v`, low bit first (DEFLATE's packing order).
    void put(uint32_t v, int bits) {
        acc |= v << nbits;
        nbits += bits;
        while (nbits >= 8) {
            out.push_back((char)(acc & 0xff));
            acc >>= 8;
            nbits -= 8;
        }
    }
    void flush() {
        if (nbits > 0) out.push_back((char)(acc & 0xff));
        acc = 0;
        nbits = 0;
    }
};

// Huffman codes are defined most-significant-bit first, but packed into the
// stream low bit first, so each code is bit-reversed before writing.
uint32_t reverse_bits(uint32_t code, int len) {
    uint32_t r = 0;
    for (int i = 0; i < len; i++) {
        r = (r << 1) | (code & 1);
        code >>= 1;
    }
    return r;
}

// The fixed literal/length code from RFC 1951, section 3.2.6.
void put_symbol(BitWriter &bw, int sym) {
    if (sym <= 143) bw.put(reverse_bits(0x30 + sym, 8), 8);
    else if (sym <= 255) bw.put(reverse_bits(0x190 + (sym - 144), 9), 9);
    else if (sym <= 279) bw.put(reverse_bits(sym - 256, 7), 7);
    else bw.put(reverse_bits(0xC0 + (sym - 280), 8), 8);
}

const int kLenBase[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                          31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
const int kLenExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                           2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
const int kDistBase[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,
                           33,  49,  65,  97,  129, 193,  257,  385,  513,  769,
                           1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
const int kDistExtra[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                            6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

void put_match(BitWriter &bw, int len, int dist) {
    int li = 28;
    while (kLenBase[li] > len) li--;
    put_symbol(bw, 257 + li);
    if (kLenExtra[li]) bw.put((uint32_t)(len - kLenBase[li]), kLenExtra[li]);
    int di = 29;
    while (kDistBase[di] > dist) di--;
    bw.put(reverse_bits((uint32_t)di, 5), 5); // fixed 5-bit distance codes
    if (kDistExtra[di]) bw.put((uint32_t)(dist - kDistBase[di]), kDistExtra[di]);
}

uint32_t crc32_of(const std::string &s) {
    static uint32_t table[256];
    static bool ready = false;
    if (!ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        ready = true;
    }
    uint32_t c = 0xFFFFFFFFu;
    for (unsigned char ch : s) c = table[(c ^ ch) & 0xff] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

void put_u32_le(std::string &s, uint32_t v) {
    for (int i = 0; i < 4; i++) s.push_back((char)((v >> (8 * i)) & 0xff));
}

} // namespace

std::string gzip_compress(const std::string &in) {
    const size_t n = in.size();
    const unsigned char *d = (const unsigned char *)in.data();
    const int kWindow = 32768, kMaxMatch = 258, kMinMatch = 3, kChain = 96;
    const int kHashSize = 1 << 15;

    std::vector<int> head(kHashSize, -1);
    std::vector<int> prev(n ? n : 1, -1);
    auto hash_at = [&](size_t i) -> int {
        return (int)(((d[i] << 10) ^ (d[i + 1] << 5) ^ d[i + 2]) & (kHashSize - 1));
    };
    auto insert = [&](size_t i) {
        if (i + 3 > n) return;
        int h = hash_at(i);
        prev[i] = head[h];
        head[h] = (int)i;
    };

    BitWriter bw;
    bw.put(1, 1); // BFINAL: this is the only block
    bw.put(1, 2); // BTYPE 01: fixed Huffman codes

    size_t i = 0;
    while (i < n) {
        int best_len = 0, best_dist = 0;
        if (i + kMinMatch <= n) {
            int cand = head[hash_at(i)];
            int limit = (int)(n - i < (size_t)kMaxMatch ? n - i : kMaxMatch);
            for (int tries = 0; cand >= 0 && tries < kChain; tries++) {
                int dist = (int)i - cand;
                if (dist > kWindow) break;
                int len = 0;
                while (len < limit && d[cand + len] == d[i + len]) len++;
                if (len > best_len) {
                    best_len = len;
                    best_dist = dist;
                    if (len == limit) break;
                }
                cand = prev[cand];
            }
        }
        if (best_len >= kMinMatch) {
            put_match(bw, best_len, best_dist);
            for (int k = 0; k < best_len; k++) insert(i + (size_t)k);
            i += (size_t)best_len;
        } else {
            put_symbol(bw, d[i]);
            insert(i);
            i++;
        }
    }
    put_symbol(bw, 256); // end of block
    bw.flush();

    std::string gz;
    const unsigned char header[10] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff};
    gz.append((const char *)header, sizeof header);
    gz += bw.out;
    put_u32_le(gz, crc32_of(in));
    put_u32_le(gz, (uint32_t)(n & 0xffffffffu));
    return gz;
}
