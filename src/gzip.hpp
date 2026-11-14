// gzip.hpp — a tiny gzip compressor. No dependencies.
#pragma once
#include <string>

// Returns `in` as a gzip stream (RFC 1952): LZ77 matching plus the fixed
// Huffman codes of DEFLATE (RFC 1951). Slightly bigger output than zlib's
// dynamic codes, but small, fast and easy to read: HTML and CSS still shrink
// to roughly a quarter.
std::string gzip_compress(const std::string &in);
