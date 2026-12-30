// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "RpmSha256.h"

static void hex(const RPM_SHA_U8 d[32], char out[65]) {
  static const char h[] = "0123456789abcdef";
  for (int i = 0; i < 32; i++) { out[i*2] = h[d[i] >> 4]; out[i*2+1] = h[d[i] & 15]; }
  out[64] = 0;
}

static void check(const char *msg, const char *expected) {
  RPM_SHA_U8 d[32]; char got[65];
  RpmSha256(reinterpret_cast<const RPM_SHA_U8*>(msg), std::strlen(msg), d);
  hex(d, got);
  assert(std::strcmp(got, expected) == 0);
}

int main() {
  check("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  check("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  // streaming update across the 64-byte block boundary
  RPM_SHA256_CONTEXT c; RPM_SHA_U8 d[32]; char got[65];
  RpmSha256Init(&c);
  const char *s = "The quick brown fox jumps over the lazy dog";
  RpmSha256Update(&c, reinterpret_cast<const RPM_SHA_U8*>(s), 10);
  RpmSha256Update(&c, reinterpret_cast<const RPM_SHA_U8*>(s + 10), std::strlen(s) - 10);
  RpmSha256Final(&c, d); hex(d, got);
  assert(std::strcmp(got, "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592") == 0);
  std::puts("PASS: R2.39 SHA-256 vectors");
  return 0;
}
