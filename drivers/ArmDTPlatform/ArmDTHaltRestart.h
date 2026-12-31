// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace armdt_halt {
enum Stage : uint32_t {
  StageIdle = 0,
  StageEntered = 1,
  StageReturned = 2,
};

enum class Action : uint8_t {
  None,
  PowerOff,
  Restart,
};

constexpr uint32_t kPsciVersion = 0x84000000u;
constexpr uint32_t kPsciSystemOff = 0x84000008u;
constexpr uint32_t kPsciSystemReset = 0x84000009u;

static inline bool
parseMethod (const void *bytes, size_t length, bool *hvc)
{
  if (bytes == nullptr || hvc == nullptr) return false;
  const char *text = static_cast<const char *> (bytes);
  const auto matches = [&] (const char *name) {
    const size_t count = strlen (name);
    if (length != count && length != count + 1) return false;
    if (memcmp (text, name, count) != 0) return false;
    return length == count || text[count] == '\0';
  };
  if (matches ("smc")) { *hvc = false; return true; }
  if (matches ("hvc")) { *hvc = true; return true; }
  return false;
}

static inline bool
versionSupported (uint32_t version)
{
  // PSCI 0.2 reports 2; PSCI 1.x reports major in bits 31:16.
  return version == 2u || (version >> 16) >= 1u;
}

static inline uint32_t
functionFor (Action action)
{
  if (action == Action::PowerOff) return kPsciSystemOff;
  if (action == Action::Restart) return kPsciSystemReset;
  return 0u;
}
}
