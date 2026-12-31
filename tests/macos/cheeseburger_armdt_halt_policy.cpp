#include "ArmDTHaltRestart.h"
#include <cassert>

int main()
{
  bool hvc = false;
  assert(armdt_halt::parseMethod("smc", 3, &hvc) && !hvc);
  assert(armdt_halt::parseMethod("smc\0", 4, &hvc) && !hvc);
  assert(armdt_halt::parseMethod("hvc", 3, &hvc) && hvc);
  assert(armdt_halt::parseMethod("hvc\0", 4, &hvc) && hvc);
  assert(!armdt_halt::parseMethod("smx\0", 4, &hvc));
  assert(!armdt_halt::parseMethod("smcxx", 5, &hvc));
  assert(!armdt_halt::parseMethod(nullptr, 3, &hvc));
  assert(!armdt_halt::parseMethod("smc\0", 4, nullptr));

  assert(armdt_halt::versionSupported(2u));
  assert(armdt_halt::versionSupported(0x00010000u));
  assert(armdt_halt::versionSupported(0x00010001u));
  assert(!armdt_halt::versionSupported(0u));
  assert(!armdt_halt::versionSupported(1u));
  assert(!armdt_halt::versionSupported(0x0000ffffu));

  assert(armdt_halt::functionFor(armdt_halt::Action::PowerOff) == 0x84000008u);
  assert(armdt_halt::functionFor(armdt_halt::Action::Restart) == 0x84000009u);
  assert(armdt_halt::functionFor(armdt_halt::Action::None) == 0u);
  return 0;
}
