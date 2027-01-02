// SPDX-License-Identifier: BSD-2-Clause-Patent
// Compile-only check of the default-off XNU adapter against the host stubs.
#include "CheeseburgerRpmLocalQuiescenceXnu.h"

int main()
{
  return cheeseburger_rpm_local_quiescence_io::selected() ? 0 : 0;
}
