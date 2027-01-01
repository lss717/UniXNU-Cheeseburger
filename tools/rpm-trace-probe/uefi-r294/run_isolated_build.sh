#!/bin/bash
set -eo pipefail

TREE=${1:?usage: run_isolated_build.sh TREE LOG}
LOG=${2:?usage: run_isolated_build.sh TREE LOG}
HOST_UNIXNU=${HOST_UNIXNU:-/Users/lss/ios16/UniXNU-r294-off}
THREADS=${THREADS:-8}
TOOLCHAIN_BIN=${TOOLCHAIN_BIN:-/Users/lss/.local/opt/unixnu-edk2/bin}
set --

cd "$TREE"
export EDK2="$TREE/Common/edk2"
export EDK2_PLATFORMS="$TREE/Common/edk2-platforms"
export SIMPLE_INIT="$TREE/GPLDrivers/Library/simple-init"
export WORKSPACE="$TREE/workspace"
export CONF_PATH="$EDK2/Conf"
export EDK_TOOLS_PATH="$EDK2/BaseTools"
export PYTHON_COMMAND=/usr/bin/python3
export PACKAGES_PATH="$EDK2:$EDK2_PLATFORMS:$SIMPLE_INIT:$TREE:$HOST_UNIXNU/package:$HOST_UNIXNU/drivers/DarwinBoot"
export CLANG38_BIN="${TOOLCHAIN_BIN%/}/"
export PATH="${TOOLCHAIN_BIN}:$PATH"

source "$EDK2/edksetup.sh" >/dev/null
build -s -n "$THREADS" -a AARCH64 -t CLANG38 \
  -p Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.dsc \
  -b DEBUG >"$LOG" 2>&1
