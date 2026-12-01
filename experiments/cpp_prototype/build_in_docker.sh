#!/usr/bin/env sh
set -eu
apk add --no-cache g++ g++-arm-none-eabi binutils-arm-none-eabi newlib-arm-none-eabi >/dev/null
cd /work

{
  echo "=== ARM Cortex-M33 (-mcpu=cortex-m33 -mthumb -Os) Object Footprint ==="
  arm-none-eabi-g++ -std=c++17 -mcpu=cortex-m33 -mthumb -Os -fno-exceptions -fno-rtti -c vanilla_obj.cpp -o /tmp/vanilla_arm.o
  arm-none-eabi-g++ -std=c++17 -mcpu=cortex-m33 -mthumb -Os -fno-exceptions -fno-rtti -c chronofabric_obj.cpp -o /tmp/chrono_arm.o
  arm-none-eabi-size /tmp/vanilla_arm.o /tmp/chrono_arm.o

  echo ""
  echo "=== x86_64 C++17 Differential Attack Replay & Microbenchmark ==="
  g++ -std=c++17 -O2 diff_test_runner.cpp -o /tmp/diff_test_runner
  /tmp/diff_test_runner
} | tee /work/cpp_arm_footprint_out.txt
