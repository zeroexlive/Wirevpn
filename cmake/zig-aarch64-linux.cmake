# Toolchain file: build with `zig cc` targeting aarch64-linux-gnu.2.28.
# The shim in /workspace/tools/zigcc/cc runs `zig cc -target aarch64-linux-gnu.2.28`.
# Override FL_ZIGCC_DIR for another location.
set(FL_ZIGCC_DIR "/workspace/tools/zigcc" CACHE PATH "Directory with the zig cc/ar shims")
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER "${FL_ZIGCC_DIR}/cc")
set(CMAKE_AR "${FL_ZIGCC_DIR}/ar" CACHE FILEPATH "" FORCE)
set(CMAKE_RANLIB "/bin/true" CACHE FILEPATH "" FORCE)
# Same host arch: binaries run natively, and find_* may search the host.
set(CMAKE_CROSSCOMPILING FALSE)
