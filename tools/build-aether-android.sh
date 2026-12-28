#!/usr/bin/env bash
# Build libaether.so (arm64 PIE executable) with libc++ linked
# STATICALLY.  boring-sys defaults to CMAKE_ANDROID_STL_TYPE=c++_shared
# and rustc-link-lib=c++ on Android, which produced a DT_NEEDED on
# libc++_shared.so in 3.4.26; that library is not in the APK and the
# system linker does not search nativeLibraryDir for a ProcessBuilder
# executable, so the core died with CANNOT LINK EXECUTABLE on device.
# BORING_BSSL_RUST_CPPLIB=static=c++_static plus an isolated -L dir
# containing only libc++_static.a/libc++abi.a keeps libc/libm/libdl
# dynamic (system) while libc++ is static.  Do NOT -L the whole NDK
# sysroot lib dir: it also contains libc.a/libm.a/libdl.a and would
# silently produce a fully static bionic binary.
set -euo pipefail
app_root="$(cd "$(dirname "$0")/.." && pwd)"
src="$app_root/../psiphon-update/cores/vendor/aether/aether"
ndk="${ANDROID_NDK_HOME:-$HOME/workspace/tools/android-ndk-r28c}"
cxx_dir="$app_root/../work/cxx-static"
mkdir -p "$cxx_dir"
sysroot_lib="$ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/aarch64-linux-android"
cp "$sysroot_lib/libc++_static.a" "$sysroot_lib/libc++abi.a" "$cxx_dir/"
cd "$src"
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
  -u all_proxy -u ALL_PROXY \
  RUSTUP_HOME="${RUSTUP_HOME:-$HOME/workspace/tools/rustup}" \
  CARGO_HOME="${CARGO_HOME:-$HOME/workspace/tools/cargo}" \
  PATH="$HOME/workspace/tools/cargo/bin:$PATH" \
  ANDROID_NDK_HOME="$ndk" \
  BORING_BSSL_RUST_CPPLIB="static=c++_static" \
  RUSTFLAGS="-L native=$cxx_dir -C link-arg=-lc++abi" \
  cargo ndk -t arm64-v8a --platform 24 build --release --locked \
    --features tor --bin aether
out="$src/target/aarch64-linux-android/release/aether"
# Hard gate: no non-system DT_NEEDED may survive the link.
gate_dir="$(mktemp -d)"
trap 'rm -rf "$gate_dir"' EXIT
cp "$out" "$gate_dir/libaether.so"
python3 "$app_root/tools/dt-needed-gate.py" "$gate_dir"
cp "$out" "$app_root/app/src/main/jniLibs/arm64-v8a/libaether.so"
echo "installed libaether.so: $(stat -c%s "$out") bytes"
sha256sum "$app_root/app/src/main/jniLibs/arm64-v8a/libaether.so"
