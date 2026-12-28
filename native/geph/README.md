# Geph core (libgeph.so)

- Upstream: https://github.com/geph-official/geph5
- Pinned: geph5-client 0.5.8 @ 36d4053f051e3a3d9f462e387f8d879ced88cb2a (2026-12-19)
- License: MPL-2.0. Built unmodified, separate process, not linked.
- Build: cargo-ndk 3.5.4, `cargo ndk -t arm64-v8a --platform 24 build --release --locked --features aws_lambda` in binaries/geph5-client; output binary installed as app/src/main/jniLibs/arm64-v8a/libgeph.so.
- When pin moves, re-check broker endpoints/keys against upstream binaries/geph5-app/default-config.yaml.
