#!/usr/bin/env bash
# Builds the h2o rival of the load suite on Ubuntu 26.04, into `target/`: libh2o at the commit below,
# and `server.c` on it, with clang at `-O3 -march=native`. `benches/load/run.py` installs the packages.
set -euo pipefail
cd "$(dirname "$0")"
commit=52a347613224200d184b8272815bc5fa8cdd5878
cflags='-O3 -march=native'

mkdir -p target/h2o
git -C target/h2o init -q
git -C target/h2o fetch -q --depth 1 https://github.com/h2o/h2o "$commit"
git -C target/h2o checkout -q "$commit"
CC=clang CXX=clang++ cmake -S target/h2o -B target/build -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS="$cflags" -DWITH_MRUBY=OFF > target/build.log
cmake --build target/build --target libh2o-evloop -j"$(nproc)" >> target/build.log
# shellcheck disable=SC2086
clang $cflags -Wall -Werror -DH2O_USE_LIBUV=0 -Itarget/h2o/include -Itarget/h2o/deps/picotls/include -Itarget/h2o/deps/quicly/include \
	server.c target/build/libh2o-evloop.a -lssl -lcrypto -lz -lm -o target/rsnetwork-rival-h2o
