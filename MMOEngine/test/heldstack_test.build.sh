#!/bin/bash
# Builds and runs heldstack_test against a built libengine3.a (no server, no database).
#   usage: heldstack_test.build.sh [path/to/libengine3.a] [out dir]
# libengine3.a: default MMOEngine/lib/unix/libengine3.a (a standalone `cmake MMOEngine && make engine3`
# or a Core3 tree build writes it there). Same flags as the engine3 target.
set -e
here="$(cd "$(dirname "$0")" && pwd)"
src="$here/../src"
lib="${1:-$here/../lib/unix/libengine3.a}"
out="${2:-${TMPDIR:-/tmp}/heldstack_test}"
mkdir -p "$out"
clang++ -std=gnu++14 -O2 -g -fPIC -fno-omit-frame-pointer -DDEFAULT_DYNAMIC_CAST -DODB_REFERENCES \
	-DBOOST_ATOMIC_DYN_LINK -DBOOST_ATOMIC_NO_LIB -DBOOST_THREAD_DYN_LINK -DBOOST_THREAD_NO_LIB \
	-Wall -Wextra -Wno-unused -Wno-sign-compare -Wno-multichar -Wno-unused-parameter -Wno-overloaded-virtual -Wno-missing-declarations -Wno-return-std-move -Wno-implicit-fallthrough -Wno-deprecated-copy \
	-I/usr/include/lua5.3 -I/usr/include/mysql -I"$src" -I"$here/../external" \
	-I"$src/../external/dlmalloc" -I"$src/../external/ptmalloc3" -I"$src/../external/multimmap" \
	"$here/heldstack_test.cpp" -o "$out/heldstack_test" "$lib" \
	-lboost_thread -lboost_atomic -ldb-5.3 -llua5.3 -lssl -lcrypto -lz -lmysqlclient -latomic -ldl -lm -lpthread
"$out/heldstack_test"
