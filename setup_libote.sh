#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
THIRD_PARTY="${ROOT}/third_party"
LIBOTE_SRC="${THIRD_PARTY}/libOTe"
LIBOTE_PREFIX="${THIRD_PARTY}/libOTe-install"

mkdir -p "${THIRD_PARTY}"
if [[ ! -d "${LIBOTE_SRC}/.git" ]]; then
    git clone --depth 1 --branch v1.6.0 --recursive https://github.com/osu-crypto/libOTe.git "${LIBOTE_SRC}"
else
    git -C "${LIBOTE_SRC}" fetch --depth 1 origin tag v1.6.0
    git -C "${LIBOTE_SRC}" checkout --detach v1.6.0
    git -C "${LIBOTE_SRC}" submodule update --init --recursive
fi

# The v1.6.0 cryptoTools submodule declares CMake 3.18, while Ubuntu 20.04
# ships 3.16.3. Its build logic here only needs the older APIs when using the
# system Boost package, so lower the declaration for this pinned checkout.
CRYPTO_CMAKE="${LIBOTE_SRC}/cryptoTools/CMakeLists.txt"
if grep -q 'cmake_minimum_required *(VERSION 3\.18)' "${CRYPTO_CMAKE}"; then
    sed -i '1s/VERSION 3\.18/VERSION 3.16/' "${CRYPTO_CMAKE}"
fi

# Ubuntu 20.04 provides Boost 1.71; the v1.6 fetch script requests 1.77 from a
# retired JFrog URL and uses CMake 3.18's ARCHIVE_EXTRACT. Reuse system Boost.
BOOST_HELPER="${LIBOTE_SRC}/cryptoTools/cmake/cryptoToolsDepHelper.cmake"
sed -i 's/find_package(Boost 1\.77\.0 COMPONENTS/find_package(Boost 1.71.0 COMPONENTS/' "${BOOST_HELPER}"

# This v1.6.0 source uses Channel methods in SimplestOT.cpp but only includes
# the interface header (which forward-declares Channel). Include its definition
# explicitly for GCC 9 builds.
SIMPLESTOT_CPP="${LIBOTE_SRC}/libOTe/Base/SimplestOT.cpp"
if ! head -n 1 "${SIMPLESTOT_CPP}" | grep -q 'cryptoTools/Network/Channel.h'; then
    sed -i '1i#include "cryptoTools/Network/Channel.h"' "${SIMPLESTOT_CPP}"
fi

cd "${LIBOTE_SRC}"
BUILD_PARALLEL="${LIBOTE_BUILD_JOBS:-4}"
python3 build.py --install="${LIBOTE_PREFIX}" --par="${BUILD_PARALLEL}" \
    -DENABLE_KOS=ON \
    -DENABLE_IKNP=ON \
    -DENABLE_SIMPLESTOT=ON \
    -DENABLE_SODIUM=ON \
    -DENABLE_BOOST=ON \
    -DFETCH_BOOST=OFF \
    -DENABLE_SILENTOT=ON \
    -DENABLE_SOFTSPOKEN_OT=ON \
    -DENABLE_BITPOLYMUL=ON \
    -DFETCH_AUTO=ON \
    -DCMAKE_BUILD_TYPE=Release

if ! find "${LIBOTE_PREFIX}" -iname 'libOTeConfig.cmake' -print -quit | grep -q .; then
    echo "libOTe build/install did not produce libOTeConfig.cmake; inspect the CMake output above." >&2
    exit 1
fi
if ! find "${LIBOTE_PREFIX}" -type f \( -name 'liblibOTe.a' -o -name 'libOTe.a' \) -print -quit | grep -q .; then
    echo "libOTe static library is missing; the dependency build did not complete." >&2
    exit 1
fi

echo "libOTe installed under: ${LIBOTE_PREFIX}"
echo "Next run: cd '${ROOT}' && cmake -S . -B build -DCMAKE_PREFIX_PATH='${LIBOTE_PREFIX}' && cmake --build build --target pf_mpsi_majorrevision -j${BUILD_PARALLEL}"
