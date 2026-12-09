#!/bin/bash
##===----------------------------------------------------------------------===##
##
## This source file is part of the SwiftNIO open source project
##
## Copyright (c) 2018-2019 Apple Inc. and the SwiftNIO project authors
## Licensed under Apache License v2.0
##
## See LICENSE.txt for license information
## See CONTRIBUTORS.txt for the list of SwiftNIO project authors
##
## SPDX-License-Identifier: Apache-2.0
##
##===----------------------------------------------------------------------===##
# This was substantially adapted from grpc-swift's vendor-boringssl.sh script.
# The license for the original work is reproduced below. See NOTICES.txt for
# more.
#
# Copyright 2016, gRPC Authors All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# This script creates a vendored copy of BoringSSL that is
# suitable for building with the Swift Package Manager.
#
# Usage:
#   1. Run this script in the package root. It will place
#      a local copy of the BoringSSL sources in Sources/CNIOBoringSSL.
#      Any prior contents of Sources/CNIOBoringSSL will be deleted.
#   2. The CMakeLists.txt files are regenerated with swift-nio's
#      scripts/update-cmake-lists.sh, the script CI's "Check cmake lists"
#      job runs. This needs a clone of https://github.com/apple/swift-nio,
#      by default at ../swift-nio; set SWIFT_NIO_CHECKOUT to use another.
#      CI uses that script from swift-nio's main branch, so keep the clone
#      up to date.
#
set -eou pipefail

HERE=$(pwd)
DSTROOT=Sources/CNIOBoringSSL
SWIFT_NIO_CHECKOUT="${SWIFT_NIO_CHECKOUT:-${HERE}/../swift-nio}"
UPDATE_CMAKE_LISTS="${SWIFT_NIO_CHECKOUT}/scripts/update-cmake-lists.sh"

# This function handles mangling the symbols in BoringSSL.
function mangle_symbols {
    # Now edit the headers again to add the symbol mangling.
    echo "ADDING symbol mangling"
    perl -pi -e '$_ .= qq(\n#define BORINGSSL_PREFIX CNIOBoringSSL\n) if /#define OPENSSL_HEADER_BASE_H/' "$DSTROOT/include/openssl/base.h"

    while IFS= read -r -d '' assembly_file
    do
        $sed -i '1 i #define BORINGSSL_PREFIX CNIOBoringSSL' "$assembly_file"
    done <   <(find "$DSTROOT" -name "*.S" -print0)
}

# Prints the update_cmake_lists_config JSON from the CI workflow, so this
# script and CI always agree on which targets get updated. The value is a YAML
# block scalar: it ends at the first non-blank line indented less than its
# first line.
function cmake_lists_config {
    local config
    config=$(awk '
        /update_cmake_lists_config: *>-/ { in_block = 1; next }
        !in_block || /^[[:space:]]*$/ { next }
        {
            match($0, /^ */)
            if (block_indent == "") block_indent = RLENGTH
            if (RLENGTH < block_indent) exit
            print
        }
    ' "$HERE/.github/workflows/pull_request.yml")

    if ! jq -e '.targets | length > 0' <<< "$config" > /dev/null 2>&1; then
        echo "Could not read update_cmake_lists_config from .github/workflows/pull_request.yml" >&2
        return 1
    fi
    jq -c . <<< "$config"
}

# Regenerates the source lists in the CMakeLists.txt files. The update script
# logs every file it finds, so its output is only shown if it fails.
function update_cmake_lists {
    local config output
    config=$(cmake_lists_config)
    if ! output=$(cd "$HERE" && CONFIG_JSON="$config" bash "$UPDATE_CMAKE_LISTS" 2>&1); then
        echo "$output"
        echo "Updating the CMakeLists.txt files failed; see above" >&2
        return 1
    fi
}

case "$(uname -s)" in
    Darwin)
        sed=gsed
        gfind=gfind
        ;;
    *)
	# shellcheck disable=SC2209
        sed=sed
        gfind="find"
        ;;
esac

if ! hash ${sed} 2>/dev/null; then
    echo "You need sed \"${sed}\" to run this script ..."
    echo
    echo "On macOS: brew install gnu-sed"
    exit 43
fi

# update-cmake-lists.sh needs GNU find (for -printf) and jq.
if ! hash ${gfind} 2>/dev/null; then
    echo "You need find \"${gfind}\" to run this script ..."
    echo
    echo "On macOS: brew install findutils"
    exit 44
fi

if ! hash jq 2>/dev/null; then
    echo "You need jq to run this script ..."
    echo
    echo "On macOS: brew install jq"
    exit 45
fi

if [ ! -f "$UPDATE_CMAKE_LISTS" ]; then
    echo "Could not find swift-nio's update-cmake-lists.sh at ${UPDATE_CMAKE_LISTS}"
    echo
    echo "Clone https://github.com/apple/swift-nio next to this repository,"
    echo "or set SWIFT_NIO_CHECKOUT to the path of an existing clone."
    exit 46
fi

# Fail now, not after the clone, if the CI config can't be read.
cmake_lists_config > /dev/null

WORKING_DIR=$(mktemp -d /tmp/.workingXXXXXX)
SRCROOT="${WORKING_DIR}/src/boringssl.googlesource.com/boringssl"

echo "REMOVING any previously-vendored BoringSSL code"
rm -rf $DSTROOT/include
rm -rf $DSTROOT/ssl
rm -rf $DSTROOT/crypto
rm -rf $DSTROOT/third_party
rm -rf $DSTROOT/gen

echo "CLONING boringssl"
mkdir -p "$SRCROOT"
git clone https://boringssl.googlesource.com/boringssl "$SRCROOT"
cd "$SRCROOT"
BORINGSSL_REVISION=$(git rev-parse HEAD)
cd "$HERE"
echo "CLONED boringssl@${BORINGSSL_REVISION}"

echo "OBTAINING submodules"
(
    cd "$SRCROOT"
    git submodule update --init
)

echo "GENERATING assembly helpers"
(
    cd "$SRCROOT"
    cd ..
    mkdir -p "${SRCROOT}/crypto/third_party/sike/asm"
    python3 "${HERE}/scripts/build-asm.py"
)

PATTERNS=(
'include/openssl/*.h'
'include/openssl/*/*.h'
'ssl/*.h'
'ssl/*.cc'
'crypto/*.h'
'crypto/*.cc'
'crypto/*/*.h'
'crypto/*/*.cc'
'crypto/*/*.S'
'crypto/*/*/*.h'
'crypto/*/*/*.cc.inc'
'crypto/*/*/*.inc'
'crypto/*/*/*.S'
'crypto/*/*/*/*.cc.inc'
'gen/crypto/*.cc'
'gen/crypto/*.S'
'gen/bcm/*.S'
'third_party/fiat/*.h'
'third_party/fiat/asm/*.S'
'third_party/fiat/*.c.inc'
)

EXCLUDES=(
'*_test.*'
'test_*.*'
'test'
'example_*.cc'
)

echo "COPYING boringssl"
for pattern in "${PATTERNS[@]}"
do
  for i in $SRCROOT/$pattern; do
    path=${i#"$SRCROOT"}
    dest="$DSTROOT$path"
    dest_dir=$(dirname "$dest")
    mkdir -p "$dest_dir"
    cp "$SRCROOT/$path" "$dest"
  done
done

for exclude in "${EXCLUDES[@]}"
do
  echo "EXCLUDING $exclude"
  find $DSTROOT -d -name "$exclude" -exec rm -rf {} \;
done

mangle_symbols

echo "RENAMING header files"
(
    # We need to rearrange a coouple of things here, the end state will be:
    # - Headers from 'include/openssl/' will be moved up a level to 'include/'
    # - Their names will be prefixed with 'CNIOBoringSSL_'
    # - The headers prefixed with 'boringssl_prefix_symbols' will also be prefixed with 'CNIOBoringSSL_'
    # - Any include of another header in the 'include/' directory will use quotation marks instead of angle brackets

    # Let's move the headers up a level first.
    cd "$DSTROOT"
    mv include/openssl/* include/
    rmdir "include/openssl"

    # Now let's remove the pki subdirectory, as we don't need it.
    rm -rf include/pki

    # Now change the imports from "<openssl/X> to "<CNIOBoringSSL_X>", apply the same prefix to the 'boringssl_prefix_symbols' headers.
    # shellcheck disable=SC2038
    find . -name "*.[ch]" -or -name "*.cc" -or -name "*.S" -or -name "*.cc.inc" -or -name "*.c.inc" | xargs $sed -i -r -e 's#include <openssl/(([^/>]+/)*)(.+.h)>#include <\1CNIOBoringSSL_\3>#' -e 's+include <boringssl_prefix_symbols+include <CNIOBoringSSL_boringssl_prefix_symbols+' -e 's#include "openssl/(([^/>]+/)*)(.+.h)"#include "\1CNIOBoringSSL_\3"#'

    # Okay now we need to rename the headers adding the prefix "CNIOBoringSSL_".
    pushd include
    for x in *.h; do mv -- "$x" "CNIOBoringSSL_${x}"; done

    # The below line was previously necessary, but isn't now. Retaining it for the possible need to reproduce it.
    # for x in **/*.h; do mv -- "$x" "${x%/*}/CNIOBoringSSL_${x##*/}"; done

    # Finally, make sure we refer to them by their prefixed names, and change any includes from angle brackets to quotation marks.
    # shellcheck disable=SC2038
    find . -name "*.h" | xargs $sed -i -r -e 's#include "(([^/"]+/)*)(.+.h)"#include "\1CNIOBoringSSL_\3"#' -e 's/include <CNIOBoringSSL_(.*)>/include "CNIOBoringSSL_\1"/'
    popd
)

echo "PATCHING BoringSSL"
git apply "${HERE}/scripts/patch-1-inttypes.patch"
git apply "${HERE}/scripts/patch-2-inttypes.patch"
git apply "${HERE}/scripts/patch-3-more-inttypes.patch"

# We need to avoid having the stack be executable. BoringSSL does this in its build system, but we can't.
echo "PROTECTING against executable stacks"
(
    cd "$DSTROOT"
    # shellcheck disable=SC2038
    find . -name "*.S" | xargs $sed -i '$ a #if defined(__linux__) && defined(__ELF__)\n.section .note.GNU-stack,"",%progbits\n#endif\n'
)

# We need BoringSSL to be modularised
echo "MODULARISING BoringSSL"
cat << EOF > "$DSTROOT/include/CNIOBoringSSL.h"
//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//
#ifndef C_NIO_BORINGSSL_H
#define C_NIO_BORINGSSL_H

#include "CNIOBoringSSL_aead.h"
#include "CNIOBoringSSL_aes.h"
#include "CNIOBoringSSL_arm_arch.h"
#include "CNIOBoringSSL_asm_base.h"
#include "CNIOBoringSSL_asn1_mac.h"
#include "CNIOBoringSSL_asn1.h"
#include "CNIOBoringSSL_asn1t.h"
#include "CNIOBoringSSL_base.h"
#include "CNIOBoringSSL_base64.h"
#include "CNIOBoringSSL_bio.h"
#include "CNIOBoringSSL_blake2.h"
#include "CNIOBoringSSL_blowfish.h"
#include "CNIOBoringSSL_bn.h"
#include "CNIOBoringSSL_buf.h"
#include "CNIOBoringSSL_buffer.h"
#include "CNIOBoringSSL_bytestring.h"
#include "CNIOBoringSSL_cast.h"
#include "CNIOBoringSSL_chacha.h"
#include "CNIOBoringSSL_cipher.h"
#include "CNIOBoringSSL_cmac.h"
#include "CNIOBoringSSL_cms.h"
#include "CNIOBoringSSL_conf.h"
#include "CNIOBoringSSL_configuration.h"
#include "CNIOBoringSSL_cpu.h"
#include "CNIOBoringSSL_crypto.h"
#include "CNIOBoringSSL_ctrdrbg.h"
#include "CNIOBoringSSL_curve25519.h"
#include "CNIOBoringSSL_des.h"
#include "CNIOBoringSSL_dh.h"
#include "CNIOBoringSSL_digest.h"
#include "CNIOBoringSSL_dsa.h"
#include "CNIOBoringSSL_dtls1.h"
#include "CNIOBoringSSL_e_os2.h"
#include "CNIOBoringSSL_ec_key.h"
#include "CNIOBoringSSL_ec.h"
#include "CNIOBoringSSL_ecdh.h"
#include "CNIOBoringSSL_ecdsa.h"
#include "CNIOBoringSSL_engine.h"
#include "CNIOBoringSSL_err.h"
#include "CNIOBoringSSL_evp_errors.h"
#include "CNIOBoringSSL_evp.h"
#include "CNIOBoringSSL_ex_data.h"
#include "CNIOBoringSSL_hkdf.h"
#include "CNIOBoringSSL_hmac.h"
#include "CNIOBoringSSL_hpke.h"
#include "CNIOBoringSSL_hrss.h"
#include "CNIOBoringSSL_is_boringssl.h"
#include "CNIOBoringSSL_kdf.h"
#include "CNIOBoringSSL_lhash.h"
#include "CNIOBoringSSL_md4.h"
#include "CNIOBoringSSL_md5.h"
#include "CNIOBoringSSL_mem.h"
#include "CNIOBoringSSL_mldsa.h"
#include "CNIOBoringSSL_mlkem.h"
#include "CNIOBoringSSL_nid.h"
#include "CNIOBoringSSL_obj_mac.h"
#include "CNIOBoringSSL_obj.h"
#include "CNIOBoringSSL_objects.h"
#include "CNIOBoringSSL_opensslconf.h"
#include "CNIOBoringSSL_opensslv.h"
#include "CNIOBoringSSL_ossl_typ.h"
#include "CNIOBoringSSL_params.h"
#include "CNIOBoringSSL_pem.h"
#include "CNIOBoringSSL_pkcs12.h"
#include "CNIOBoringSSL_pkcs7.h"
#include "CNIOBoringSSL_pkcs8.h"
#include "CNIOBoringSSL_poly1305.h"
#include "CNIOBoringSSL_pool.h"
#include "CNIOBoringSSL_posix_time.h"
#include "CNIOBoringSSL_prefix_symbols.h"
#include "CNIOBoringSSL_rand.h"
#include "CNIOBoringSSL_rc4.h"
#include "CNIOBoringSSL_ripemd.h"
#include "CNIOBoringSSL_rsa.h"
#include "CNIOBoringSSL_safestack.h"
#include "CNIOBoringSSL_service_indicator.h"
#include "CNIOBoringSSL_sha.h"
#include "CNIOBoringSSL_sha2.h"
#include "CNIOBoringSSL_siphash.h"
#include "CNIOBoringSSL_slhdsa.h"
#include "CNIOBoringSSL_span.h"
#include "CNIOBoringSSL_srtp.h"
#include "CNIOBoringSSL_ssl.h"
#include "CNIOBoringSSL_ssl3.h"
#include "CNIOBoringSSL_stack.h"
#include "CNIOBoringSSL_target.h"
#include "CNIOBoringSSL_thread.h"
#include "CNIOBoringSSL_time.h"
#include "CNIOBoringSSL_tls_prf.h"
#include "CNIOBoringSSL_tls1.h"
#include "CNIOBoringSSL_trust_token.h"
#include "CNIOBoringSSL_type_check.h"
#include "CNIOBoringSSL_types.h"
#include "CNIOBoringSSL_x509_vfy.h"
#include "CNIOBoringSSL_x509.h"
#include "CNIOBoringSSL_x509v3_errors.h"
#include "CNIOBoringSSL_x509v3.h"
#include "CNIOBoringSSL_xwing.h"

#endif  // C_NIO_BORINGSSL_H
EOF
cat << EOF > "$DSTROOT/include/module.modulemap"
module CNIOBoringSSL {
    umbrella header "CNIOBoringSSL.h"
    // These are BoringSSL's private prefixing headers, not public API. The _S
    // variant is for assembly only: outside __APPLE__ it defines the same macro
    // names as the _c variant, so letting the C compiler see both is a few
    // hundred macro redefinitions. Assembly still picks up _S.h through
    // CNIOBoringSSL_asm_base.h, under its own __ASSEMBLER__ guard.
    exclude header "CNIOBoringSSL_prefix_symbols_internal_c.h"
    exclude header "CNIOBoringSSL_prefix_symbols_internal_S.h"
    export *
}
EOF

echo "RECORDING BoringSSL revision"
$sed -i -e "s/BoringSSL Commit: [0-9a-f]\+/BoringSSL Commit: ${BORINGSSL_REVISION}/" "$HERE/Package"*.swift
echo "This directory is derived from BoringSSL cloned from https://boringssl.googlesource.com/boringssl at revision ${BORINGSSL_REVISION}" > "$DSTROOT/hash.txt"

echo "UPDATING CMakeLists.txt files using swift-nio@$(git -C "$SWIFT_NIO_CHECKOUT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
update_cmake_lists

echo "CLEANING temporary directory"
rm -rf "${WORKING_DIR}"

echo "CHECKING symbol prefixing"
# No --build-system: the check looks at hidden symbols too, so native and
# swiftbuild reach the same verdict and whatever you normally build with is fine.
"${HERE}/scripts/check-symbol-prefixing.py" --build

