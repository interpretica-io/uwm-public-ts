#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Build set of uwm-ts (decision D-11). Infrastructure, not test logic: it
# runs once on the host of the IUT agent before the suite, and the
# deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <uwm-src> <uwm-fixed-src> <i1905-src> <i1905-fixed-src> <out>
#
#   <uwm-src>          rdkcentral/unified-wifi-mesh develop (b2a3420), with
#                      OneWifi, rdk-wifi-hal, rdk-wifi-libhostap and
#                      halinterface next to it, as build.yml checks them out
#   <uwm-fixed-src>    the same tree with branch aob/wsc-m1-sap-bounds
#   <i1905-src>        rdkcentral/ieee1905-rs develop (ad3a2a7)
#   <i1905-fixed-src>  the same with branch aob/sap-sdu-atomic
#   <out>              the build set, UWM_TS_BUILD of the run
#
# The controller is built in the image UWM_TS_IMAGE (default aob-uwm:24.04,
# Ubuntu 24.04 with the packages of .github/workflows/build.yml), with
# WITH_SAP=1 as the RDK-B recipe selects. The upstream makefile adds ASan;
# the plain build is the same makefile without the sanitizer flags.
set -e
command -v sqlite3 >/dev/null || { echo "sqlite3 is needed for the seed DB"; exit 2; }
[ $# -eq 5 ] || { sed -n '6,20p' "$0"; exit 2; }
UWM=$(realpath "$1"); UWMF=$(realpath "$2"); I1905=$(realpath "$3")
I1905F=$(realpath "$4"); OUT=$(realpath -m "$5")
IMAGE=${UWM_TS_IMAGE:-aob-uwm:24.04}
mkdir -p "$OUT/bin" "$OUT/rootfs/nvram" "$OUT/rootfs/db"

build_ctrl() {    # <tree-root> <asan|plain> <dest>
    local root=$1 san=$2 dest=$3 strip=""
    [ "$san" = plain ] && strip='sed -i "s/-fsanitize=[a-z]*//g" build/*/makefile &&'
    docker run --rm -v "$root:/p" "$IMAGE" bash -c "
        cd /p/unified-wifi-mesh && $strip
        cd build/libalsap && make -j8 all &&
        cd ../ctrl && make WITH_SAP=1 clean && make WITH_SAP=1 -j8 all"
    cp "$root/unified-wifi-mesh/install/bin/onewifi_em_ctrl" "$dest"
}

build_ctrl "$UWM"  asan  "$OUT/bin/onewifi_em_ctrl.vuln.asan"
build_ctrl "$UWM"  plain "$OUT/bin/onewifi_em_ctrl.vuln"
build_ctrl "$UWMF" asan  "$OUT/bin/onewifi_em_ctrl.fixed.asan"
build_ctrl "$UWMF" plain "$OUT/bin/onewifi_em_ctrl.fixed"
# the JSON files the controller reads from its working directory
cp "$UWM"/unified-wifi-mesh/install/bin/*.json "$OUT/bin/"

for v in vuln:"$I1905" fixed:"$I1905F"; do
    (cd "${v#*:}" && cargo build --release --bin ieee1905)
    cp "${v#*:}/target/release/ieee1905" "$OUT/bin/ieee1905.${v%%:*}"
done

# /nvram of the controller: the test certificate and Reset.json
cp "$UWM"/unified-wifi-mesh/install/config/test_cert.* "$OUT/rootfs/nvram/"
cp "$UWM"/unified-wifi-mesh/install/bin/Reset.json "$OUT/rootfs/nvram/"
# a DB with the lab network only (harness/db-seed.sql), no devices
rm -f "$OUT/rootfs/db/unified_wifi_mesh.db"
sqlite3 "$OUT/rootfs/db/unified_wifi_mesh.db" < "$(dirname "$0")/db-seed.sql"

chmod -R go-w "$OUT"
chmod 755 "$OUT"/bin/onewifi_em_ctrl.* "$OUT"/bin/ieee1905.*
ls -l "$OUT/bin" "$OUT/rootfs"/*
