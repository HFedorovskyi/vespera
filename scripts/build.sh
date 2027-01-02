#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=${1:-1.1.0}
UNAME_S=$(uname -s)
if [ "$UNAME_S" = "Darwin" ]; then
    if uname -m | grep -q '^iP'; then
        IOS_CLANG=${IOS_CLANG:-clang}
        IOS_LDID=${IOS_LDID:-ldid}
        IOS_SDK=${IOS_SDK:-/var/jb/usr/share/SDKs/iPhoneOS.sdk}
        HOST_CC=${HOST_CC:-clang}
        HOST_SYSROOT_FLAG="-isysroot $IOS_SDK"
    else
        IOS_CLANG=${IOS_CLANG:-$(xcrun --sdk iphoneos --find clang)}
        IOS_LDID=${IOS_LDID:-$(command -v ldid || echo /opt/theos/toolchain/darwin/iphone/bin/ldid)}
        IOS_SDK=${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}
        HOST_CC=${HOST_CC:-cc}
        HOST_SYSROOT_FLAG=""
    fi
else
    IOS_CLANG=${IOS_CLANG:-/opt/theos/toolchain/linux/iphone/bin/clang}
    IOS_LDID=${IOS_LDID:-/opt/theos/toolchain/linux/iphone/bin/ldid}
    IOS_SDK=${IOS_SDK:-/opt/theos/sdks/iPhoneOS16.5.sdk}
    HOST_CC=${HOST_CC:-cc}
    HOST_SYSROOT_FLAG=""
fi

run_test() {
    mkdir -p build
    # shellcheck disable=SC2086
    "$HOST_CC" -std=c99 -O2 -Wall -Wextra -Werror $HOST_SYSROOT_FLAG \
        -Isrc -o build/test_vespera \
        tests/test_vespera.c src/sn_asn1.c
    ./build/test_vespera
}

build_dylib() {
    mkdir -p build
    "$IOS_CLANG" \
        -arch arm64 -miphoneos-version-min=15.0 -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc \
        -Isrc -dynamiclib \
        -framework Foundation -framework UIKit -framework StoreKit -framework Security \
        -o build/Vespera.dylib \
        src/sn_asn1.c src/sn_rebind.c src/sn_config.m src/sn_receipt.m src/sn_sk1.m src/sn_sk2.m src/sn_main.m
    "$IOS_LDID" -S build/Vespera.dylib
    ls -lh build/Vespera.dylib
}

build_jailed() {
    mkdir -p build
    "$IOS_CLANG" \
        -arch arm64 -miphoneos-version-min=15.0 -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc -DVSP_JAILED \
        -Isrc -dynamiclib \
        -install_name @rpath/VesperaJailed.dylib \
        -framework Foundation -framework UIKit -framework StoreKit -framework Security \
        -o build/VesperaJailed.dylib \
        src/sn_asn1.c src/sn_rebind.c src/sn_config.m src/sn_receipt.m src/sn_sk1.m src/sn_sk2.m src/sn_main.m
    "$IOS_LDID" -S build/VesperaJailed.dylib
    ls -lh build/VesperaJailed.dylib
}

build_prefs() {
    mkdir -p build/VesperaPrefs.bundle
    "$IOS_CLANG" \
        -arch arm64 -arch arm64e -miphoneos-version-min=15.0 -isysroot "$IOS_SDK" \
        -O2 -Wall -Wextra -Werror -fobjc-arc \
        -bundle -framework Foundation -framework UIKit -lobjc \
        -o build/VesperaPrefs.bundle/VesperaPrefs \
        prefs/VesperaPrefs.m
    "$IOS_LDID" -S build/VesperaPrefs.bundle/VesperaPrefs
    cp prefs/Info.plist build/VesperaPrefs.bundle/Info.plist
    cp prefs/Resources/icon*.png build/VesperaPrefs.bundle/
    ls -lh build/VesperaPrefs.bundle/VesperaPrefs
}

build_deb() {
    mkdir -p dist
    STAGE=$(mktemp -d "${TMPDIR:-/tmp}/vespera-deb.XXXXXX")
    chmod 755 "$STAGE"
    trap 'rm -rf "$STAGE"' EXIT

    mkdir -p "$STAGE/DEBIAN" \
             "$STAGE/var/jb/usr/lib/TweakInject" \
             "$STAGE/var/jb/Library/PreferenceBundles/VesperaPrefs.bundle" \
             "$STAGE/var/jb/Library/PreferenceLoader/Preferences" \
             "$STAGE/var/jb/usr/share/doc/me.fedorovskyi.vespera"

    sed "s/@VERSION@/$VERSION/g" packaging/DEBIAN/control.in > "$STAGE/DEBIAN/control"
    chmod 644 "$STAGE/DEBIAN/control"
    if [ -f packaging/DEBIAN/postinst ]; then
        cp packaging/DEBIAN/postinst "$STAGE/DEBIAN/postinst"
        chmod 755 "$STAGE/DEBIAN/postinst"
    fi

    cp build/Vespera.dylib "$STAGE/var/jb/usr/lib/TweakInject/Vespera.dylib"
    cp Vespera.plist "$STAGE/var/jb/usr/lib/TweakInject/Vespera.plist"
    chmod 755 "$STAGE/var/jb/usr/lib/TweakInject/Vespera.dylib"
    chmod 644 "$STAGE/var/jb/usr/lib/TweakInject/Vespera.plist"

    cp -R build/VesperaPrefs.bundle/* "$STAGE/var/jb/Library/PreferenceBundles/VesperaPrefs.bundle/"
    chmod 755 "$STAGE/var/jb/Library/PreferenceBundles/VesperaPrefs.bundle/VesperaPrefs"
    chmod 644 "$STAGE/var/jb/Library/PreferenceBundles/VesperaPrefs.bundle/Info.plist" \
              "$STAGE/var/jb/Library/PreferenceBundles/VesperaPrefs.bundle/"icon*.png
    cp prefs/VesperaPrefs.plist "$STAGE/var/jb/Library/PreferenceLoader/Preferences/VesperaPrefs.plist"
    chmod 644 "$STAGE/var/jb/Library/PreferenceLoader/Preferences/VesperaPrefs.plist"
    if [ -f LICENSE ]; then
        cp LICENSE "$STAGE/var/jb/usr/share/doc/me.fedorovskyi.vespera/copyright"
        chmod 644 "$STAGE/var/jb/usr/share/doc/me.fedorovskyi.vespera/copyright"
    fi

    OUT="dist/me.fedorovskyi.vespera_${VERSION}_iphoneos-arm64.deb"
    dpkg-deb -Zxz -b "$STAGE" "$OUT"
    ls -lh "$OUT"
}

CMD=${2:-all}
case "$CMD" in
    test) run_test ;;
    dylib) build_dylib ;;
    jailed) build_jailed ;;
    prefs) build_prefs ;;
    deb) run_test; build_dylib; build_prefs; build_deb ;;
    all) run_test; build_dylib; build_prefs ;;
    *) echo "Usage: $0 [version] [test|dylib|jailed|prefs|deb|all]" >&2; exit 1 ;;
esac
