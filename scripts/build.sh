# Sourced by oenology.

build_modules() {
    local bison mingw freetype moltenvk work source jobs entry compiler_prefix
    bison=${BISON:-/opt/homebrew/opt/bison/bin/bison}
    compiler_prefix=${MINGW_PREFIX:-/opt/homebrew/bin/x86_64-w64-mingw32-}
    freetype=${FREETYPE_ROOT:-/usr/local/opt/freetype}
    moltenvk="$app/$wine_lib/x86_64/libMoltenVK.dylib"
    [[ -x $bison ]] || die "Install Homebrew bison or set BISON"
    for mingw in gcc g++ strip; do
        [[ -x $compiler_prefix$mingw ]] || die "Install Homebrew mingw-w64 or set MINGW_PREFIX"
    done
    [[ -f $freetype/include/freetype2/ft2build.h && -f $freetype/lib/libfreetype.6.dylib ]] &&
        /usr/bin/lipo -verify_arch x86_64 "$freetype/lib/libfreetype.6.dylib" ||
        die "Install x86_64 FreeType or set FREETYPE_ROOT to its prefix"
    [[ -f $moltenvk && $(hash_file "$moltenvk") == "$(manifest moltenvk_sha256)" ]] ||
        die "The target app's bundled MoltenVK does not match the supported build"
    /usr/bin/arch -x86_64 /usr/bin/true || die "Rosetta 2 is required"
    /usr/bin/xcrun --find clang >/dev/null || die "Install the Xcode Command Line Tools"

    mkdir -p "$root/build"
    work=$(mktemp -d "$root/build/run.XXXXXXXX")
    source="$root/wine"
    artifacts="$work/modules"
    [[ $work != *[[:space:]]* && $freetype != *[[:space:]]* ]] ||
        die "Wine build and FreeType paths must not contain whitespace"
    mkdir -p "$work/unix" "$work/pe" "$work/link" \
        "$artifacts/x86_64-unix" "$artifacts/x86_64-windows"
    ln -s "$moltenvk" "$work/link/libMoltenVK.dylib"
    jobs=${JOBS:-$(/usr/sbin/sysctl -n hw.logicalcpu)}
    [[ $jobs =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"
    local -a unix_goals=() pe_goals=()
    while IFS=: read -r entry name; do
        unix_goals+=("dlls/$entry")
    done <<< "$unix_modules"
    while IFS=: read -r entry name; do
        pe_goals+=("dlls/${entry%%/*}/all")
    done <<< "$pe_modules"

    printf 'Building Wine modules. Logs: %s\n' "$work"
    if ! (
        cd "$work/unix"
        export MACOSX_DEPLOYMENT_TARGET=14.0 ac_cv_func_pipe2=no
        export BISON="$bison"
        export FREETYPE_CFLAGS="-I$freetype/include/freetype2"
        export FREETYPE_LIBS="-L$freetype/lib -lfreetype"
        /usr/bin/arch -x86_64 /bin/sh "$source/configure" \
            --enable-archs=x86_64 --disable-tests --without-x --without-gnutls \
            --without-sdl --without-krb5 --without-gstreamer --without-gphoto \
            --without-sane --without-pcap --without-usb --without-cups \
            'CC=clang -arch x86_64 -std=gnu23 -mmacosx-version-min=14.0' \
            "CFLAGS=-g -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -ffile-prefix-map=$root=." \
            'CXX=clang++ -arch x86_64 -mmacosx-version-min=14.0' \
            "LDFLAGS=-mmacosx-version-min=14.0 -L$work/link -Wl,-rpath,@loader_path/../../../lib/x86_64" &&
        /usr/bin/make -j"$jobs" "${unix_goals[@]}"
    ) >"$work/unix.log" 2>&1; then
        tail -30 "$work/unix.log" >&2
        die "Mach-O build failed. See $work/unix.log"
    fi
    if ! (
        cd "$work/pe"
        export BISON="$bison" FLEX=/usr/bin/flex SOURCE_DATE_EPOCH=1785417763
        export CC=/usr/bin/clang CXX=/usr/bin/clang++
        export CROSSCFLAGS="-g -O2 -ffile-prefix-map=$root=."
        export x86_64_CC="${compiler_prefix}gcc" x86_64_CXX="${compiler_prefix}g++"
        /usr/bin/arch -arm64 /bin/sh "$source/configure" \
            --enable-archs=x86_64 --disable-build-id --disable-tests --without-x &&
        /usr/bin/arch -arm64 /usr/bin/make -j"$jobs" "${pe_goals[@]}"
    ) >"$work/pe.log" 2>&1; then
        tail -30 "$work/pe.log" >&2
        die "PE build failed. See $work/pe.log"
    fi

    while IFS=: read -r entry name; do
        /usr/bin/install -m 755 "$work/unix/dlls/$entry" "$artifacts/x86_64-unix/$name"
        /usr/bin/strip -S -x "$artifacts/x86_64-unix/$name"
        /usr/bin/codesign --force --sign - --timestamp=none "$artifacts/x86_64-unix/$name"
    done <<< "$unix_modules"
    while IFS=: read -r entry name; do
        /usr/bin/install -m 644 "$work/pe/dlls/$entry" "$artifacts/x86_64-windows/$name"
        "${compiler_prefix}strip" --strip-all "$artifacts/x86_64-windows/$name"
    done <<< "$pe_modules"
}
