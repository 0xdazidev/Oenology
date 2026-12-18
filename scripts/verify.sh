# Sourced by oenology.

mach_dependencies() {
    LC_ALL=C /usr/bin/otool -L "$1" | /usr/bin/tail -n +2 |
        /usr/bin/awk '{print $1}' | /usr/bin/sort -u
}

mach_exports() {
    /usr/bin/nm -gU "$1" | /usr/bin/awk '{print $NF}' | /usr/bin/sort -u
}

pe_exports() {
    "$llvm_readobj" --coff-exports "$1" |
        /usr/bin/awk '/Ordinal:/{ordinal=$2} /Name:/ && NF>1 {if (with_ordinal) print ordinal, $2; else print $2}' \
            with_ordinal="$2" | /usr/bin/sort -u
}

verify_modules() (
    set -e
    temp=$(mktemp -d "${TMPDIR:-/tmp}/oenology-verify.XXXXXXXX")
    trap 'rm -r "$temp"' EXIT

    while IFS=: read -r entry name; do
        candidate="$artifacts/x86_64-unix/$name"
        reference="$app/$wine_lib/wine/x86_64-unix/$name"
        [[ -f $candidate && -f $reference ]] || die "Missing Mach-O module $name"
        [[ $(/usr/bin/lipo -archs "$candidate") == x86_64 ]] || die "$name must be x86_64"
        /usr/bin/codesign --verify --strict "$candidate"
        mach_dependencies "$reference" > "$temp/reference"
        mach_dependencies "$candidate" > "$temp/candidate"
        /usr/bin/diff -u "$temp/reference" "$temp/candidate" ||
            die "Unexpected Mach-O dependency change in $name"
        mach_exports "$reference" > "$temp/reference"
        mach_exports "$candidate" > "$temp/candidate"
        /usr/bin/diff -u "$temp/reference" "$temp/candidate" ||
            die "Unexpected Mach-O export change in $name"
    done <<< "$unix_modules"

    while IFS=: read -r entry name; do
        candidate="$artifacts/x86_64-windows/$name"
        reference="$app/$wine_lib/wine/x86_64-windows/$name"
        [[ -f $candidate ]] || die "Missing Windows module $name"
        "$llvm_readobj" --file-headers --coff-imports "$candidate" > "$temp/headers"
        /usr/bin/grep -Fq 'Machine: IMAGE_FILE_MACHINE_AMD64' "$temp/headers" ||
            die "$name must be AMD64"
        while IFS= read -r dependency; do
            [[ -f $app/$wine_lib/wine/x86_64-windows/$dependency ||
               -f $artifacts/x86_64-windows/$dependency ]] ||
                die "$name imports missing $dependency"
        done < <(/usr/bin/awk '/^  Name: .*\.(dll|exe|sys)$/ {print tolower($2)}' "$temp/headers")
        if [[ ! -f $reference ]]; then
            continue
        elif [[ $name == ntoskrnl.exe || $name == hal.dll || $name == ndis.sys || $name == ntdll.dll ]]; then
            local with_ordinal=0
            if [[ $name == ntdll.dll ]]; then with_ordinal=1; fi
            pe_exports "$reference" "$with_ordinal" > "$temp/reference"
            pe_exports "$candidate" "$with_ordinal" > "$temp/candidate"
            [[ -z $(/usr/bin/comm -23 "$temp/reference" "$temp/candidate") ]] ||
                die "$name has missing exports or changed required ordinals"
        else
            pe_exports "$reference" 1 > "$temp/reference"
            pe_exports "$candidate" 1 > "$temp/candidate"
            /usr/bin/diff -u "$temp/reference" "$temp/candidate" ||
                die "Unexpected Windows export change in $name"
        fi
    done <<< "$pe_modules"
)
