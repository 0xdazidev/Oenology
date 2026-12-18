# Sourced by oenology.

prepare_destination() {
    backup="${app%.app}.oenology-backup.app"
    if [[ $in_place == 1 ]]; then
        [[ -z $output ]] || die "Use --output or --in-place"
        [[ ! -e $backup && ! -L $backup ]] || die "Restore the existing backup before reinstalling"
        output=$app
        return
    fi
    output=${output:-"${app%.app} Oenology.app"}
    [[ $output == *.app ]] || die "Output must end in .app"
    [[ -d $(dirname "$output") ]] || die "Output parent directory does not exist"
    output="$(cd "$(dirname "$output")" && pwd -P)/$(basename "$output")"
    [[ $output != "$app/"* && ! -e $output && ! -L $output ]] ||
        die "Choose a new output path outside the source app"
}

check_closed() {
    local files errors status
    files="$stage_dir/open-files"
    errors="$stage_dir/lsof-errors"
    status=0
    /usr/sbin/lsof -nP -w -F n +D "$1/Contents" >"$files" 2>"$errors" || status=$?
    [[ ! -s $errors && $status -le 1 ]] || die "Could not check running processes for $1"
    [[ ! -s $files ]] || die "Quit CrossOver and its Wine processes before replacing $1"
}

copy_modules() {
    local mode=$1 directory=$2 rows=$3 target_app=$4 entry name installed target_dir
    target_dir="$target_app/$wine_lib/wine/$directory"
    [[ -d $target_dir && ! -L $target_dir ]] || die "Unexpected module directory $target_dir"
    while IFS=: read -r entry name; do
        installed="$target_dir/$name"
        [[ ! -L $installed && ( ! -e $installed || -f $installed ) ]] ||
            die "Unexpected module path $installed"
        /usr/bin/install -m "$mode" "$artifacts/$directory/$name" "$installed"
        [[ $(hash_file "$installed") == "$(hash_file "$artifacts/$directory/$name")" ]] ||
            die "Module verification failed for $name"
    done <<< "$rows"
}

install_app() (
    set -e
    stage_dir=$(mktemp -d "$(dirname "$output")/.oenology-install.XXXXXXXX")
    staged="$stage_dir/$(basename "$output")"
    lock="$output.oenology-lock"
    locked=0
    cleanup_install() {
        if [[ $locked == 1 && $in_place == 1 && ! -e $app && -d $backup ]]; then
            /bin/mv "$backup" "$app" || printf 'Restore original app from %s\n' "$backup" >&2
        fi
        if [[ $locked == 1 ]]; then /bin/rmdir "$lock"; fi
        /bin/rm -r "$stage_dir"
    }
    trap cleanup_install EXIT
    trap 'exit 1' HUP INT TERM

    /usr/bin/ditto --norsrc --noextattr --noqtn "$app" "$staged"
    if /usr/bin/xattr -p com.apple.FinderInfo "$staged" >/dev/null 2>&1; then
        /usr/bin/xattr -d com.apple.FinderInfo "$staged"
    fi
    copy_modules 755 x86_64-unix "$unix_modules" "$staged"
    copy_modules 644 x86_64-windows "$pe_modules" "$staged"
    # wineboot compares this timestamp with each prefix's .update-timestamp.
    if [[ -f $staged/Contents/SharedSupport/CrossOver/share/wine/wine.inf ]]; then
        /usr/bin/touch "$staged/Contents/SharedSupport/CrossOver/share/wine/wine.inf"
    fi
    /usr/bin/codesign --force --sign - --timestamp=none --preserve-metadata=entitlements "$staged"
    /usr/bin/codesign --verify --deep --strict "$staged" ||
        die "The staged app did not verify. Choose a local output outside cloud-synced folders"
    /bin/mkdir "$lock" || die "Another operation holds $lock"
    locked=1

    if [[ $in_place == 1 ]]; then
        check_closed "$app"
        [[ ! -e $backup && ! -L $backup ]] || die "Backup path already exists"
        /bin/mv "$app" "$backup"
    fi
    [[ ! -e $output && ! -L $output ]] || die "Output path already exists"
    /bin/mv "$staged" "$output"
    printf 'Installed: %s\n' "$output"
    if [[ $in_place == 1 ]]; then
        printf 'Saved original: %s\n' "$backup"
    fi
)

restore_app() (
    set -e
    backup="${app%.app}.oenology-backup.app"
    [[ -d $backup && ! -L $backup ]] || die "Backup not found at $backup"
    check_app "$backup"
    /usr/bin/codesign --verify --deep --strict "$backup"
    stage_dir=$(mktemp -d "$(dirname "$app")/.oenology-restore.XXXXXXXX")
    old="$stage_dir/$(basename "$app")"
    lock="$app.oenology-lock"
    locked=0
    cleanup_restore() {
        if [[ ! -e $app && -d $old ]]; then
            if ! /bin/mv "$old" "$app"; then
                /bin/rmdir "$lock"
                printf 'Previous app is at %s\n' "$old" >&2
                return
            fi
        fi
        if [[ $locked == 1 ]]; then /bin/rmdir "$lock"; fi
        /bin/rm -r "$stage_dir"
    }
    trap cleanup_restore EXIT
    trap 'exit 1' HUP INT TERM

    /bin/mkdir "$lock" || die "Another operation holds $lock"
    locked=1
    [[ -d $backup ]] || die "The backup was already restored"
    if [[ -e $app ]]; then
        check_closed "$app"
        /bin/mv "$app" "$old"
    fi
    /bin/mv "$backup" "$app"
    printf 'Restored: %s\n' "$app"
)
