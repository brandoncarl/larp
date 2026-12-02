#!/bin/sh
# Install LARP root-owned at /usr/local/bin/larp.
#
# An agent running as your macOS user can replace any file you can write, so
# LARP refuses to run from a user-writable location. This script copies a larp
# binary into place as root:wheel 0755 (sudo is used only for that copy) and
# then verifies the result without privileges.
#
#   sh install.sh [--dry-run] [path/to/larp]   install (default: ./larp beside
#                                              this script, else target/release/larp)
#   sh install.sh --check [path]               verify an installed binary only
#                                              (default: /usr/local/bin/larp)
#
# --dry-run prints what would run as root and installs nothing. There is no
# option to install anywhere other than /usr/local/bin/larp.
set -eu

# Only system tools: a sudo or codesign planted earlier on PATH would see your
# password or lie about the result.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022

dest_dir=/usr/local/bin
dest=$dest_dir/larp

fail() {
    printf 'install.sh: %s\n' "$*" >&2
    exit 1
}

usage() {
    echo "Usage: sh install.sh [--dry-run] [path/to/larp]" >&2
    echo "       sh install.sh --check [path]" >&2
    exit 2
}

# True if a permission string such as 755 or 1777 has no group or other
# write bit.
not_shared_writable() {
    case $1 in
        *[2367] | *[2367]?) return 1 ;;
    esac
    return 0
}

# Print a problem line for every directory from $1 up to / that is not owned
# by root, is group- or world-writable, or carries an ACL.
ancestor_problems() {
    dir=$(CDPATH='' cd -- "$1" && pwd -P) || {
        echo "  $1 cannot be resolved"
        return
    }
    while :; do
        uid=$(stat -f '%u' "$dir")
        perm=$(stat -f '%Lp' "$dir")
        if [ "$uid" != 0 ] || ! not_shared_writable "$perm"; then
            echo "  $dir is owned by $(stat -f '%Su' "$dir") (uid $uid) with mode $perm"
        fi
        case $(ls -ld "$dir" | cut -c11) in
            +) echo "  $dir has an access control list" ;;
        esac
        [ "$dir" = / ] && break
        dir=$(dirname -- "$dir")
    done
}

# Verify an installed binary without privileges. Prints each check; returns
# non-zero if any fails.
verify_installed() {
    file=$1
    problems=
    if [ -L "$file" ]; then
        problems="${problems}  $file is a symlink
"
    elif [ ! -f "$file" ]; then
        problems="${problems}  $file is not a regular file
"
    else
        owner=$(stat -f '%Su:%Sg' "$file")
        mode=$(stat -f '%Lp' "$file")
        [ "$owner" = root:wheel ] || problems="${problems}  $file is owned by $owner, not root:wheel
"
        [ "$mode" = 755 ] || problems="${problems}  $file has mode $mode, not 755
"
        case $(ls -ld "$file" | cut -c11) in
            +) problems="${problems}  $file has an access control list
" ;;
        esac
        if ! codesign --verify --strict "$file" 2>/dev/null; then
            problems="${problems}  $file fails codesign --verify --strict
"
        elif ! codesign --display --verbose "$file" 2>&1 | grep -q 'flags=0x[0-9a-f]*(.*runtime'; then
            problems="${problems}  $file is not signed with the hardened runtime
"
        fi
    fi
    ancestors=$(ancestor_problems "$(dirname -- "$file")")
    [ -z "$ancestors" ] || problems="${problems}${ancestors}
"
    if [ -n "$problems" ]; then
        echo "FAILED: $file is not a safe LARP install:"
        printf '%s' "$problems"
        return 1
    fi
    echo "Verified $file:"
    echo "  owner root:wheel, mode 755, regular file, no ACL"
    echo "  every directory up to / is root-owned and not group- or world-writable"
    echo "  code signature valid (codesign --verify --strict), hardened runtime"
    echo "  SHA-256 $(shasum -a 256 "$file" | cut -d ' ' -f 1)"
}

dry_run=
case ${1:-} in
    --check)
        [ "$#" -le 2 ] || usage
        verify_installed "${2:-$dest}"
        exit
        ;;
    --dry-run)
        dry_run=1
        shift
        ;;
    -*) usage ;;
esac
[ "$#" -le 1 ] || usage

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
if [ "$#" -eq 1 ]; then
    src=$1
elif [ -f "$script_dir/larp" ]; then
    src=$script_dir/larp
else
    src=$script_dir/../target/release/larp
fi
[ -f "$src" ] || fail "$src does not exist; build with sh scripts/build-release.sh or pass the path to larp"
src=$(CDPATH='' cd -- "$(dirname -- "$src")" && pwd -P)/$(basename -- "$src")
case $(file -b "$src") in
    Mach-O*executable*) ;;
    *) fail "$src is not a Mach-O executable" ;;
esac

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -X "$src" "$stage/larp"
chmod 0755 "$stage/larp"

# Keep a release binary's signature as is. A local build is only
# linker-signed, so sign the staged copy ad hoc with the hardened runtime,
# which is what blocks other processes running as you from reading LARP's
# memory. Never re-sign a binary whose signature is broken.
codesign --verify --strict "$stage/larp" 2>/dev/null \
    || fail "$src has an invalid or altered code signature; rebuild or download it again"
signing_note="kept (ad hoc, hardened runtime)"
if ! codesign --display --verbose "$stage/larp" 2>&1 | grep -q 'flags=0x[0-9a-f]*(.*runtime'; then
    codesign --force --sign - --options runtime --timestamp=none "$stage/larp" 2>/dev/null \
        || fail "could not sign $src with the hardened runtime"
    signing_note="re-signed ad hoc with the hardened runtime (source had none)"
fi
codesign --verify --strict "$stage/larp" 2>/dev/null || fail "signature check failed after signing"

version=$("$stage/larp" --version) || fail "$src --version failed"
sum=$(shasum -a 256 "$stage/larp" | cut -d ' ' -f 1)

# Refuse early when the destination can never verify.
existing=$dest_dir
while [ ! -d "$existing" ]; do existing=$(dirname -- "$existing"); done
problems=$(ancestor_problems "$existing")
[ -z "$problems" ] || fail "$existing is not safe for a root-owned install:
$problems
Fix ownership and permissions first (for example sudo chown root:wheel <dir>; sudo chmod go-w <dir>)."
if [ -L "$dest" ]; then
    replacing="the symlink $dest -> $(readlink "$dest")"
elif [ -d "$dest" ]; then
    fail "$dest is a directory"
elif [ -e "$dest" ]; then
    replacing="the existing $dest (SHA-256 $(shasum -a 256 "$dest" | cut -d ' ' -f 1))"
else
    replacing="nothing (new install)"
fi

echo "Source:      $src"
echo "Version:     $version"
echo "SHA-256:     $sum"
echo "Signature:   $signing_note"
echo "Destination: $dest (root:wheel 0755)"
echo "Replaces:    $replacing"

# Runs as root: copy into a temporary name in the root-owned directory, check
# the copy is exactly the file shown above, then rename it into place. The
# rename replaces a symlink rather than writing through it.
privileged='set -eu
umask 022
src=$1 dir=$2 sum=$3
if [ ! -d "$dir" ]; then
    /bin/mkdir -p -m 0755 "$dir"
    /usr/sbin/chown root:wheel "$dir"
fi
tmp=$dir/.larp.install.$$
/bin/cp -X "$src" "$tmp"
/usr/sbin/chown root:wheel "$tmp"
/bin/chmod 0755 "$tmp"
/bin/chmod -N "$tmp" 2>/dev/null || :
if [ "$(/usr/bin/shasum -a 256 "$tmp" | /usr/bin/cut -d " " -f 1)" != "$sum" ]; then
    /bin/rm -f "$tmp"
    echo "install.sh: the copied file changed after it was checked; nothing installed" >&2
    exit 1
fi
if [ -L "$dir/larp" ]; then
    /bin/rm -f "$dir/larp"
fi
/bin/mv -f "$tmp" "$dir/larp"'

if [ -n "$dry_run" ]; then
    echo
    echo "Dry run: nothing was installed. As root, install.sh would run:"
    echo "  /usr/bin/sudo /bin/sh -c '<script below>' larp-install '$stage/larp' '$dest_dir' '$sum'"
    printf '%s\n' "$privileged" | sed 's/^/    /'
    echo "and then verify $dest without privileges (sh install.sh --check)."
    exit 0
fi

[ -t 0 ] || fail "run install.sh in an interactive terminal"
printf 'Install this binary? Type yes to continue: '
read -r answer
[ "$answer" = yes ] || fail "not installed"

/usr/bin/sudo /bin/sh -c "$privileged" larp-install "$stage/larp" "$dest_dir" "$sum"

echo
verify_installed "$dest" || fail "the installed binary did not verify; do not use it"
installed_sum=$(shasum -a 256 "$dest" | cut -d ' ' -f 1)
[ "$installed_sum" = "$sum" ] || fail "$dest does not match the binary shown above"
echo "Installed $version at $dest. Point MCP clients at $dest and restart larp start."
