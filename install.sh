#!/usr/bin/env bash
# Builds and installs netdns in Termux, then asks how you want it set up.
#   install.sh              install, update or change settings
#   install.sh --uninstall  remove it
# Everything is in main() so a partly downloaded script does nothing.
main() {
    set -u
    local url=${NETDNS_URL:-https://raw.githubusercontent.com/sickl8/netdns/main}
    local conf=${XDG_CONFIG_HOME:-$HOME/.config}/netdns.conf rc=$HOME/.bashrc
    local begin='# >>> netdns >>>' end='# <<< netdns <<<' tmp=

    say() { printf '%s\n' "$*"; }
    fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
    # Answers come from the terminal, since stdin is the script itself under "curl | bash"
    ask() { printf '%s' "$1" >&3; IFS= read -r REPLY <&3 || { echo; fail "no answer, stopping"; }; }
    yes_no() {                       # question, default (y or n)
        local h='[Y/n]'; [ "$2" = n ] && h='[y/N]'
        while :; do
            ask "$1 $h "
            case ${REPLY:-$2} in [Yy]|[Yy]es) return 0;; [Nn]|[Nn]o) return 1;; esac
        done
    }
    backup() { local b; b=$1.bak-$(date +%Y%m%d-%H%M%S); cp -p "$1" "$b" || fail "couldn't back up $1"; say "Backed up $1 to $b"; }
    has_block() { [ -f "$rc" ] && grep -qxF "$begin" "$rc" && grep -qxF "$end" "$rc"; }
    # Write .bashrc from stdin + the old file without our block. Checked before it's used.
    write_rc() {
        { cat; [ ! -f "$rc" ] || awk -v b="$begin" -v e="$end" '$0==b{s=1} !s{print} $0==e{s=0}' "$rc"; } >"$tmp/bashrc" ||
            fail "couldn't prepare the new .bashrc"
        bash -n "$tmp/bashrc" || fail "the new .bashrc has a syntax error; yours was not changed"
        [ ! -f "$rc" ] || backup "$rc"
        cat "$tmp/bashrc" >"$rc" || fail "couldn't write $rc"
    }

    case ${1:-} in
        ''|--uninstall) ;;
        -h|--help) say "usage: install.sh [--uninstall]"; exit 0;;
        *) fail "unknown option: $1";;
    esac
    [ -n "${PREFIX:-}" ] && [ "$(uname -o)" = Android ] || fail "this only works in Termux on Android"
    { exec 3<>/dev/tty; } 2>/dev/null || fail "run this in a terminal, it needs to ask you questions"
    local bin=$PREFIX/bin/netdns
    tmp=$(mktemp -d) || fail "couldn't make a temporary folder"
    trap "rm -rf '$tmp'" EXIT

    if [ "${1:-}" = --uninstall ]; then
        yes_no "Remove netdns?" n || exit 0
        if has_block; then write_rc </dev/null; say "Removed netdns from $rc"; fi
        rm -f "$bin"
        if [ -f "$conf" ] && yes_no "Delete your settings in $conf too?" n; then rm -f "$conf"; fi
        say "Done. Sessions that are already open keep using it until you close them."
        exit 0
    fi

    # ---- build ----
    [ "$(uname -m)" = aarch64 ] || fail "netdns only supports 64-bit ARM (aarch64), this is $(uname -m)"
    local here src
    here=$(cd "$(dirname "${BASH_SOURCE[0]:-/nonexistent/x}")" 2>/dev/null && pwd)
    if [ -n "$here" ] && [ -f "${BASH_SOURCE[0]:-}" ] && [ -f "$here/netdns.c" ]; then
        src=$here/netdns.c; say "Building from $src"
    else
        src=
    fi
    # Everything else used here comes with Termux
    local t need=
    command -v clang >/dev/null || need="$need clang"
    [ -n "$src" ] || command -v curl >/dev/null || need="$need curl"
    if [ -n "$need" ]; then
        yes_no "Missing tools needed to build netdns:$need. Install now?" y || fail "can't continue without:$need"
        pkg install -y $need </dev/null || fail "couldn't install:$need"
        for t in $need; do command -v "$t" >/dev/null || fail "$t still isn't available"; done
    fi
    if [ -z "$src" ]; then
        src=$tmp/netdns.c; say "Downloading netdns..."
        curl -fsSL "$url/netdns.c" -o "$src" || fail "download failed"
    fi
    mkdir -p "$PREFIX/bin"
    clang -O2 -o "$tmp/netdns" "$src" || fail "build failed"
    if grep -q '^TracerPid:[[:space:]]*0$' /proc/self/status; then
        "$tmp/netdns" -d localhost true || fail "netdns was built but doesn't run on this phone"
    else
        say "(Skipping the test run: this shell is already inside netdns or proot.)"
    fi
    # Copy then rename, so a running netdns isn't disturbed
    cp "$tmp/netdns" "$bin.new" && chmod 755 "$bin.new" && mv -f "$bin.new" "$bin" || fail "couldn't install to $bin"
    say "Installed $bin"

    # ---- which DNS servers ----
    echo
    say "Which DNS lookups should go through Android's DNS?"
    say "  1) All of them, whichever server a program asks (recommended)"
    say "  2) Only localhost, for Linux programs that find no resolv.conf"
    say "  3) Localhost and Google (8.8.8.8, 8.8.4.4 and IPv6)"
    say "  4) Let me type the addresses"
    local def=1 list=
    if [ -f "$conf" ]; then
        def=5; say "  5) Keep my current settings:"; sed 's/^/       /' "$conf"
    fi
    while :; do
        ask "Choose [$def]: "
        case ${REPLY:-$def} in
            1) list='*';;
            2) list=localhost;;
            3) list='localhost 8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844';;
            4)  say "Separate them with spaces. Use * as a wildcard, and include localhost if you want it."
                ask "Addresses: "; list=$REPLY
                [ -n "${list//[ ,]/}" ] || continue
                # Bad addresses are rejected before anything is run
                "$bin" -d "$list" -h >/dev/null || continue;;
            5) [ "$def" = 5 ] || continue; list=;;
            *) continue;;
        esac
        break
    done
    if [ -n "$list" ]; then
        mkdir -p "$(dirname "$conf")"
        [ ! -f "$conf" ] || backup "$conf"
        { say "# DNS servers netdns answers for. See https://github.com/sickl8/netdns"
          printf '%s\n' "$list" | tr -s ' ,' '\n\n'; } >"$conf" || fail "couldn't write $conf"
        say "Saved to $conf"
    fi

    # ---- every shell ----
    echo
    say "netdns can start automatically, so everything you run in new sessions uses it."
    say "Inside it, proot and strace don't work. Type 'exit 99' to get a normal shell."
    if yes_no "Use netdns in every new bash session?" y; then
        write_rc <<EOF
$begin
# Run interactive shells inside netdns. "exit 99" drops to a normal shell.
if [[ \$- == *i* && -z \${NETDNS:-} ]] && command -v netdns >/dev/null; then
    NETDNS=1 netdns bash
    rc=\$?
    # 99: you asked for a normal shell. 125: netdns couldn't start.
    [[ \$rc == 99 || \$rc == 125 ]] || exit \$rc
    unset rc
fi
$end
EOF
        say "Added to $rc"
        case $(readlink "$HOME/.termux/shell" 2>/dev/null) in
            ''|*/bash) ;;
            *) say "Note: your Termux shell isn't bash, so this only applies when you start bash.";;
        esac
        echo; say "Done. Open a new Termux session to start using it."
    else
        if has_block; then write_rc </dev/null; say "Removed the automatic start from $rc"; fi
        echo; say "Done. Use it with: netdns COMMAND"
    fi
    say "Run this script again to change settings, or with --uninstall to remove it."
}
main "$@"
exit
