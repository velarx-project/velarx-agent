# SPDX-License-Identifier: Apache-2.0
# What the end to end tests share.  A failure in a test is `exit 1` (check,
# check_match, e2e_die): errexit is off.
#
# VELARX_BINDIR has velarx, velarx-dir and velarx-monitor, AGENT_BINDIR has velarx-agent
# and velarx-agent-relay.  The tests run copies of them, in one directory.

E2E_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# e2e_setup_file: a work directory of the file, with a home, a store and a
# configuration of velarx of its own.
e2e_setup_file () {
    set +e
    export E2E_DIR WORKDIR REAL_RUNTIME_DIR BIN
    WORKDIR=$(mktemp -d "${E2E_TMPDIR:-/var/tmp}/velarx-agent-e2e.XXXXXX")
    # (a broker of its own, also when another run of the tests is at work: only the
    # user manager is shared)
    REAL_RUNTIME_DIR=$(mktemp -d "${XDG_RUNTIME_DIR:-/nowhere}/va.XXXXXX" 2> /dev/null)
    [ -z "$REAL_RUNTIME_DIR" ] || ln -s "$XDG_RUNTIME_DIR"/{systemd,bus} "$REAL_RUNTIME_DIR/"
    BIN=$WORKDIR/bin
    export HOME=$WORKDIR/home XDG_RUNTIME_DIR=$WORKDIR/run
    export XDG_CONFIG_HOME=$HOME/.config XDG_DATA_HOME=$HOME/data
    mkdir -p "$BIN" "$XDG_CONFIG_HOME/velarx" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR"
    cp "${VELARX_BINDIR:-/usr/bin}"/velarx{,-dir,-monitor} "$BIN/" || e2e_die "no velarx (VELARX_BINDIR)"
    cp "${AGENT_BINDIR:-$E2E_DIR/../../target/release}"/velarx-agent{,-relay} "$BIN/" || e2e_die "no velarx-agent (make build)"
    cat > "$XDG_CONFIG_HOME/velarx/config.toml" <<TOML
[userns]
uid_ranges = ["655360-720895"]
gid_ranges = ["655360-720895"]
allocation_size = 65536
[containers]
log_driver = "k8s-file"
TOML
}

# sc ARGUMENTS...: velarx, with the store of the file
sc () { "$BIN/velarx" --root "$XDG_DATA_HOME/velarx" --runroot "$WORKDIR/run/velarx" "$@"; }

# e2e_make_image: $IMG, with the programs $BINARIES of this machine
e2e_make_image () {
    local b p l root=$WORKDIR/rootfs
    mkdir -p "$root"/{bin,lib64,usr/lib64,etc,proc,sys,dev,tmp,run}
    for b in $BINARIES; do
        p=$(type -P "$b") || continue
        cp "$p" "$root/bin/$b"
        ldd "$p" | grep -o '/[^ ]*' | while read -r l; do
            mkdir -p "$root$(dirname "$l")"
            cp -L "$l" "$root$l" 2> /dev/null
        done
    done
    tar -C "$root" -cf "$WORKDIR/rootfs.tar" .
    export IMG=localhost/e2e-base:1
    sc image import "$WORKDIR/rootfs.tar" "$IMG" > /dev/null || e2e_die "no image"
}

e2e_teardown_file () {
    set +e
    [ -n "${WORKDIR:-}" ] || return 0
    sc container rm -a -f -t 0 > /dev/null 2>&1
    # (files of the users of the containers)
    sc unshare rm -rf "$XDG_DATA_HOME/velarx" > /dev/null 2>&1
    pkill -f -- "--pause $WORKDIR/run/"
    chmod -R u+rwX "$WORKDIR" 2> /dev/null
    rm -rf "$WORKDIR" ${REAL_RUNTIME_DIR:+"$REAL_RUNTIME_DIR"}
}

check () {
    [ "$2" = "$3" ] || { echo "FAIL $1: expected '$2', got '$3'" >&2; exit 1; }
}

check_match () {
    printf '%s\n' "$3" | grep -Eq -- "$2" || { echo "FAIL $1: '$3' does not match '$2'" >&2; exit 1; }
}

e2e_die () { echo "FAIL: $*" >&2; exit 1; }
