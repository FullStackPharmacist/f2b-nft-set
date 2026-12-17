#!/bin/sh
# Live integration checks. Requires root and EXISTING Fail2ban IPv4+IPv6 sets.
#
# Results are checked through the kernel's own replies, without running nft,
# which can take seconds per call when large sets are loaded. Set VERIFY_NFT=1
# to also confirm the added addresses with one independent nft lookup.
set -eu
if [ "$#" -ne 2 ]; then
    echo "Usage: [VERIFY_NFT=1] $0 path/to/f2b-nft-set JAIL" >&2
    exit 1
fi
BIN=$1
JAIL=$2
V4_SET="addr-set-$JAIL"
V6_SET="addr6-set-$JAIL"
V4=192.0.2.241
V6=2001:db8::241
V4_ADDED=
V6_ADDED=

if [ "$(id -u)" -ne 0 ]; then
    echo "Run with sudo/root" >&2
    exit 1
fi

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# Only remove addresses this test added, never a pre-existing ban.
cleanup() {
    [ -z "$V4_ADDED" ] || "$BIN" delete "$V4_SET" "$V4" >/dev/null 2>&1 || true
    [ -z "$V6_ADDED" ] || "$BIN" delete "$V6_SET" "$V6" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# expect_error MESSAGE COMMAND...: must fail, and for the expected reason.
expect_error() {
    expected=$1
    shift
    if output=$("$@" 2>&1); then
        fail "unexpectedly succeeded: $*"
    fi
    case $output in
        *": $expected") ;;
        *) fail "expected '$expected' from: $*; got: $output" ;;
    esac
}

EXISTS="File exists"
MISSING="No such file or directory"

# These fail if the set is missing or already contains the test address.
"$BIN" add "$V4_SET" "$V4" || fail "cannot add $V4 to $V4_SET"
V4_ADDED=1
"$BIN" add "$V6_SET" "$V6" || fail "cannot add $V6 to $V6_SET"
V6_ADDED=1

# A duplicate add is rejected only if the address is really in the set.
expect_error "$EXISTS" "$BIN" add "$V4_SET" "$V4"
expect_error "$EXISTS" "$BIN" add "$V6_SET" "$V6"

if [ "${VERIFY_NFT:-0}" = 1 ]; then
    echo "Verifying with nft (may be slow with large sets)..."
    # One invocation for both lookups, so nft loads its cache only once.
    nft "get element inet f2b-table $V4_SET { $V4 }; get element inet f2b-table $V6_SET { $V6 }" \
        >/dev/null || fail "nft does not see the added addresses"
fi

"$BIN" delete "$V4_SET" "$V4" || fail "cannot delete $V4"
V4_ADDED=
"$BIN" delete "$V6_SET" "$V6" || fail "cannot delete $V6"
V6_ADDED=

# A repeated delete is rejected only if the address is really gone.
expect_error "$MISSING" "$BIN" delete "$V4_SET" "$V4"
expect_error "$MISSING" "$BIN" delete "$V6_SET" "$V6"

expect_error "$MISSING" "$BIN" add addr-set-no-such-jail "$V4"

echo "PASS: live IPv4 + IPv6 add/delete, duplicates, missing entries and missing set"
