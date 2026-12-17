#!/bin/sh
# Runs the live checks, plus the interval-set refusal, on temporary sets inside
# a private network namespace. The host's firewall is never touched, and the
# namespace disappears when the test ends.
set -eu
BIN=${1:-./f2b-nft-set}

if [ "${F2B_TEST_NETNS:-}" != inside ]; then
    for tool in unshare nft readlink; do
        command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
    done
    F2B_TEST_HOST_NETNS=$(readlink /proc/self/ns/net)
    F2B_TEST_NETNS=inside
    export F2B_TEST_NETNS F2B_TEST_HOST_NETNS
    if [ "$(id -u)" -eq 0 ]; then
        exec unshare --net sh "$0" "$BIN"
    fi
    exec unshare --user --map-root-user --net sh "$0" "$BIN"
fi

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# Refuse to continue unless this really is a different network namespace.
current=$(readlink /proc/self/ns/net)
if [ -z "$current" ] || [ -z "${F2B_TEST_HOST_NETNS:-}" ] ||
   [ "$current" = "$F2B_TEST_HOST_NETNS" ]; then
    fail "not in a private network namespace"
fi

nft -f - <<'EOF'
table inet f2b-table {
    set addr-set-plain { type ipv4_addr; }
    set addr6-set-plain { type ipv6_addr; }
    set addr-set-timeout { type ipv4_addr; flags timeout; }
    set addr-set-range { type ipv4_addr; flags interval; elements = { 198.51.100.0/24 }; }
    set addr6-set-range { type ipv6_addr; flags interval; elements = { 2001:db8:1::/64 }; }
}
EOF

VERIFY_NFT=1 sh "$(dirname "$0")/test-live.sh" "$BIN" plain

# A flag other than interval must not be refused.
"$BIN" add addr-set-timeout 192.0.2.241 || fail "timeout set refused"
"$BIN" delete addr-set-timeout 192.0.2.241 || fail "timeout set refused"

# refused OPERATION SET ADDRESS
refused() {
    before=$(nft list set inet f2b-table "$2")
    if output=$("$BIN" "$@" 2>&1); then
        fail "interval set accepted: $*"
    fi
    case $output in
        *"sets with 'flags interval' are not supported") ;;
        *) fail "unexpected error for: $*; got: $output" ;;
    esac
    [ "$(nft list set inet f2b-table "$2")" = "$before" ] || fail "set changed by: $*"
}
refused add addr-set-range 192.0.2.241
refused delete addr-set-range 198.51.100.0
refused add addr6-set-range 2001:db8::241
refused delete addr6-set-range 2001:db8:1::

echo "PASS: interval sets refused and unchanged (private network namespace)"
