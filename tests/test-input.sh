#!/bin/sh
# Checks that invalid input is rejected by validation, before any kernel request.
set -eu
BIN=${1:-./f2b-nft-set}
count=0

# bad MESSAGE ARGS...: must exit with status 1 and the expected message, so that
# a crash or a later kernel error (such as EPERM) does not count as a rejection.
bad() {
    expected=$1
    shift
    count=$((count + 1))
    status=0
    output=$("$BIN" "$@" 2>&1) || status=$?
    if [ "$status" -ne 1 ]; then
        echo "FAIL: exit status $status instead of 1 for: $*" >&2
        exit 1
    fi
    case $output in
        "$expected"*) ;;
        *)
            echo "FAIL: expected '$expected...' for: $*; got: $output" >&2
            exit 1
            ;;
    esac
}

USAGE="Usage: "
SET="f2b-nft-set: unsupported set name: "
IPV4="f2b-nft-set: invalid IPv4 host address "
IPV6="f2b-nft-set: invalid IPv6 host address "

bad "$USAGE"
bad "$USAGE" add
bad "$USAGE" add addr-set-example
bad "$USAGE" add addr-set-example 192.0.2.8 unexpected
bad "$USAGE" update addr-set-example 192.0.2.8
bad "$SET" add invalid-set 192.0.2.8
bad "$SET" add addr-set- 192.0.2.8
bad "$SET" add addr6-set- 2001:db8::8
bad "$SET" add addr-set-'bad;name' 192.0.2.8
bad "$IPV4" add addr-set-example 2001:db8::8
bad "$IPV6" add addr6-set-example 192.0.2.8
bad "$IPV4" add addr-set-example 192.0.2.8/32
bad "$IPV6" add addr6-set-example 2001:db8::8/128
bad "$IPV4" add addr-set-example 192.0.2.1-192.0.2.9
bad "$IPV4" add addr-set-example not-an-ip
bad "$IPV6" delete addr6-set-example 'fe80::1%eth0'
bad "$IPV4" delete addr-set-example '192.0.2.8;id'
echo "PASS: $count invalid-input cases rejected"
