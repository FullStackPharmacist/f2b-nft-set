CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11
CPPFLAGS ?=
LDFLAGS ?=
# Hardening: stack protection, checked libc calls, position-independent code
# and read-only relocations. Kept separate so that setting CFLAGS keeps them.
HARDEN_CFLAGS ?= -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
HARDEN_LDFLAGS ?= -pie -Wl,-z,relro -Wl,-z,now
LDLIBS = $(shell pkg-config --libs libnftnl libmnl)
CFLAGS += $(shell pkg-config --cflags libnftnl libmnl)

.PHONY: all test test-netns clean install
all: f2b-nft-set

f2b-nft-set: f2b-nft-set.c
	$(CC) $(CPPFLAGS) $(HARDEN_CFLAGS) $(CFLAGS) -o $@ $< $(HARDEN_LDFLAGS) $(LDFLAGS) $(LDLIBS)

test: all
	sh tests/test-input.sh ./f2b-nft-set

test-netns: all
	sh tests/test-netns.sh ./f2b-nft-set

install: all
	install -o root -g root -m 0755 f2b-nft-set /usr/local/sbin/f2b-nft-set

clean:
	rm -f f2b-nft-set
