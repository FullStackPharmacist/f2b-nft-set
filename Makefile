CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS = $(shell pkg-config --libs libnftnl libmnl)
CFLAGS += $(shell pkg-config --cflags libnftnl libmnl)

.PHONY: all test test-netns clean install
all: f2b-nft-set

f2b-nft-set: f2b-nft-set.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

test: all
	sh tests/test-input.sh ./f2b-nft-set

test-netns: all
	sh tests/test-netns.sh ./f2b-nft-set

install: all
	install -o root -g root -m 0755 f2b-nft-set /usr/local/sbin/f2b-nft-set

clean:
	rm -f f2b-nft-set
