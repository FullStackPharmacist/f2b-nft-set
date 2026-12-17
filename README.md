# f2b-nft-set

A small Fail2ban ban/unban helper for nftables. It adds or removes **one** host
address in an existing set over Netlink, using `libnftnl` and `libmnl`.

## Why

Fail2ban's packaged nftables action runs `nft` for every ban and unban. To add
one address, `nft` first loads the contents of all interval sets (sets that can
hold ranges) in all tables, even unrelated ones. With large IP blocklists, that
can take seconds. This helper sends the update straight to the kernel. It reads
only the definition of the set it changes, never the contents of any set.

Timings for one address on a Debian 13 system with large blocklists loaded:

| Operation | `nft` 1.1.3 | `f2b-nft-set` |
|---|---|---|
| Add (ban) | 8.476 s | 0.002 s |
| Delete (unban) | 7.940 s | 0.028 s |

If your ruleset is small, you probably don't need this.

This is a workaround for [Netfilter bug 1735][bug], which was still open and
reproducible with nftables 1.1.7 in September 2026. The better solution is for
`nft` itself to load only the sets it needs. To see whether your version of
`nft` needs the helper, time the packaged operations with your large sets loaded
(replace `sshd` with an active jail):

```sh
sudo bash -c 'time nft add element inet f2b-table addr-set-sshd "{ 192.0.2.242 }"'
sudo bash -c 'time nft delete element inet f2b-table addr-set-sshd "{ 192.0.2.242 }"'
```

If both are fast, use Fail2ban's packaged action instead.

[bug]: https://bugzilla.netfilter.org/show_bug.cgi?id=1735

The helper does **not** create or remove tables, sets, chains, counters or rules.
Fail2ban still uses `nft` for those, so starting and stopping jails is not
any faster.

## Requirements

- Linux with nftables, and Fail2ban using its `nftables` actions
- Fail2ban's default names: table `inet f2b-table`, sets `addr-set-<jail>` and
  `addr6-set-<jail>`
- Sets that hold single addresses, as Fail2ban creates them by default
- A C compiler, `make`, `pkg-config`, and the `libnftnl` and `libmnl` headers

On Debian and derivatives:

```sh
sudo apt install build-essential pkg-config libnftnl-dev libmnl-dev
```

The helper needs the privileges to change nftables (`CAP_NET_ADMIN`).
Fail2ban normally runs as root.

Tested so far on one Debian 13 x86-64 system. Run the tests below before
relying on it elsewhere.

Sets with `flags interval` (sets that can hold ranges) are **not supported**, and
the helper refuses to change them. Adding a single address to one could create an
open-ended range and block far more than that address. Fail2ban's default sets do
not use this flag.

## Build and test

```sh
make
make test
```

`make test` checks that invalid input is rejected with the right error, and
changes no firewall state.

To test real additions, deletions and the refusal of interval sets without
touching your firewall, use temporary sets in a private network namespace. This
needs `nft` and `unshare`:

```sh
sudo make test-netns
```

The live test modifies real Fail2ban sets and must run as root. Replace `sshd`
with an active jail that already has both an IPv4 and an IPv6 set:

```sh
sudo sh tests/test-live.sh ./f2b-nft-set sshd
```

It uses reserved documentation addresses (`192.0.2.241` and `2001:db8::241`),
checks add, delete, duplicate and missing-set outcomes, and cleans up. Results
are checked through the kernel's replies, so it stays fast with large sets.

To also confirm the added addresses with one `nft` lookup, which can be slow:

```sh
sudo VERIFY_NFT=1 sh tests/test-live.sh ./f2b-nft-set sshd
```

To time the helper alone:

```sh
sudo bash -c 'time ./f2b-nft-set add addr-set-sshd 192.0.2.242'
sudo bash -c 'time ./f2b-nft-set delete addr-set-sshd 192.0.2.242'
```

## Install

```sh
sudo make install
```

This installs `/usr/local/sbin/f2b-nft-set`. Then tell Fail2ban to use it.

If `/etc/fail2ban/action.d/nftables.local` does **not** exist:

```sh
sudo install -o root -g root -m 0644 nftables.local /etc/fail2ban/action.d/nftables.local
```

If it does exist, keep it and add these lines to its `[Definition]` section:

```ini
actionban = /usr/local/sbin/f2b-nft-set add <addr_set> <ip>
actionunban = /usr/local/sbin/f2b-nft-set delete <addr_set> <ip>
```

Check that your jails pick up the helper, then restart Fail2ban:

```sh
sudo fail2ban-client -d | grep -F /usr/local/sbin/f2b-nft-set
sudo systemctl restart fail2ban
```

Finally, test a ban and unban through Fail2ban and check its log for errors:

```sh
sudo fail2ban-client set sshd banip 192.0.2.242
sudo fail2ban-client set sshd unbanip 192.0.2.242
sudo tail /var/log/fail2ban.log
```

## Interface and behavior

```text
f2b-nft-set add    addr-set-<jail> 192.0.2.1
f2b-nft-set delete addr6-set-<jail> 2001:db8::1
```

- Only works on `inet f2b-table` and sets named `addr-set-*` or `addr6-set-*`.
  If you changed the table name, edit `F2B_TABLE` in `f2b-nft-set.c`.
- Accepts one literal IPv4 or IPv6 host address. Rejects CIDR, ranges,
  hostnames and zone IDs. The address family must match the set name.
- Refuses sets with `flags interval`, for both adding and deleting.
- Succeeds only when the kernel acknowledges the change. Invalid arguments,
  missing sets, duplicate adds, missing deletes, permission errors and other
  kernel errors exit nonzero with a message on stderr.
- Gives up after 5 seconds without a kernel reply. The change may or may not
  have been applied in that case.
- Running it by hand does **not** create a ban record in Fail2ban. Use
  `fail2ban-client` for actual bans.

## Uninstall

Remove the `actionban` and `actionunban` lines from
`/etc/fail2ban/action.d/nftables.local` (or the whole file, if it contains
nothing else), then:

```sh
sudo systemctl restart fail2ban
sudo rm /usr/local/sbin/f2b-nft-set
```

## License

GPL-2.0-or-later. See [LICENSE](LICENSE) and [LICENSE-NOTE.txt](LICENSE-NOTE.txt).
