# f2b-nft-set

A simple Fail2ban helper that bans in milliseconds instead of seconds when huge nftables blocklists are loaded. Your jails, filters and rules stay the same.

## Why

I run Fail2ban alongside large IP blocklists, and noticed that every ban and unban took about 8 seconds.

The cause is a [known nftables issue](https://bugzilla.netfilter.org/show_bug.cgi?id=1735): to change one address, `nft` first loads every set that can hold ranges, even unrelated ones. This tool is a workaround until that is fixed.

Time to ban and unban one address:

| | `nft` 1.1.3 | `f2b-nft-set` |
|---|---|---|
| Ban | 8.476 s | 0.002 s |
| Unban | 7.940 s | 0.028 s |

To compare them on your system, replace `<somejail>` with one of your jails:

```sh
# nft
sudo bash -c 'time nft add element inet f2b-table addr-set-<somejail> "{ 192.0.2.242 }"'
sudo bash -c 'time nft delete element inet f2b-table addr-set-<somejail> "{ 192.0.2.242 }"'

# f2b-nft-set
sudo bash -c 'time ./f2b-nft-set add addr-set-<somejail> 192.0.2.242'
sudo bash -c 'time ./f2b-nft-set delete addr-set-<somejail> 192.0.2.242'
```

## How

Fail2ban calls the helper instead of `nft`. The helper checks its input, reads the target set's definition (never its contents), then asks the kernel over Netlink to add or delete that one address. It reports success only once the kernel confirms.

It only handles bans and unbans: starting and stopping Fail2ban still uses `nft`.

Limits:

- It only works with Fail2ban's default names: table `inet f2b-table`, sets `addr-set-*` and `addr6-set-*`.
- It handles single IPv4 or IPv6 addresses, not ranges. It refuses sets with `flags interval`, where adding one address could block many more.
- It gives up if the kernel doesn't reply within 5 seconds. The change may or may not have been applied.

## Install

On Debian and derivatives:

```sh
sudo apt install git build-essential pkg-config libnftnl-dev libmnl-dev
git clone https://github.com/FullStackPharmacist/f2b-nft-set.git
cd f2b-nft-set
make test               # checks input validation
sudo make test-netns    # tests real bans, isolated from your firewall
sudo make install
```

Add these lines to the `[Definition]` section of `/etc/fail2ban/action.d/nftables.local`. If the file doesn't exist, copy [nftables.local](nftables.local) there.

```ini
actionban = /usr/local/sbin/f2b-nft-set add <addr_set> <ip>
actionunban = /usr/local/sbin/f2b-nft-set delete <addr_set> <ip>
```

Restart Fail2ban, then try a ban (replace `<somejail>` with one of your jails) and check the log for errors:

```sh
sudo systemctl restart fail2ban
sudo fail2ban-client set <somejail> banip 192.0.2.242
sudo fail2ban-client set <somejail> unbanip 192.0.2.242
sudo tail /var/log/fail2ban.log
```

## Uninstall

Remove the two lines from `nftables.local`, then:

```sh
sudo systemctl restart fail2ban
sudo rm /usr/local/sbin/f2b-nft-set
```

## Status

Written with AI assistance. Tested on one Debian 13 x86-64 system so far; reports from other systems are welcome.

Licensed under [GPL-2.0-or-later](LICENSE). Based on [libnftnl's example code](LICENSE-NOTE.txt).
