MiniUPnP project.

(c) 2006-2026 Thomas Bernard

Homepage: http://miniupnp.free.fr/

Mirror: https://miniupnp.tuxfamily.org/

GitHub: https://github.com/miniupnp/miniupnp

## Introduction

If you find outdated information in this documentation, fix it or report it:

- on GitHub: https://github.com/miniupnp/miniupnp
- on the web forum: https://miniupnp.tuxfamily.org

### Firewall backends

miniupnpd adds and removes port mappings in the system firewall. Each firewall
has its own interface and tools, so miniupnpd has separate code for each one
(`netfilter_nft/`, `netfilter/`, `pf/`, `ipf/`, `ipfw/`). A build includes only
one backend. `./configure` selects it from the operating system. To select
another one, use `--firewall=<name>`.

| Backend | Systems | Section |
|---------|---------|---------|
| Linux/[nftables](https://netfilter.org/projects/nftables/) | Most Linux distributions | [Linux/nftables](#linuxnftables) |
| Linux/[iptables](https://netfilter.org/projects/iptables/) (legacy) | [FreshTomato](https://github.com/FreshTomato-Project/freshtomato-arm/blob/arm-master/release/src-rt-6.x.4708/router/Makefile), [AstLinux](https://github.com/astlinux-project/astlinux/blob/master/package/miniupnpd/miniupnpd.mk) | [Linux/iptables (legacy)](#linuxiptables-legacy) |
| [pf](https://www.openbsd.org/faq/pf/) | OpenBSD, pfSense, macOS, Solaris | [\*BSD/pf](#bsdpf), [macOS/pf](#macospf) |
| [ipf](https://docs.freebsd.org/en/books/handbook/firewalls/#firewalls-ipf) (legacy) | | [\*BSD,\*Solaris/ipf](#bsdsolarisipf) |
| [ipfw](https://docs.freebsd.org/en/books/handbook/firewalls/#firewalls-ipfw) (legacy) | | [macOS/ipfw](#macosipfw) |

### Build in another directory

You can build in the source directory with `./configure`, or in another
directory. To build in another directory, run `configure` from there:

```sh
mkdir build
cd build
../configure
```

It writes `Makefile`, `config.h` and the other build files to the current
directory.

## Configure arguments

`./configure -h` lists all arguments. To change more settings, edit `config.h`.

### Features

| Argument | What it does | When to use it |
|----------|--------------|----------------|
| `--ipv6` | Enable IPv6 | Your LAN or WAN uses IPv6. It lets PCP, and UPnP with `--igd2`, open IPv6 pinholes. |
| `--igd2` | Build an IGDv2 instead of an IGDv1 | Your clients use IGDv2, or you want UPnP IPv6 pinholes (with `--ipv6`). |
| `--strict` | Stricter compliance with UPnP specifications | You want miniupnpd to reject requests that do not follow the UPnP specifications. |
| `--leasefile` | Enable lease file | You want port mappings to be kept across a restart (`lease_file` in `miniupnpd.conf`). |
| `--vendorcfg` | Enable configuration of manufacturer info | You want to set the friendly name, manufacturer and model in `miniupnpd.conf`. |
| `--portinuse` | Enable port in use check | You want to refuse a mapping when the router itself already uses the port. |
| `--regex` | Enable description regex filter | You want permission rules that allow or deny by the mapping description. |
| `--https` | Enable HTTPS support (for IGDv2) | Your IGDv2 clients use HTTPS. Needs OpenSSL. |
| `--https-cert=/path` | Path to the HTTPS certificate (default: `/etc/miniupnpd/certificate.pem`) | The certificate is in another place. |
| `--https-key=/path` | Path to the HTTPS private key (default: `/etc/miniupnpd/private-key.pem`) | The private key is in another place. |
| `--uda-version=x.x` | Set advertised UPnP version (default: 1.1) | A client needs another UPnP Device Architecture version (1.0, 1.1 or 2.0). |
| `--disable-pppconn` | Disable WANPPPConnection | Your clients use only WANIPConnection. By default WANPPPConnection is also shown, for clients that use it by mistake. |

#### Experimental features

| Argument | What it does | When to use it |
|----------|--------------|----------------|
| `--pcp-peer` | Enable PCP PEER operation | You want to test the PCP PEER opcode (RFC 6887). |
| `--enable-udplite` | Enable UDPLITE (RFC 3828) support | You want to test port mappings for the UDP-Lite protocol. |

### Firewall

| Argument | What it does | When to use it |
|----------|--------------|----------------|
| `--firewall=<name>` | Force firewall type (nftables, iptables, pf, ipf, ipfw) | configure finds the wrong firewall, or you build for another firewall. |
| `--libpfctl` | Use libpfctl | You use pf on FreeBSD before 15. FreeBSD 15 and later use libpfctl by default. |
| `--iptablespath=/path` | Use a specific version of iptables | You build against iptables sources, not the system iptables. |

### Operating system and environment

| Argument | What it does | When to use it |
|----------|--------------|----------------|
| `--getifaddrs` | Use `getifaddrs()` to get the interface addresses | The default `ioctl()` method does not get your interface addresses. |
| `--v6sockets-v6only` | IPv6 sockets do not accept IPv4 (`sysctl net.inet6.ip6.v6only=1`) | Your system has IPv6 sockets that do not accept IPv4. |
| `--systemd` | Include support for systemd process management | You run miniupnpd as a systemd service. It uses `sd_notify()` and does not fork. Needs libsystemd. |
| `--disable-fork` | Do not go to background and do not write pid file | A process manager (not systemd) runs miniupnpd in the foreground. |
| `--host-os=<name>` | For cross build: output of `uname -s` on the host machine | You build for another machine. |
| `--host-os-version=x.x` | For cross build: output of `uname -r` on the host machine | You build for another machine. |
| `--host-machine=<arch>` | For cross build: output of `uname -m` on the host machine | You build for another machine. |

### Build

| Argument | What it does | When to use it |
|----------|--------------|----------------|
| `--help` | Show this help | You want the list of arguments. |
| `--debug` | `#define DEBUG 1` | You debug miniupnpd. It logs more. On Linux it also builds with `-O0 -g` and the address, undefined and leak sanitizers. |
| `--disable-tests` | Do not build tests | You do not run `make check`. |

## Linux/nftables

### Build and install

#### 1. Install the libraries

On Debian, install as root:

```sh
apt-get install libnftnl-dev libmnl-dev
```

Also useful:

```sh
apt-get install libnetfilter-conntrack-dev libcap-ng-dev uuid-dev
```

#### 2. Configure and build

```sh
./configure --firewall=nftables
make
```

#### 3. Install, as root

```sh
make install
```

This installs `miniupnpd` in `/usr/sbin`, and `miniupnpd.conf` and the
`nft_*.sh` scripts in `/etc/miniupnpd`. It also installs a
`/etc/init.d/miniupnpd` script, or with `--systemd`, a `miniupnpd.service`
unit.

> [!WARNING]
> `make install` does not copy `miniupnpd_functions.sh`, and the scripts do not
> run without it. Copy it yourself:
>
> ```sh
> cp netfilter_nft/scripts/miniupnpd_functions.sh /etc/miniupnpd/
> ```

### Set up the nftables rules

miniupnpd adds its rules to chains that must exist before it starts.
`nft_init.sh` creates them:

```sh
/etc/miniupnpd/nft_init.sh
```

It creates the `inet filter` table and the `miniupnpd`, `prerouting_miniupnpd`
and `postrouting_miniupnpd` chains. It adds a jump to each from the `forward`,
`prerouting` and `postrouting` chains. It keeps the tables and chains that
already exist.

> [!WARNING]
> If the table has no `forward` chain, `nft_init.sh` creates one with the
> policy `drop`. The router then forwards only the traffic of the mappings.
> Create your `forward` chain before you run the script, or add your own rules.

If you changed the table or chain names in `miniupnpd.conf`, give the file
with `-f`:

```sh
/etc/miniupnpd/nft_init.sh -f /etc/miniupnpd/miniupnpd.conf
```

The init script and the systemd unit run `nft_init.sh` without `-f`.

To use your own chains, read `netfilter_nft/README.md`.

### Run

The init script and the systemd unit run `nft_init.sh` before the daemon
starts, and `nft_removeall.sh` after it stops.

As root:

```sh
/etc/init.d/miniupnpd restart
```

Or, with `--systemd`:

```sh
systemctl enable --now miniupnpd
```

### Remove the rules

To flush all rules that the daemon added, at any time:

```sh
/etc/miniupnpd/nft_flush.sh
```

To remove the tables that `nft_init.sh` created, after you stop the daemon:

```sh
/etc/miniupnpd/nft_removeall.sh
```

It removes only a table with the comment "created by miniupnpd init script",
with all its chains.

### See also

- https://miniupnp.tuxfamily.org/forum/viewtopic.php?p=4370
- https://github.com/miniupnp/miniupnp/pull/114

## Linux/iptables (legacy)

### Build and install

#### 1. Install the libraries

miniupnpd needs libiptc. On Debian, install as root:

```sh
apt-get install iptables libiptc-dev libxtables-dev
```

libiptc is also in the iptables source packages from https://netfilter.org

Also recommended:

```sh
apt-get install libcap-ng-dev uuid-dev libmnl-dev libnetfilter-conntrack-dev
```

- `libcap-ng` for privilege dropping
- `libuuid` to generate a UUID at run time for events
- `libmnl` for netlink, needed by `libnetfilter_conntrack`
- `libnetfilter_conntrack` for PCP, to find the external address of a connection

#### 2. Set up the iptables rules

miniupnpd uses libiptc, which changes the legacy iptables tables. On Debian,
the `iptables` command changes the nftables tables by default. Select the
legacy commands, so that the scripts and miniupnpd use the same tables:

```sh
update-alternatives --set iptables /usr/sbin/iptables-legacy
update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy
```

Run these scripts. `-i` gives the WAN interface. Without it, the scripts use
the interface of the default route.

```sh
netfilter/iptables_init.sh -i eth1
netfilter/ip6tables_init.sh -i eth1
```

Always run them before the daemon. They set up the initial rules and chains.

#### 3. Configure

```sh
./configure
vi config.h
```

If you do not use iptables from your system, give the path to the iptables
sources:

```sh
./configure --iptablespath=/path/to/iptables-1.4.1
```

#### 4. Build

```sh
make
```

#### 5. Install, as root

```sh
make install
```

This installs a `/etc/init.d/miniupnpd` script and the configuration files in `/etc/miniupnpd`.

### Run

The `/etc/init.d/miniupnpd` script takes a start, stop or restart argument.

Run it as root:

```sh
/etc/init.d/miniupnpd restart
```

### Remove the rules

To flush all rules that the daemon added, at any time:

```sh
netfilter/iptables_flush.sh
netfilter/ip6tables_flush.sh
```

To get back to the initial iptables state after you stop the daemon:

```sh
netfilter/iptables_removeall.sh -i eth1
netfilter/ip6tables_removeall.sh -i eth1
```

## \*BSD/pf

### Build and install

#### 1. Configure

```sh
./configure
```

For the options, read [Configure arguments](#configure-arguments).

To change more settings, edit `config.h`.

#### 2. Build with BSD make

```sh
make
```

#### 3. Install, as root

```sh
make install
```

Or, to install below `/usr/local`:

```sh
PREFIX=/usr/local make install
```

### Set up pf

#### 1. Add the miniupnpd anchors to `/etc/pf.conf`

On OpenBSD 4.7 and later, add only this line:

```
anchor miniupnpd
```

On FreeBSD and the other systems, add both lines:

```
rdr-anchor miniupnpd
anchor miniupnpd
```

OpenBSD 4.7 [replaced the rdr rules](https://www.openbsd.org/47.html)
with `rdr-to`, so it has no `rdr-anchor`.

#### 2. Load the rules

```sh
pfctl -f /etc/pf.conf
```

#### 3. Check that the anchor lines are loaded

```sh
pfctl -s rules
```

On FreeBSD, `pfctl -s nat` shows the `rdr-anchor` line.

### Run

Run miniupnpd as root.

It needs the rights to change the pf rules.

### Workarounds

#### OpenBSD: SSDP does not work

By default, OpenBSD adds a reject route for the multicast range `224.0.0.0/4`.
This route blocks SSDP.

To remove the route, add this line to `/etc/rc.conf.local`:

```
multicast=YES
```

See [netstart](https://github.com/openbsd/src/blob/master/etc/netstart)
and [rc.conf(8)](https://man.openbsd.org/rc.conf.8).

#### FreeBSD: SSDP is blocked by pf

Some users reported that pf blocked SSDP on the LAN interface.
They had to allow UDP traffic to `239.0.0.0/8`.

To allow it, add these lines to `/etc/pf.conf`:

```
pass out on $int_if from any to 239.0.0.0/8 keep state
pass in on $int_if from any to 239.0.0.0/8 keep state
```

## \*BSD,\*Solaris/ipf

### Build and install

`./configure` tries to find out if the system uses ipf or pf.

If it fails, select ipf:

```sh
./configure --firewall=ipf
```

The other steps are almost the same as for [pf](#bsdpf).

### Solaris

Solaris users can read more about IPFilter here:
https://web.archive.org/web/20110506013706/http://blogs.sun.com/avalon/category/IPFilter

## macOS/ipfw

### Build and install

#### 1. Configure

```sh
./configure
```

For non-standard options, read [Configure arguments](#configure-arguments)
or run:

```sh
./configure -h
```

#### 2. Build

If `bsdmake` is available, use it:

```sh
bsdmake -f Makefile.bsd
```

Otherwise use `make`:

```sh
make
```

## macOS/pf

Starting with Mac OS X 10.7 Lion, pf replaced ipfw as the macOS firewall.

`bsdmake` is not available anymore.

### Build and install

#### 1. Install the Xcode command line tools

```sh
xcode-select --install
```

You can also install them from the Xcode Preferences menu.

#### 2. Get the xnu sources

Download them from https://github.com/apple-oss-distributions/xnu/tags

#### 3. Configure

```sh
./configure
```

If the xnu version is 4570 or later, add this line to `config.h`:

```c
#define PFVAR_NEW_STYLE
```

#### 4. Build

Give the path to the xnu sources:

```sh
INCLUDES="-I.../xnu/bsd -I.../xnu/libkern" make
```

## Configuration

The configuration file is either installed to `/etc/miniupnpd.conf` (BSD)
or `/etc/miniupnpd/miniupnpd.conf` (Linux)
Almost all options are also available through command line switches.

A basic configuration would set :

```
ext_ifname :   WAN network interface (interface connected to the internet)
listening_ip : LAN network interface (network where to supply NAT traversal)
enable_pcp_pmp=yes
enable_upnp=yes
```

and the permission rules (see below).

Historically, LAN had to be specified by IP/mask, such as

```
listening_ip=192.168.0.1/24
```

but if you compiled with IPv6 support, you need to specify an interface name :

```
listening_ip=eth0
```

The current code assumes there is only one IPv4 address assigned to LAN
interfaces. That is not the case with some CARP setup, there is then a risk
the wrong mask would be picked. You can force the mask when using interface
names :

```
listening_ip=eth0/24
```

Some users want to use miniupnpd on a NAT router which is connected to the
internet through another NAT router (NAT behind NAT). This kind of setup is
strongly discouraged. By default, miniupnpd will refuses to launch when
detecting a private (RFC1918) "WAN" IP address. The `ext_ip` option sould be
added :

```
ext_ifname=eth1  # "WAN" network interface, whose IP could be 192.168.1.22
ext_ip=80.1.2.3  # Real public IP address
listening_ip=eth0
```

Please note that miniupnpd doesn't redirect any port on the other NAT router.
UPNP requests forwarding is not implemented.
In such NAT behind NAT setups, it is also possible to use STUN :
See the `ext_perform_stun` / `ext_stun_host` / `ext_stun_port` options.
If you know what you do and want to disable the restriction on the "WAN" IP
address, you can use the option :

```
ext_allow_private_ipv4=yes
```

it is also possible to set a different interface for IPv6 WAN

```
ext_ifname=eth0
ext_ifname6=sit0
```

miniupnpd supports some kind of security check for allowing or disallowing
redirection to be made. The UPnP permission rules are read from the
`miniupnpd.conf` configuration file.
When a new redirection is requested, permission rules are evaluated in
top-down order and the first permission rule matched gives the response :
redirection allowed or denied. If no rule is matching, the redirection is
allowed, so it is a good practice to have a "catch all" deny permission
rule at the end of your permission ruleset.
Sample permission ruleset :

```
allow 4662-4672 192.168.1.34/32 4662-4672
deny 0-65535 192.168.1.34/32 0-65535
allow 1024-65535 192.168.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
```

With this ruleset, redirections are allowed only for host on the subnet
192.168.1.0/255.255.255.0 for the ports 1024 or above. There is an exception
for the host 192.168.1.34 for which only redirections from/to port 4662 to
4672 are allowed.

You can generate the uuid for your UPnP device with the uuidgen available
under linux. The following following OpenBSD package is also providing
a "uuid" tool :
http://www.openbsd.org/4.0_packages/i386/uuid-1.5.0.tgz-long.html
An web based uuid generator is also available :
http://kruithof.xs4all.nl/uuid/uuidgen

On linux systems, one could also use the command
'`cat /proc/sys/kernel/random/uuid`' to generate an uuid.

More simple, use the genuuid makefile target :

```sh
make genuuid
```

This target is needed by the "install" target, so it is done automatically
during install.

To stop the daemon use (as root) :

```sh
kill `cat /var/run/miniupnpd.pid`
```

or if your linux system use `/etc/init.d/`

```sh
/etc/init.d/miniupnpd stop
```

### Signals :

miniupnpd handles the following signals :

```
SIGUSR1: Send public IP address change notification
SIGUSR2: Handle special actions in Tomato Firmware version
         Or rewrite the lease_file
SIGINT:  Close gracefully
SIGTERM: Close gracefully
SIGPIPE: Ignore
```

There is code to detect change in network interfaces `bsd/ifacewatcher.c` and
`linux/ifacewatcher.c`, but if that code doesn't work for you, you may want to
send SIGUSR1 to miniupnpd if your public IP address changed.
