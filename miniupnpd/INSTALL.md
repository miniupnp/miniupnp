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

### Install a package

If you do not need to change the build, install the package of your system.
Then continue with [Configuration](#configuration).

| System | Command |
|--------|---------|
| [Debian](https://packages.debian.org/stable/miniupnpd) | `apt-get install miniupnpd miniupnpd-nftables`<br>or `miniupnpd-iptables` for the legacy iptables backend |
| [FreeBSD](https://cgit.freebsd.org/ports/tree/net/miniupnpd) | `pkg install miniupnpd` |
| [OpenBSD](https://openports.pl/path/net/miniupnp/miniupnpd) | `pkg_add miniupnpd` |

The FreeBSD package reads `/usr/local/etc/miniupnpd.conf`, not
`/etc/miniupnpd.conf`.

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

#### 2. Configure

```sh
./configure --firewall=iptables
```

Without `--firewall=iptables`, `configure` selects nftables if the `nft`
command is installed.

If you do not use iptables from your system, give the path to the iptables
sources:

```sh
./configure --firewall=iptables --iptablespath=/path/to/iptables
```

To change more settings, edit `config.h`.

#### 3. Build

```sh
make
```

#### 4. Install, as root

```sh
make install
```

This installs `miniupnpd` in `/usr/sbin`, and `miniupnpd.conf` and the
`ip*tables_*.sh` scripts in `/etc/miniupnpd`. It also installs a
`/etc/init.d/miniupnpd` script, or with `--systemd`, a `miniupnpd.service`
unit.

### Set up the iptables rules

miniupnpd uses libiptc, which changes the legacy iptables tables. On Debian,
the `iptables` command changes the nftables tables by default. Select the
legacy commands, so that the scripts and miniupnpd use the same tables:

```sh
update-alternatives --set iptables /usr/sbin/iptables-legacy
update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy
```

miniupnpd adds its rules to chains that must exist before it starts. These
scripts create them. `-i` gives the WAN interface. Without it, the scripts use
the interface of the default route.

```sh
/etc/miniupnpd/iptables_init.sh -i eth1
/etc/miniupnpd/ip6tables_init.sh -i eth1
```

### Run

The init script runs the `*_init.sh` scripts before the daemon starts, and the
`*_removeall.sh` scripts after it stops. The systemd unit runs only
`iptables_init.sh` and `iptables_removeall.sh`, not the IPv6 scripts. Both run
them without `-i`.

As root:

```sh
/etc/init.d/miniupnpd restart
```

Or, with `--systemd`:

```sh
systemctl enable --now miniupnpd
```

### Remove the rules

To flush all rules that the daemon added, at any time, from the source
directory (`make install` does not install these scripts):

```sh
netfilter/iptables_flush.sh
netfilter/ip6tables_flush.sh
```

To get back to the initial iptables state after you stop the daemon:

```sh
/etc/miniupnpd/iptables_removeall.sh -i eth1
/etc/miniupnpd/ip6tables_removeall.sh -i eth1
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

Run miniupnpd as root. It needs the rights to change the pf rules.

```sh
/sbin/miniupnpd -f /etc/miniupnpd.conf
```

`make install` installs no rc script. The packages have one. On FreeBSD,
with the [`net/miniupnpd`](https://cgit.freebsd.org/ports/tree/net/miniupnpd)
port:

```sh
sysrc miniupnpd_enable=YES
service miniupnpd start
```

On OpenBSD, with the
[`net/miniupnp/miniupnpd`](https://openports.pl/path/net/miniupnp/miniupnpd)
package:

```sh
rcctl enable miniupnpd
rcctl start miniupnpd
```

### Remove the rules

miniupnpd does not remove its rules when it stops. To show and to flush
the rules in the anchor:

```sh
pfctl -a miniupnpd -s rules
pfctl -a miniupnpd -F all
```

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

### Configuration file

miniupnpd reads its configuration file from:

- `/etc/miniupnpd/miniupnpd.conf` on Linux and macOS
- `/etc/miniupnpd.conf` on BSD and Solaris

Use `-f` to read another file.

On BSD, `make install` writes `/etc/miniupnpd.conf.sample`. Copy it to
`/etc/miniupnpd.conf`.

Almost all options are also available as command line switches.

`miniupnpd.conf` has a comment above each option. The tables in this section
give a short summary.

`port` is an old name for `http_port`, and `enable_natpmp` is an old name for
`enable_pcp_pmp`.

### Basic configuration

A basic configuration sets:

```conf
# WAN network interface (connected to the internet)
ext_ifname=eth1
# LAN network interface (where to supply NAT traversal)
listening_ip=eth0
enable_pcp_pmp=yes
enable_upnp=yes
```

A `#` starts a comment only at the start of a line.

It also needs permission rules. Read [Permission rules](#permission-rules).

> [!NOTE]
> `ext_ifname6`, `ipv6_listening_ip` and `ipv6_disable` need `--ipv6`.

| Option | Default | Description |
|--------|---------|-------------|
| `ext_ifname` | none | WAN network interface. |
| `ext_ifname6` | `ext_ifname` | WAN network interface for IPv6, if it is not the same. Read [IPv6 WAN interface](#ipv6-wan-interface). |
| `listening_ip` | none | LAN network interface or IP/mask. One line for each interface. Read [LAN interface](#lan-interface). |
| `ipv6_listening_ip` | none | IPv6 address that the local services bind to. |
| `ipv6_disable` | `no` | Turn off IPv6. |
| `ext_ip` | none | Public IP address to use. Read [NAT behind NAT](#nat-behind-nat). |
| `ext_allow_private_ipv4` | `no` | Allow a private IPv4 address on the WAN interface. |
| `log_level` | `notice`<br>`warning` with `-d` | `error`, `warning`, `notice`, `info` or `debug`. `--log-level` and `MINIUPNPD_LOG_LEVEL` take precedence. Each `-v` raises it by one. |

#### LAN interface

Give the LAN interface name. miniupnpd reads its IPv4 address and mask:

```conf
listening_ip=eth0
```

The old IP/mask form still works, but an IPv6 build needs the interface name:

```conf
listening_ip=192.168.0.1/24
```

> [!NOTE]
> The current code assumes that a LAN interface has only one IPv4 address.

Some CARP setups have more than one, and then miniupnpd can pick the wrong
mask.

To force the mask, add it to the interface name:

```conf
listening_ip=eth0/24
```

#### NAT behind NAT

Some users run miniupnpd on a NAT router that is connected to the internet
through another NAT router. Do not use this setup if you can avoid it.

By default, miniupnpd refuses to start when the WAN IP address is private
(RFC 1918). Set the real public IP address with `ext_ip`:

```conf
# WAN network interface, whose IP address could be 192.168.1.22
ext_ifname=eth1
# Real public IP address
ext_ip=80.1.2.3
listening_ip=eth0
```

miniupnpd does not map any port on the other NAT router.

It does not forward UPnP requests either.

You can also use STUN:

| Option | Default | Description |
|--------|---------|-------------|
| `ext_perform_stun` | `no` | Get the public IP address and the NAT type from a STUN server. `allow-filtered` ignores the CGNAT filter check. |
| `ext_stun_host` | none | STUN server, as a host name or an IP address. |
| `ext_stun_port` | `3478` | STUN server UDP port. |

If you are sure that it is safe, you can turn off the check of the WAN IP address:

```conf
ext_allow_private_ipv4=yes
```

#### IPv6 WAN interface

You can set a different interface for the IPv6 WAN:

```conf
ext_ifname=eth0
ext_ifname6=sit0
```

### Frontends

These options apply to UPnP, NAT-PMP and PCP.

| Option | Default | Description |
|--------|---------|-------------|
| `system_uptime` | `yes` | Report the system uptime, not the daemon uptime. UPnP uses it for the `Uptime` of `GetStatusInfo`. NAT-PMP and PCP use it as the epoch. With `lease_file`, use `yes`. |

#### UPnP IGD

> [!NOTE]
> `https_port` needs `--https`.

| Option | Default | Description |
|--------|---------|-------------|
| `enable_upnp` | `yes` | Turn UPnP on or off. |
| `secure_mode` | `yes` | UPnP clients can add mappings only to their own IP address. |
| `http_port` | `0` | Port for HTTP (descriptions and SOAP). `0` = random port |
| `https_port` | `0` | Port for HTTPS. `0` = random port |
| `notify_interval` | `900` | Seconds between SSDP announcements. An announcement lives for twice this time. |
| `minissdpdsocket` | `/var/run/minissdpd.sock` | UNIX socket of MiniSSDPd. If MiniSSDPd runs, it answers M-SEARCH. |
| `bitrate_up` | WAN interface speed | Upload bitrate that miniupnpd reports, in bits per second. |
| `bitrate_down` | WAN interface speed | Download bitrate that miniupnpd reports, in bits per second. |

##### UUID

The UPnP device needs a UUID.

`make install` writes a new UUID to the installed `miniupnpd.conf` for you.
On BSD, it writes it to `miniupnpd.conf.sample`.

On macOS and Solaris, it does this with the `genuuid` target. You can also run
it yourself:

```sh
make genuuid
```

Other ways to generate a UUID:

- On Linux, run `uuidgen`, or:

  ```sh
  cat /proc/sys/kernel/random/uuid
  ```

- On OpenBSD, install the [`ossp-uuid`](https://openports.pl/path/devel/uuid)
  package and run `uuid`.

##### Device description

> [!NOTE]
> `friendly_name`, `manufacturer_name`, `manufacturer_url`, `model_name`,
> `model_description` and `model_url` need `--vendorcfg`.
> `force_igd_desc_v1` needs `--igd2`.

| Option | Default | Description |
|--------|---------|-------------|
| `uuid` | none | UUID of the UPnP device. Read [UUID](#uuid). |
| `friendly_name` | "`uname -s` router" | Name of the device. |
| `manufacturer_name` | "`uname -s`" | Manufacturer name. |
| `manufacturer_url` | URL of the OS vendor | Manufacturer URL. |
| `model_name` | "`uname -s` router" | Model name. |
| `model_description` | "`uname -s` router" | Model description. |
| `model_url` | URL of the OS vendor | Model URL. |
| `serial` | none | Serial number in the XML description. |
| `model_number` | none | Model number in the XML description. |
| `presentation_url` | HTTP address on port 80 | Presentation URL. An empty value removes it, and then Windows shows no icon in "Network Connections". |
| `force_igd_desc_v1` | `no` | Report IGDv1 in the root description. Read [IGDv1 and IGDv2](#igdv1-and-igdv2). |

##### IGDv1 and IGDv2

Without `--igd2`, miniupnpd is an IGDv1 device. With `--igd2`, it is an IGDv2
device.

An IGDv2 build can send the IGDv1 XML descriptions in two ways:

- To all clients, with `force_igd_desc_v1=yes`.
- To Microsoft clients only, always. Read [Microsoft clients](#microsoft-clients).

| Behaviour | IGDv1 | IGDv2 | Microsoft clients | `force_igd_desc_v1=yes` |
|-----------|-------|-------|-------------------|-------------------------|
| Scope | Build without `--igd2` | Build with `--igd2` | Each HTTP request | All clients |
| SSDP discovery | v1 | v2 | v2 | v2 |
| InternetGatewayDevice | v1 | v2 | v1 | v1 |
| WANDevice | v1 | v2 | v1 | v1 |
| WANConnectionDevice | v1 | v2 | v1 | v1 |
| WANIPConnection | v1 | v2 | v1 | v1 |
| WANIPv6FirewallControl | Not built | Shown\* | Hidden | Hidden |
| DeviceProtection | Not built | Shown\* | Hidden | Hidden |
| `AddAnyPortMapping` | Hidden | Shown | Hidden | Hidden |
| `DeletePortMappingRange` | Hidden | Shown | Hidden | Hidden |
| `GetListOfPortMappings` | Hidden | Shown | Hidden | Hidden |
| State variables | v1 | v2 | v2 | v2 |
| SOAP error codes and limits (see below) | v1 | v2 | v2 | v2 |
| SOAP answers `AddAnyPortMapping`, `DeletePortMappingRange` and `GetListOfPortMappings` | Yes | Yes | Yes | Yes |

\* If the build has the service: WANIPv6FirewallControl needs `--ipv6`, and
DeviceProtection is off by default.

<details>
<summary>SOAP error codes and limits</summary>

| Case | IGDv1 | IGDv2 | Microsoft clients | `force_igd_desc_v1=yes` |
|------|-------|-------|-------------------|-------------------------|
| `AddPortMapping`: internal client is not the caller (`secure_mode`) | 718 | 606 | v2 | v2 |
| `AddPortMapping`: permission rules deny | 718 | 606 | v2 | v2 |
| `AddPortMapping`: port in use on the router (`--portinuse`) | 718 | 729 | v2 | v2 |
| `AddPortMapping`: lease duration 0 or over 604800 s | Kept | Set to 604800 | v2 | v2 |
| `AddPortMapping`: RemoteHost is a host name | 402 | Accepted | v2 | v2 |
| `DeletePortMapping`: mapping of another client (`secure_mode`) | 714 | 606 | v2 | v2 |

</details>

Only the XML descriptions change. miniupnpd still answers the IGDv2 SOAP actions. For example, a client can still call `AddAnyPortMapping`, also in an IGDv1 build.

Avoid `force_igd_desc_v1=yes`. UPnP Device Architecture 1.1 (section 1.3.2) requires new device versions to be backward compatible, so an IGDv1 client must also work with an IGDv2 device. If a client does not, it does not follow the UPnP standard. Report it to the client vendor, and open an issue on https://github.com/miniupnp/miniupnp, as users did for the Microsoft clients.

##### Microsoft clients

Microsoft clients stop using UPnP when the description lists an IGDv2 action, such as `GetListOfPortMappings`. For details, read issue
[#539](https://github.com/miniupnp/miniupnp/issues/539).

miniupnpd finds Microsoft clients by the HTTP `User-Agent:` header. The header contains "microsoft" (in any case) or "FDSSDP", for example:

```http
User-Agent: Microsoft-Windows/10.0 UPnP/1.0
```

#### NAT-PMP and PCP

| Option | Default | Description |
|--------|---------|-------------|
| `enable_pcp_pmp` | `no` | Turn NAT-PMP and PCP on. |
| `min_lifetime` | `120` | Shortest PCP mapping lifetime, in seconds. |
| `max_lifetime` | `86400` | Longest PCP mapping lifetime, in seconds. |
| `pcp_allow_thirdparty` | `no` | Allow the PCP THIRD_PARTY option for MAP and PEER. |

### Mappings

These options apply to the mappings of all frontends.

> [!NOTE]
> `lease_file` needs `--leasefile`.
> `lease_file6` needs `--leasefile` and `--ipv6`.

| Option | Default | Description |
|--------|---------|-------------|
| `lease_file` | none | File that keeps the mappings across a restart. |
| `lease_file6` | none | File that keeps the IPv6 pinholes across a restart. |
| `clean_ruleset_interval` | `0` | Seconds between removals of unused rules. `0` turns it off. 600 is a good value. |
| `clean_ruleset_threshold` | `20` | Remove unused rules only when there are more mappings than this. |

#### Permission rules

miniupnpd checks if a mapping is allowed. It reads the UPnP permission rules from `miniupnpd.conf`. UPnP, NAT-PMP and PCP use them for IPv4 only.
miniupnpd does not check IPv6 filters (upnp pinholes) against them.

A rule has this form:

```conf
(allow|deny) (external port range) IP/mask (internal port range) (optional regex)
```

> [!NOTE]
> The regex matches the description of the mapping. It needs `--regex`.

For each new mapping, miniupnpd evaluates the rules from top to bottom.
The first rule that matches decides: allow or deny.

If no rule matches, the mapping is allowed. So end your rules with a "catch all" deny rule.

Example:

```sh
allow 4662-4672 192.168.1.34/32 4662-4672
deny 0-65535 192.168.1.34/32 0-65535
allow 1024-65535 192.168.1.0/24 1024-65535
deny 0-65535 0.0.0.0/0 0-65535
```

With these rules:

- Hosts on the subnet 192.168.1.0/24 can map ports 1024 and above.
- The host 192.168.1.34 can map only ports 4662 to 4672.
- All other mappings are denied.

### Backends

> [!NOTE]
> `packet_log` needs `--firewall=pf` or `--firewall=ipf`.

| Option | Default | Description |
|--------|---------|-------------|
| `packet_log` | `no` | Log the packets in pf or ipf. |

#### netfilter (nftables and iptables)

> [!NOTE]
> These options need `--firewall=nftables` or `--firewall=iptables`.

| Option | Default | Description |
|--------|---------|-------------|
| `upnp_table_name` | `filter` | nftables table for the filter rules. |
| `upnp_nat_table_name` | `filter` | nftables table for the NAT rules. |
| `upnp_forward_chain` | `MINIUPNPD` (iptables)<br>`miniupnpd` (nftables) | Chain for the forward rules. |
| `upnp_nat_chain` | `MINIUPNPD` (iptables)<br>`prerouting_miniupnpd` (nftables) | Chain for the NAT rules. |
| `upnp_nat_postrouting_chain` | `MINIUPNPD-POSTROUTING` (iptables)<br>`postrouting_miniupnpd` (nftables) | Chain for the postrouting NAT rules. |
| `upnp_nftables_family_split` | `no` | Use the old IPv4 NAT family style in nftables. |

#### pf

> [!NOTE]
> These options need `--firewall=pf`.
> `quickrules` also needs `PF_ENABLE_FILTER_RULES` in `config.h`. Without
> `PF_ENABLE_FILTER_RULES`, `queue` applies only to the IPv6 pinholes.

| Option | Default | Description |
|--------|---------|-------------|
| `anchor` | `miniupnpd` | Anchor name in pf. |
| `queue` | none | ALTQ queue in pf. |
| `tag` | none | Tag name in pf. |
| `quickrules` | `yes` | Make the filter rules in pf quick. |

## Run

### Check that it works

Start miniupnpd in the foreground, with its log on the terminal:

```sh
miniupnpd -d -f /etc/miniupnpd/miniupnpd.conf
```

For more details, set `log_level=debug`.

On a LAN host, use `upnpc` from miniupnpc to find the router and to add a
mapping:

```sh
upnpc -s
upnpc -r 12345 tcp
upnpc -l
upnpc -d 12345 tcp
```

- `-s` shows the connection status and the public IP address.
- `-r` maps TCP port 12345 to this host.
- `-l` lists the mappings.
- `-d` deletes the mapping.

### Stop the daemon

As root:

```sh
kill `cat /var/run/miniupnpd.pid`
```

Or, if your Linux system uses `/etc/init.d/`:

```sh
/etc/init.d/miniupnpd stop
```

miniupnpd does not remove its rules when it stops. On Linux, the init script
and the systemd unit remove them. After a `kill`, read "Remove the rules" in
the section of your firewall.

### Signals

miniupnpd handles these signals:

| Signal | Action |
|--------|--------|
| `SIGUSR1` | Check the public IP address, and tell the clients that it changed (UPnP event, NAT-PMP and PCP announcements) |
| `SIGUSR2` | Rewrite the `lease_file`. Needs `LEASEFILE_USE_REMAINING_TIME` in `config.h`.<br>In a Tomato build: delete, load or save the mappings, as the files in `/etc/upnp/` ask |
| `SIGINT` | Send the SSDP byebye messages and stop |
| `SIGTERM` | Send the SSDP byebye messages and stop |
| `SIGPIPE` | Ignore |

miniupnpd has code to detect changes of the network interfaces (`bsd/ifacewatcher.c` and `linux/ifacewatcher.c`).

If that code does not work for you, send SIGUSR1 to miniupnpd when your public IP address changes.
