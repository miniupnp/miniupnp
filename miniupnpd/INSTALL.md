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
| Linux/[nftables](https://netfilter.org/projects/nftables/) | Most Linux distributions | [Linux/netfilter nftables](#linuxnetfilter-nftables) |
| Linux/[iptables](https://netfilter.org/projects/iptables/) (legacy) | [FreshTomato](https://github.com/FreshTomato-Project/freshtomato-arm/blob/arm-master/release/src-rt-6.x.4708/router/Makefile), [AstLinux](https://github.com/astlinux-project/astlinux/blob/master/package/miniupnpd/miniupnpd.mk) | [Linux/netfilter](#linuxnetfilter) |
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

## \*BSD/pf

### To Build and Install :

- first use `./configure`
  For more details about options :
  ```sh
  ./configure -h
  ```
  then edit `config.h` to fine tune to your preferences.
- use BSD make to compile.
- add "`rdr-anchor miniupnpd`" or/and "`anchor miniupnpd`" lines to `/etc/pf.conf`
  (Since OpenBSD 4.7, `rdr-anchor` lines are no longer used and should be
  removed, leaving only the anchor lines).
- some FreeBSD users reported that it is also necessary for them
  to explicitly allow udp traffic on 239.0.0.0/8 by adding the two following
  lines to `/etc/pf.conf` :
  ```
  pass out on $int_if from any to 239.0.0.0/8 keep state
  pass in on $int_if from any to 239.0.0.0/8 keep state
  ```
- don't forget to "`pfctl -f /etc/pf.conf`"
- you can check your modifications are taken into account with
  "`pfctl -s nat`" and "`pfctl -s rule`". Look for the "`rdr-anchor miniupnpd`"
  (if applicable) and/or "`anchor miniupnpd`" lines.
- OpenBSD users may need to add a `multicast_host=` line to `/etc/rc.conf.local`
  see `$man 8 netstart`
- install as root using :
  ```sh
  make install
  ```
  or
  ```sh
  PREFIX=/usr/local make install
  ```
- run as root : The daemon needs rights to modify pf rules.

## \*BSD,\*Solaris/ipf

configure tries to detect whether ipf or pf should be
used. If it fails, you can use `./configure --firewall=ipf`
Installation steps are almost the same as with pf.

\*Solaris users would be interested in reading informations from :
https://web.archive.org/web/20110506013706/http://blogs.sun.com/avalon/category/IPFilter

## macOS/ipfw

- To enable non standard compilation options,
  ```sh
  ./configure -h
  ```
- use either '`bsdmake -f Makefile.bsd`' (if available) or '`make`' to build

## macOS/pf

Starting with Mac OS X 10.7 Lion, pf replaced ipfw as the macOS firewall.
also bsdmake is not available anymore.
Make sure you have installed the Xcode command line tools (from the
Xcode Preferences menu or using '`xcode-select --install`' command)

You need to download xnu sources : https://opensource.apple.com/tarballs/xnu/
- If version of xnu >= 4570,
  ```sh
  ./configure
  ```
  Then edit `config.h`, adding line "`#define PFVAR_NEW_STYLE`" to it.

```sh
INCLUDES="-I.../xnu/bsd -I.../xnu/libkern" make
```

## Linux/netfilter

### To build and install :

- make sure you have libiptc available on your system :
  if you are using debian :
  ```sh
  apt-get install iptables-dev
  ```
  or
  ```sh
  apt-get install libxtables-dev libiptc-dev
  ```
  Other useful debian packages : libmnl-dev, libnetfilter-conntrack-dev.
  Some versions of the iptables-dev package don't include the
  necessary files : read "how to get libiptc with its headers on debian" below.
  In anycase, libiptc is available in iptables sources packages
  from http://netfilter.org
- You should also have libcap/libcap-ng for privilege dropping:
  ```sh
  apt-get install libcap-ng-dev
  ```
  And libuuid to generate uuid at runtimes for events:
  ```sh
  apt-get install uuid-dev
  ```
- edit and run `netfilter/iptables_init.sh` shell script.
  This script must allways be run before the daemon
  to set up initial rules and chains.
- Build and edit the `config.h` file
  ```sh
  ./configure
  vi config.h
  ```
- Build the daemon
  ```sh
  make
  ```
  If not using iptables from your system,
  ```sh
  ./configure --iptablespath=/path/to/iptables-1.4.1
  make
  ```
- install as root using :
  ```sh
  make install
  ```
- A miniupnpd script should be installed to `/etc/init.d`
  and the configuration files to `/etc/miniupnpd`
- anytime, you can use the `netfilter/iptables_flush.sh`
  script to flush all rules added by the daemon.
- after killing the daemon, you can get back to
  iptables initial state by running the `netfilter/iptables_removeall.sh`
  script. Don't forget to edit the script to your convenience.

NOTE: a `/etc/init.d/miniupnpd` script will be installed.
If it suits you, you can use is with start, stop or restart argument (as root).

```sh
/etc/init.d/miniupnpd restart
```

### How to get libiptc with its headers on debian :

(Note: that should be useless now that `netfilter/tiny_nf_nat.h` is included)
- Use apt-get to get sources :
  ```sh
  apt-get source iptables
  ```
  you should then have an `iptables-x.x.x/` directory.
- configure and compile :
  ```sh
  cd iptables-x.x.x/
  ./configure --enable-static
  make
  ```
- it is now possible to compile miniupnpd using the following command :
  ```sh
  ./configure --iptablespath=/path/to/iptables-x.x.x
  make
  ```

## Linux/netfilter nftables

install the required development libraries. For debian :

```sh
apt-get install libnftnl-dev libmnl-dev
```

Also useful :

```sh
apt-get install libnetfilter-conntrack-dev
apt-get install libcap-ng-dev
apt-get install uuid-dev
```

To build :

```sh
./configure --firewall=nftables
make
```

see :
- https://miniupnp.tuxfamily.org/forum/viewtopic.php?p=4370
- https://github.com/miniupnp/miniupnp/pull/114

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
