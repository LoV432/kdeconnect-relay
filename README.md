# kdeconnect-relay

Links KDE Connect devices through a server with a fixed address, so they don't depend on LAN
discovery. The official apps are used unmodified: nothing extra is installed on the devices.

One file, no dependencies, runs on Node 22+ or Bun.

## Requirements

- The server and every device can reach each other **in both directions**, for example over
  Tailscale. KDE Connect never opens a connection to a server by itself: it announces itself
  over UDP and waits to be contacted. A device behind a one-way proxy or NAT cannot be linked.
- TCP 1716-1764 and UDP 1716 open both ways.
- KDE Connect is not running on the server (same ports).
- Each device has its own address. Two devices behind the same IP cannot be linked to each other.

## Setup

1. `touch devices.txt`, then `node relay.mjs` (or `bun relay.mjs`).
2. On each device, add the server under *Add devices by IP* and refresh. On Linux this is
   `customDevices=<server ip>` under `[General]` in `~/.config/kdeconnect/config`.
   On Tailscale, use the server's Tailscale IP, not its LAN IP.
3. The relay logs `ignored unapproved device <id> (name)`. Put the IDs in `devices.txt`
   (see `devices.example.txt`) and restart it.
4. Pair as usual. Existing pairings keep working.

Options: `--devices <file>`, `--state <file>`, `--bind <ipv4>`.

To run it as a service, see `kdc-relay.service`.

## How it works

1. A device announces itself to the relay, which remembers its address.
2. The relay tells device A that B is available at the relay's address, on a port reserved for B.
3. A connects there; the relay connects to B and pipes bytes between them.
4. File transfers use extra connections on ports 1739-1764. The relay picks the sender: the
   peer of the receiver that sent something most recently.

It remembers which address and direction worked last, and retries every few seconds for 15
minutes after a link drops, because devices often change network without announcing it.

## Security

- TLS runs end to end between the devices, which pin each other's certificates when paired.
  The relay cannot read or alter traffic. It does see which devices are online, when, and how
  much they send.
- Announcements are not authenticated. Someone who knows an approved device ID can disrupt its
  links, but not read them or pose as a paired device.

## Phone behind a VMess proxy

A proxy such as VMess cannot carry connections back to the phone. Running Tailscale inside it
can: `sing-box-phone.example.json` is a profile for the sing-box app that does this. It needs
sing-box 1.15 (beta in December 2026).

## Troubleshooting

| Log | Meaning |
|---|---|
| `did not connect back` | The device did not react to UDP 1716. Occasional ones are normal; the relay then tries the other direction |
| `cannot reach ... on TCP 1716` | The server cannot connect to that address |
| `no sender found for a transfer` | The server cannot connect back to the device sending the file |
| `both devices are behind ...` | They share one IP |

- On Android, KDE Connect must not be excluded from the VPN (split tunneling).
- Cloned Linux installs share one KDE Connect ID. Move `certificate.pem`, `privateKey.pem` and
  `trusted_devices` out of `~/.config/kdeconnect` on one of them to give it a new one.

## Tests

`npm test` runs the relay against four simulated devices on loopback, with real TLS and the
apps' rate limits. It needs Python 3 and `openssl`, takes about two minutes, and uses the same
ports as a running relay. To run it next to one:

```sh
sudo unshare -n sh -c "ip link set lo up; exec sudo -u $USER python3 test_relay.py $(command -v node)"
```
