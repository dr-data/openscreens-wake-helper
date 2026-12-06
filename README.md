# OpenScreens Wake Helper

An optional, small Wake-on-LAN relay for OpenScreens on iOS and macOS. It runs
on an **always-on** Windows, Linux, or macOS computer on the same network as
the computer to wake. The helper sends a magic packet only to explicitly
configured targets. OpenScreens then connects using its existing SSH or
screen-sharing settings; the helper does not accept shell commands, proxy
connections, unlock disks, or know your SSH credentials.

A sleeping or powered-off computer cannot run a service to wake itself. If
every computer on that network is asleep, use a router or another always-on
device that can send Wake-on-LAN. Wake behavior depends on the target's
hardware, firmware, operating system, network interface, power state and
network topology. A `202` response means packets were sent, not that the
target woke or that login is ready.

## Build

Install Go 1.21 or newer, then on the helper machine:

```sh
git clone https://github.com/dr-data/openscreens-wake-helper.git
cd openscreens-wake-helper
go build -o wake-helper .
./wake-helper init
```

On Windows use `go build -o wake-helper.exe .` and `.\wake-helper.exe init`
in PowerShell. Use a dedicated directory writable only by the account running
the helper. Initialization refuses to overwrite existing files and creates a
TLS certificate, private key, random token and empty configuration. The printed
SHA-256 value is the DER certificate fingerprint used by OpenScreens.

On macOS, use a current Go release. If an older Go toolchain produces a binary
that macOS refuses to launch, build with
`CGO_ENABLED=1 go build -ldflags=-linkmode=external -o wake-helper .` and apply
a local ad-hoc signature with `codesign --force --sign - wake-helper` before
running it.

Edit `config.json`. Replace the example MAC address with the target network
adapter's address and set the broadcast to the target subnet's broadcast; the
limited broadcast `255.255.255.255` is the default. The helper currently
accepts IPv4 broadcast addresses ending in `.255` only. Each allowed pair must
be listed explicitly. There is no default target.

```json
{
  "listen": "192.168.1.10:5912",
  "certificate": "server.crt",
  "privateKey": "server.key",
  "tokenFile": "token.txt",
  "targets": [
    {"macAddress": "02:11:22:33:44:55", "broadcastAddress": "255.255.255.255"}
  ]
}
```

The example IP and MAC are placeholders. Set `listen` to a **private IP of the
always-on helper**, not the sleeping computer. Bind only on a trusted LAN or a
private VPN interface, and restrict incoming connections with a firewall. Do
not expose the helper or its token directly to the public internet. A private
VPN must be able to reach the helper; the wake packet is sent on its local
network. `server.key` and `token.txt` are secrets: restrict file permissions
and backups. On Windows, restrict the directory with NTFS ACLs; Unix mode bits
do not establish Windows ACLs. Never commit the generated files.

Run `./wake-helper` (Windows: `.\wake-helper.exe`) from that directory. For
automatic startup, run this exact executable under a dedicated unprivileged
account using your platform's service manager (systemd, launchd, or Windows
Task Scheduler), with the working directory set to the configuration directory.
Keep the helper machine awake and reachable. The helper starts with loopback
only and refuses to start until at least one target is configured.

Editable starting points are provided in [`examples/linux`](examples/linux),
[`examples/macos`](examples/macos), and [`examples/windows`](examples/windows).
Review the paths and account permissions before installing them. The macOS and
Windows examples start at user login; they do not run before login or bypass
disk encryption. A systemd service can start at boot if its configuration and
keys are available, subject to the machine's disk encryption and network state.

## Connect OpenScreens

1. Configure Wake-on-LAN on the **target** in firmware and its network adapter;
   ensure its power and network support wake from the desired sleep state.
2. In the saved computer's advanced connection options, turn on the network
   wake helper. Enter the target MAC, `https://<helper-private-address>:5912`,
   broadcast address, printed certificate fingerprint, and the contents of
   `token.txt`. The app stores the token in Keychain. On macOS use Edit
   Computer's Wake-on-LAN and helper settings.
3. From a disconnected terminal, choose **Wake Computer**. Once the target is
   ready, choose **Retry Connection**. Screen-sharing sessions also offer their
   existing wake action. SSH authentication and host-key verification are
   unchanged. Depending on firmware, wake may take longer than a single retry.

The HTTPS API is compatible with OpenScreens `POST /v1/wake`, a bearer token,
and a JSON body containing `macAddress` and `broadcastAddress`. Requests are
bounded, require the token and must match a configured pair. The helper rate
limits wake requests and does not report the target as online. Its self-signed
certificate is intended for the app's pinned-certificate client; replacing the
certificate requires updating the fingerprint in each app.

## Verification

`go test -race ./...` checks packet construction, authentication, allowlisting,
TLS request handling and initialization. Test on your own network before
relying on wake: run the helper on an always-on host, put a configured target
into a supported sleep state, send a wake request, and verify the real machine
wakes and accepts its normal login. No software-only test can prove a specific
network adapter or firmware supports wake.
