<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/icon.webp">
    <img src="docs/icon-dark.webp" width="92" height="92" alt="PwnagotchLink">
  </picture>
</p>

<h1 align="center">PwnagotchLink</h1>

<p align="center">
  <strong>Your Pwnagotchi, live on your iPhone.</strong><br>
  Check its status, browse handshakes and change settings from the app.<br>
  <a href="https://discord.gg/Y6KWAsBdeC">Join Discord to get the TestFlight invite.</a>
</p>

<p align="center">
  <a href="https://github.com/tiimjcb/pwnagotchlink-plugin/releases"><strong>Install the latest release</strong></a><br>
  <sub>Beta &nbsp; · &nbsp; iOS (26.4+)&nbsp; · &nbsp; Pwnagotchi 2.9.5.8 or later</sub>
</p>

<p align="center">
  <a href="https://github.com/tiimjcb/pwnagotchlink-plugin/actions/workflows/ci.yml?query=branch%3Adevelop"><img src="https://github.com/tiimjcb/pwnagotchlink-plugin/actions/workflows/ci.yml/badge.svg?branch=develop" alt="Development CI status"></a>
  <a href="#beta-testing"><img src="https://img.shields.io/badge/status-beta-orange" alt="Status: beta"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="https://discord.gg/Y6KWAsBdeC"><img src="https://img.shields.io/badge/Join%20Discord-5865F2?style=for-the-badge&amp;logo=discord&amp;logoColor=white" alt="Join Discord"></a>
</p>

<p align="center">
  <img src="docs/dashboard.webp" width="28%" alt="Live dashboard with session and device metrics">
  &nbsp;
  <img src="docs/live-activity.webp" width="28%" alt="Live Activity on the iPhone Lock Screen">
  &nbsp;
  <img src="docs/config.webp" width="28%" alt="Pwnagotchi configuration editor">
</p>

<p align="center">
  <a href="#beta-testing">Beta testing</a> &nbsp; · &nbsp;
  <a href="#version-compatibility">Compatibility</a> &nbsp; · &nbsp;
  <a href="#installation">Installation</a> &nbsp; · &nbsp;
  <a href="https://github.com/tiimjcb/pwnagotchlink-plugin/releases">Releases</a> &nbsp; · &nbsp;
  <a href="config.toml">Configuration</a> &nbsp; · &nbsp;
  <a href="#support">Support</a> &nbsp; · &nbsp;
  <a href="LICENSE">MIT license</a>
</p>

## Features

- Live status, system metrics and logs.
- Handshake browsing, downloads and GPS tagging.
- Configuration editing and remote power controls.
- Notifications and Live Activities with PwnagotchLink Premium.

## Beta testing

PwnagotchLink is currently in beta. Join [Discord](https://discord.gg/Y6KWAsBdeC)
to get the TestFlight invite and install the iOS app through TestFlight.

Download `pwnagotchlink.py` from the most recent **pre-release** on the
[releases page](https://github.com/tiimjcb/pwnagotchlink-plugin/releases), identified
by a `vX.Y.Z-test.N` tag. Use the plugin version recommended for your TestFlight
build, then follow the installation steps below. GitHub's “Latest” label refers
to stable releases, so select the beta pre-release explicitly.

Report problems through [GitHub Issues](https://github.com/tiimjcb/pwnagotchlink-plugin/issues)
using the bug report template. Include the app, plugin and Pwnagotchi versions,
reproduction steps and relevant redacted logs.

## Version compatibility

The iOS app and plugin have independent version numbers: they do not need to
match. Compatibility depends on the API features supported by each version.

- Check the release notes for your iOS build and plugin version before updating.
  Any required minimum version or coordinated update should be stated there.
- For TestFlight builds, use the beta plugin version recommended in the release
  notes or on [Discord](https://discord.gg/Y6KWAsBdeC). Do not assume that the
  newest plugin pre-release is compatible with every older TestFlight build.
- Plugin contributions must preserve existing API contracts. Any necessary
  breaking change must document the affected iOS versions and migration plan
  before it is merged; see [CONTRIBUTING.md](CONTRIBUTING.md).

A verified version-by-version compatibility table is not available yet. If you
are unsure which versions to use together, ask on Discord and include your iOS
app version/build and full plugin version (including any `-test.N` suffix).

## Installation

Pwnagotchi **2.9.5.8 or later** is required. If the running version is too old or cannot be verified, the plugin stays inactive and logs a warning.

1. Download `pwnagotchlink.py` from [the releases page](https://github.com/tiimjcb/pwnagotchlink-plugin/releases) (choose the beta pre-release described above while beta testing) and copy it to your Pwnagotchi's custom plugins directory.
2. Add the following to `/etc/pwnagotchi/config.toml`:

   ```toml
   [main.plugins.pwnagotchlink]
   enabled = true
   allow_pwnagotchlink_pairing = true
   local_mode = false  # Set true to disable outgoing PwnagotchLink API requests
   ```

3. Restart Pwnagotchi, then add it in the iOS app using its hostname or IP address.
4. Disable pairing from the app once connected, or set `allow_pwnagotchlink_pairing = false` and restart Pwnagotchi.

Enable pairing only during setup: a new pairing replaces the previous one. Keep the Pwnagotchi web interface on a trusted local network.

The plugin runs in Pwnagotchi's Python environment and requires Flask, Flask-WTF, tomlkit and cryptography. Scapy adds capture metadata; PiSugar is optional.

## Configuration

See [config.toml](config.toml) for the available options. Add only the plugin settings to your existing file.

Changes are written only to `/etc/pwnagotchi/config.toml`. Avoid editing it with another tool during a save. The plugin keeps the previous five versions alongside the file, starting with `config.toml.pwnagotchlink.bak` (newest) through `.bak.4` (oldest). These backups contain credentials. Keep a separate backup before editing sensitive settings.

Sensitive changes require an app that lists the affected settings for confirmation. Older clients can still save ordinary changes.

| Option | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Enable the plugin. |
| `allow_pwnagotchlink_pairing` | `false` | Allow the app to pair. Enable temporarily during setup. |
| `local_mode` | `false` | Disable outgoing PwnagotchLink API requests. Local features remain available. |
| `handshakes_dir` | automatic | Override the capture directory from `bettercap.handshakes`. |

## Support

[Join the PwnagotchLink Discord](https://discord.gg/Y6KWAsBdeC) for community support and access to the TestFlight beta.

Contact [contact@pwnagotch.link](mailto:contact@pwnagotch.link). Include your app, plugin and Pwnagotchi versions, plus the steps to reproduce the issue.

## Credits

Built for [Pwnagotchi by jayofelony](https://github.com/jayofelony/pwnagotchi), based on the original project by evilsocket.

## License

[MIT](LICENSE)
