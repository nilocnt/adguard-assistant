# AdGuard Assistant

An unofficial GNOME Shell extension for controlling AdGuard CLI from the
desktop panel, with a GTK/libadwaita preferences window.

This is a GNOME Shell port of **AdGuard UI for Linux** by its authors:
<https://github.com/dominik-najberg/AdGuard-UI-Linux>. It is not made by,
affiliated with, or endorsed by AdGuard Software Ltd.

## Requirements

- GNOME Shell 45 or newer (the versions listed in `metadata.json`).
- AdGuard CLI installed and configured separately.
- Python 3 with SQLite support for browser certificate-store inspection and
  local activity/filter database views.

The extension does not bundle AdGuard CLI, Python, or other executables. It
invokes the installed AdGuard CLI for its operations. Clipboard access happens
only after the user presses a copy button.

## Install from source

Copy this directory to:

```text
~/.local/share/gnome-shell/extensions/adguard-assistant@nilocnt
```

Then enable it with GNOME Extensions or:

```sh
gnome-extensions enable adguard-assistant@nilocnt
```

On Wayland, log out and back in if GNOME Shell does not discover a newly
installed extension.

## Development

Run the unit/robustness tests:

```sh
npm test
```

Check JavaScript syntax:

```sh
npm run check
```

The repository includes the GNOME Shell Extensions ESLint configuration:

```sh
npm ci
npm run lint
```

The lint command currently reports style/documentation debt in the ported
codebase; it is available for review but is not yet a CI gate. Do not apply
bulk automatic fixes without reviewing the resulting changes.

Build an EGO-compatible archive (files are at the archive root):

```sh
npm run package
```

The archive is written to `dist/adguard-assistant@nilocnt.zip`. Development
dependencies, tests, and repository documentation are excluded; the GPL
license is included.

## License and attribution

This extension is distributed under **GPL-3.0-or-later**. See `LICENSE`.
It ports logic and wording from AdGuard UI for Linux; attribution and license
notices are included in the source files. AdGuard CLI and its components remain
the property of their respective authors and are subject to their own licenses.
