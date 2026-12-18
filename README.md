# ClipGuard (`omarchy-clipguard`)

An offline **Clipboard Secret-Leak Guard & Ephemeral Vault** plugin for **Omarchy 4 (Quattro)** (`omarchy-shell`).

ClipGuard watches your Wayland clipboard locally without network calls, detects accidentally copied API keys, tokens, private keys, and high-entropy credentials, displays a live amber/red auto-scrub countdown pill in the top bar, warns you if you focus a browser or chat app while a secret is still armed, and scrubs both the active clipboard and clipboard history (`cliphist` and Omarchy clipboard history) when the countdown expires or when triggered manually.

## Features

- **Two-Stage Offline Secret Detection (`bin/clipguard-watch`):**
  - **Stage 1 (High-Confidence Prefixes):** AWS (`AKIA`, `ASIA`), GitHub (`ghp_`, `gho_`, `github_pat_`), GitLab (`glpat-`), OpenAI (`sk-proj-`), Anthropic (`sk-ant-`), Stripe (`sk_live_`, `rk_live_`), Slack (`xoxb-`, `xoxp-`), PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`), and JWTs (`Bearer eyJ...` / `eyJ...` with validated JWT JSON headers).
  - **Stage 2 (Contextual + Shannon Entropy):** `.env` / assignment / connection-string patterns (`PASSWORD=`, `API_KEY=`, `SECRET=`, `TOKEN=`, `postgres://user:pass@`, etc.) that trigger only when the extracted token is at least 16 characters long with Shannon entropy `> 3.8` bits/char — ignoring placeholders like `your_api_key_here`.
- **Auto-Scrub & History Purge (`Service.qml`):**
  - Configurable countdown timer (default `30s`; presets `15s` / `30s` / `60s` / `120s`, adjustable `5s`–`300s`).
  - Rechecks the targeted Wayland selection before and after `wl-copy --clear` (preserving unrelated or replacement selections), reports history removal (`cliphist` and Omarchy clipboard history) separately, and keeps the warning active as a retryable failure if clearing is not confirmed.
- **Hyprland Danger-Zone Focus Alerts:**
  - Listens to Hyprland's `socket2.sock` `activewindow` events and emits a transient desktop notice (`omarchy-notification-send` / `notify-send`) when a secret is still armed and you focus a configured danger-zone window class (default: `chromium`, `firefox`, `helium`, `slack`, `discord`, `brave`, `chrome`, `zen`).
- **Ephemeral Scratch Vault (Max 3 Slots):**
  - Pin up to 3 masked secrets in `$XDG_RUNTIME_DIR/clipguard/` (`0700` directory, `0600` files encrypted with an in-RAM ephemeral session key, cleared on exit/logout) and re-copy once via `wl-copy --sensitive` (with `--paste-once` when supported).
- **Minimal Bar Pill & Keyboard-Navigable Panel (`BarWidget.qml` + `Model.js`):**
  - Minimal dimmed `🔑` indicator when idle; theme-aware amber (`🔑 28s`) and urgent red (`🔑 10s`) countdown pill when armed; `⚠` status badge if `wl-paste` or Wayland is unavailable.

## Requirements

- **Omarchy 4 (Quattro)** (`omarchy-shell` / Quickshell + Hyprland)
- **Python 3** (standard library only, no pip packages required)
- **`wl-clipboard`** (`wl-paste` and `wl-copy`)
- *Optional:* `cliphist` (for `cliphist` history purging)
- *Optional:* `omarchy-notification-send` or `notify-send` (`libnotify`) for danger-zone focus alerts
- Runs strictly under your unprivileged user session; no elevated privileges are required.

## Installation

### From Git via Omarchy CLI

```sh
omarchy plugin add https://github.com/SonataOfSin/omarchy-clipguard.git --enable
```

If you fork or customize the plugin ID in `manifest.json`, update `moduleName` in `BarWidget.qml` to match your `manifest.json` `id`.

### Manual / Local Installation

Place a local checkout of this repository at `~/.config/omarchy/plugins/io.github.sonataofsin.clipguard`, then rescan and enable:

```sh
omarchy-shell shell rescanPlugins
omarchy plugin enable io.github.sonataofsin.clipguard
```

### Placement & Removal

```sh
# Move the bar widget to another section (left, centerBegin, centerEnd, tray, right)
omarchy bar move io.github.sonataofsin.clipguard --section right

# Toggle the panel via IPC / Hyprland keybind
omarchy-shell shell toggle io.github.sonataofsin.clipguard '{}'

# Remove plugin
omarchy plugin remove io.github.sonataofsin.clipguard
```

## Keyboard Navigation & Controls

- **Bar Pill:**
  - **Left-click:** Open/close the ClipGuard panel.
  - **Right-click (when armed):** **Wipe Now** immediately.
  - **Middle-click:** Retry clipboard watcher if offline.
- **Inside Popup Panel:**
  - `j` / `k` or `↓` / `↑` — Move selection cursor
  - `h` / `l` or `←` / `→` — Adjust auto-scrub timeout (`±5s`) or toggle danger-zone alerts when focused
  - `Enter` / `Space` — Execute selected action (**Wipe Now**, **+30s**, **Pin to Ephemeral Vault**, **Keep Once**, **Ignore Rule**, **Copy Once (Sensitive)**, or setting toggle)
  - `x` / `Delete` — Unpin the highlighted ephemeral vault slot
  - `Tab` / `Shift+Tab` — Switch to adjacent bar panels
  - `Esc` — Close panel

## Security & Privacy Model

1. **Never pass secrets in CLI `argv`:** All clipboard reads, scans, `cliphist decode`/`delete`, and `wl-copy --sensitive` writes stream over `stdin`/`stdout` pipes so secrets never appear in `/proc/<pid>/cmdline`.
2. **Non-blocking QML UI + 256 KiB cap:** Scanning and SHA-256 hashing run asynchronously in `bin/clipguard-watch`; inspected payloads are strictly capped at `262144` bytes (256 KiB).
3. **Zero raw secrets on persistent disk or QML IPC:** `clipguard-watch` emits only `ruleId`, `label`, `maskedPreview`, `hash` (SHA-256), and `detectedAt`. Only non-secret preferences (`timeoutSeconds`, `dangerZoneAlerts`, `dangerZoneClasses`, `ignoredRules`) are stored in `~/.local/state/omarchy/clipguard.json`.
4. **Encrypted ephemeral runtime vault:** Pinned slots in `$XDG_RUNTIME_DIR/clipguard/` (`0700` dir, `0600` files) are encrypted with a per-process 256-bit random session key held solely in RAM and are unlinked on exit/logout.
5. **QML plain-text rendering:** All `Text` elements render with `textFormat: Text.PlainText` to prevent QML rich-text injection from clipboard-derived strings.

## Verification & Tests

Run the offline unit test suites:

```sh
python3 -m unittest discover -s tests -p "test_*.py" -v
node --test tests/test_model.js
```

Validate the Omarchy plugin manifest and QML syntax:

```sh
omarchy plugin validate .
qmllint -I "$OMARCHY_PATH/shell" Service.qml BarWidget.qml
```

## License

MIT — see [LICENSE](LICENSE).
