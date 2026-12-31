# shadowStable

[简体中文](../README.md) · [繁體中文](README.zh-Hant.md) · English · [Русский](README.ru.md)

**Monitor public IP changes from the macOS menu bar, including unexpected changes to your proxy’s exit IP.** With automatic force quit and the mismatch rule enabled, shadowStable can try to close the apps you authorize as soon as it confirms that the IP or region is outside your allowed list.

Suppose you want **Claude Code** to use only the fixed public IP of your company’s proxy. Your proxy might reconnect through another exit, or your Mac might switch from office Wi-Fi to a phone hotspot. Background monitoring rechecks the IP when the network path changes or your Mac wakes. Periodic checks can catch a proxy IP change even on the same Wi-Fi. A confirmed mismatch can trigger action without waiting for all 22 checks.

![Protection view showing the public IPv4 address, baseline comparison and 22 checks in five groups including Claude connectivity](images/overview-en.png)

Protection separates the current exit IP from the last full check. Expand **Protection status** to see background monitoring, automatic force quit, rules, targets, last successful quick check and login item status. Screenshots use synthetic data.

> **Fresh installs start in monitoring mode.** Checks can contact third parties on first launch. Force quitting can lose unsaved work. An app may send traffic before it closes.

## Choose which apps to protect

**Claude Desktop** and **Claude Code (CLI)** have separate switches. You can also add other apps and command-line tools.

![Protected apps in dark mode with separate switches for the Claude desktop app and Claude Code CLI](images/targets-en.png)

1. **Verify the connection.** On a trusted network, open **Protection** and run a network check. Review the public IPv4 address and routing results.
2. **Select your apps.** In **Protected apps**, enable only the apps you authorize shadowStable to force quit. For Claude Code alone, keep the Claude desktop entry and switch it off.
3. **Set the rule.** In **Guard rules**, enter the allowed IP addresses or regions and enable the mismatch rule. Save your work before turning on **Automatic force quit**.

Open **Latest action** after a rule triggers, or choose **Actions** in History. **Signal delivery and confirmed exit are separate results.** Unconfirmed exits are labeled explicitly.
<details>
<summary>How to release a lock after the network recovers</summary>

Choose an unlock policy in **Guard rules**. **Check each cause** is the default. It verifies the original issues and current exit. Select **Recheck network** or wait for the next scheduled check while monitoring is active. **Strict** requires a passing full check. **Manual only** keeps the lock until you release it. The app never reopens protected apps automatically.

With monitoring and automatic recovery enabled, a lock caused solely by core service connection failures can be rechecked after about 15 and 60 seconds, even after protected apps exit. Only a full check that meets the unlock policy can release this lock. The menu bar launch shortcut also requires a valid check from the last 60 seconds. If it expires, select **Check network**.

Enable **Public UDP is blocked by policy** only if your gateway restricts public UDP. In cause-based mode, a return to an approved address can clear after two matching main-site readings, subject to the IP and region rules and all other checks. With this option enabled, a STUN timeout alone can also be accepted under those conditions. UDP remains unverified. A previously confirmed leak must pass its own check.

</details>


## Alerts, history and local AI

Use **History** to filter checks by source, review IP changes and export CSV or JSON. Open an entry to read longer notes.

Risk flags and the trust score are shown separately. An incomplete check means there was too little data. Only flags reported by a source are listed as detected.

**Local AI review** exports a redacted summary for an offline model of your choice. The app does not call a model or upload the summary.

Manage on-screen alerts for all 22 checks in Preferences, or expand a group in Protection and select the bell next to a check. Set warnings, informational results and failures independently to Default, Ignore or Pin alert. For timed checks, you can pin slow results, for example when Claude core latency exceeds 500 ms. Missing timings never trigger a threshold.

Ignoring a check changes its presentation only. The original verdict, system notifications and protection rules remain in effect. When all warnings are muted, History shows the count and keeps the original result in the details. Warnings about core services or a measured UDP/TCP exit mismatch remain visible.

With monitoring active and no pending alerts, a green pulse in a shield means automatic protection is on. A green check in a ring means monitoring only. IP changes, baseline mismatches and lockouts are shown separately.

Blue indicates verification in progress. A gray shield means the IP is pending or the last reading expired. Locks and independent risk alerts take priority. The current IP follows the latest sample, even when an older full check finishes later. You can still choose an older address explicitly from History.

<details>
<summary>See alert settings, timing thresholds and a sample local AI summary</summary>

![Display options and a duration threshold for the UDP check](images/alerts-en.png)

In Preferences, open **Local AI review**. Preview the summary and save it in a local folder without cloud sync. If saving fails, you can retry. The summary includes raw check statuses from the latest report and trends from up to 20 recent records. It excludes IP addresses, timestamps, paths, app names, notes and raw responses. Give only this file to a tool you have verified runs offline. The app never invokes a model, uploads the summary or acts on recommendations. Clearing history leaves exported files intact.

![Preview of a sanitized summary for an offline model](images/local-ai-en.png)

</details>

<details>
<summary>Interpreting UDP timeouts and Stripe payment checks</summary>

- **UDP exit** compares the public IPv4 address returned by STUN with the address observed over HTTPS in the same check. A timeout alone cannot confirm a gateway block or a UDP leak.
- **Stripe payments** shows how many of the two payment hosts responded. In **Guard rules**, enable **Daily use without payments** to treat Stripe failures as informational when all six core hosts respond. Turn it off and run a full check before subscribing or adding a card.

</details>

## Installation

Requires **a Mac with Apple Silicon and macOS 14 or later**. The download is signed ad hoc and has not been notarized by Apple. macOS may block the first launch. You can also build from trusted source using the steps below.

**Downloads and updates**　Get the Apple Silicon DMG from [GitHub Releases](https://github.com/Shadow-0X/shadowStable/releases/latest) or choose **Check for Updates** in the menu bar. Automatic checks are off by default and run at most once a day when enabled. GitHub sees your public IP. Settings and reports stay on your Mac.

On 1.3.13 (21) or earlier, download the DMG from the release page. Before upgrading, save your work, close protected apps, back up the old version and quit shadowStable from the menu bar. **Protection stops between quitting and relaunching shadowStable.**

Open the DMG and drag shadowStable to Applications. Confirm replacement if prompted, eject the disk image, then launch shadowStable from Applications.

Building requires Swift 6. There are no third-party package dependencies.

```bash
./scripts/test.sh
./scripts/build_app.sh --dmg
```

The app and DMG appear in `dist/`. Omit `--dmg` to build just the app.

<details>
<summary>Build options, existing settings and manual force quit</summary>

On a fresh install, monitoring is on and automatic force quit is off. The app does not import data from a separate directory used by an older version. Avoid copying old settings manually. **If existing settings in the same data directory enable automatic force quit, your rules can close selected apps as soon as shadowStable starts.** A missing, empty or unreadable target list in those settings does not authorize force quit for the default apps. Review and select your targets again.

**To upgrade to 1.3.19 (27)**, choose **Quit** in the menu bar. Closing a window usually leaves the previous version running. Replace the app at its original path, then verify the version in **About shadowStable**, the login item and protection status.

Use `--output-dir DIR` for a fresh output location. Add `--install` to also install at `/Applications/shadowStable.app`. The script refuses to overwrite either copy. Tests run offline by default. The independent flags `--device` and `--live` allow machine-specific checks and external probes respectively. See `./scripts/test.sh --help` for the separate login plist and child termination tests.

If the login item is unreadable or points to another copy of the app, Settings shows a warning and leaves the existing item in place.

Adding a target enables it immediately. If the window or menu bar reports unsaved settings, retry in the main window. Until then, your changes apply only to this session. Restarting may restore earlier permissions and rules.

**Save your work before a manual force quit.** Both the main window and the menu bar list enabled targets, warn about losing unsaved work and ask for confirmation. Cancel is the default. If the list or any enabled state has changed by the time you confirm, the request is rejected. Automatic protection still acts immediately when its rules trigger, without prompting.

</details>

## Limits of protection

shadowStable reports the public IP its checks use. An app with its own proxy or a different routing rule may use a different exit IP.

With background monitoring enabled, a network path change or wake triggers a quick check. Force quitting solely because of an outage or unreachable IP services is a separate option, off by default. shadowStable leaves the network, DNS, proxy and routing settings unchanged.

With monitoring on, a stable exit IP and no pause or lock, shadowStable can recheck two kinds of warnings. It retries only failed core hosts after about 15 seconds and queries the primary risk database after about 30 seconds if flags were incomplete. Each gets at most one retry per full check. History keeps the original result, failed hosts and recheck outcome. A targeted recheck cannot release a lock or authorize a launch shortcut. Confirmed high risks still trigger the configured rules.

<details>
<summary>Timing, false positives and exit confirmation</summary>

Background monitoring checks at the interval you set in minutes and immediately on network path changes or wake. Turning it off stops those checks and all scheduled guard checks. If automatic force quit is enabled, manual and startup checks can still close selected apps under your rules.

With protection, monitoring and an applicable rule active, the app looks for selected processes locally about once a second if a command-line target is enabled. With only GUI apps selected, idle scans run about every 5 seconds. Extra IP checks every second require at least one enabled rule for high risk, an outage or a mismatch. The mismatch rule also needs a baseline IP or an allowed region. Without a usable rule, monitoring keeps its usual interval in minutes and skips the extra checks.

Turning protection on checks existing targets once, even when continuous monitoring is off. After about 1.5 seconds of waiting for the optional site confirmation, the app can begin a full check in parallel. Its results cannot trigger a mismatch action while confirmation is pending.

While a selected process is running, extra IP checks run about once a second and use more data and power. A pending quick check or optional site confirmation skips the next network poll. Full checks don’t block new quick checks.

With protection active, the primary source has about 1.5 seconds. The app queries three backups in parallel if the primary fails or remains silent for one second. A valid primary answer within its budget wins. Backups get about 1.5 seconds, for a combined timeout of about 2.5 seconds. Slow responses may therefore cause three extra requests. Without protection, the two budgets are 3.5 and 4 seconds. The optional `claude.ai` recheck (4.5-second timeout), full checks, scheduling and pending requests can add delays. There is no guaranteed response time.

A confirmed IP or region mismatch can trigger an immediate force quit under your rules. Timeouts or missing data leave the result unknown. Force quit for an outage or loss of access to all quick check services requires a separate opt-in. With that rule on, short timeouts can cause false alarms on slow networks.

An unexpected page or an IPv6-only response alone does not trigger the outage rule. The high-risk rule still applies when a full check confirms a restricted region. Independent apps require separate authorization.

**To exclude a target, keep its entry and disable it.** Deleting the entry or restoring defaults removes the exclusion for any disabled entry that disappears. Matching child processes may then be terminated along with a protected parent.

**False positives can cost you unsaved work.** Split routing and inaccurate location data can trigger a rule. Matching helper processes under your account may also be terminated. The relaunch guard checks the identity of a GUI app after macOS reports its launch. With monitoring and the relaunch guard enabled, local scans also enforce high-risk and outage locks on selected command-line processes about once a second, even during a network probe. When only the baseline differs, cause-based mode can recheck the main site on a GUI launch. In strict and manual modes, the CLI lock also remains active until release. A process may send data before the guard responds.

Action records show the reason, decision, first quit request and exit confirmation. Elapsed times start when the check begins, excluding any earlier wait for a sample. Confirmation requires observing the original process instance exit. An unconfirmed exit has no elapsed time. For a GUI app launch, timing starts when the gate begins handling the launch event. Manual force quits have no exit verification.

Open the relevant History entry to see a linked action. The Actions list also covers interventions while a full check is pending or fails to save, direct launch blocks and manual force quits. Failed signals, untracked processes and interrupted observations cannot count as confirmed exits.

</details>

## Network and privacy

- The app reads network settings without changing DNS, proxies or routes. It sends no session telemetry. HTTPS requests compare public IPs, test reachability and query location and reputation. Providers see the source IP and may also receive an explicit IP to look up.
- DNS queries, randomized subdomains and Google STUN requests can reveal resolver paths and UDP egress. Public resolver IPs, EDNS Client Subnet (ECS) addresses and a UDP address that differs from HTTPS may go to third-party location services. Providers may keep logs. See the [probe specification](../PROBE_SPEC.md).
- History, the latest report and settings live in `~/Library/Application Support/shadowStable/`. Clearing history also clears the latest report. Settings, baselines, backups of damaged files and previous exports remain. Monitoring can create new records. Optional launch at login uses a separate per-user LaunchAgent.
- Local `receipts.json` holds reason codes, timings and counts for up to 100 actions. Clearing history clears the receipts. CSV, JSON and local AI exports exclude the separate receipt details. `updates.json` keeps update preferences, check times and version status independently of history.
- By default, the app requests macOS notification permission on first launch. You can decline. Background IP change alerts require two known, different IPs. The **IP change and protection notifications** switch also controls automatic protection alerts. Manual force quits from the menu bar may trigger a separate notification. Previews may show full IPs, locations, app names and reasons for actions. Clearing history leaves system notifications in place.
- CSV/JSON exports use the current filter and preserve notes as saved. Service names and addresses may differ from the labels on screen. Files may include real IP addresses and timestamps. History notes may automatically record app names, process counts and whether termination signals were sent. Manage exports and system logs separately. Review and redact before sharing. See [security reporting](../SECURITY.md).

## Source-available license

shadowStable uses the [MIT + NO CLAUDE License (MITNC-1.0)](../LICENSE), with the custom SPDX identifier `LicenseRef-MITNC-1.0`. Independent users may use and modify the work for their own purposes, including commercial use, subject to the terms. Keep the copyright and permission notices and Section 2 with redistributed copies. Section 2 also applies to derivatives.
