# Android app

Kotlin + Jetpack Compose. Catches links before they open, asks the backend for a verdict, and only then forwards safe links to the user's real browser.

## Build and run

Open the `android/` folder in Android Studio, or from a terminal:

```powershell
cd android
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
.\gradlew testDebugUnitTest assembleDebug
```

The APK lands in `app/build/outputs/apk/debug/`. By default the app uses the hosted backend at `https://link-apk-guard.onrender.com` (`render.yaml`; the free plan sleeps after 15 idle minutes, see "When the server is slow or unreachable"). For a local backend (`backend/README.md`), set the server address in the app: `http://10.0.2.2:8000` on the emulator, or on a USB-connected phone run `adb reverse tcp:8000 tcp:8000` and use `http://127.0.0.1:8000`.

## How links get in

Interception design adapted from [URLCheck](https://github.com/TrianguloY/URLCheck) by TrianguloY (CC BY 4.0), credited in the app's About section. All of these land on `intercept/InterceptActivity`, a translucent overlay that leaves nothing in recents:

| Way in | Intent filter | Catches |
|---|---|---|
| Default browser | `VIEW` + `BROWSABLE`, `http`/`https` (plus `HTTP`, `Https`… that some apps send) | Links tapped in WhatsApp, SMS, Telegram, Gmail |
| Same with a MIME type | `text/html`, `text/plain`, `application/xhtml+xml` | Apps that attach a type |
| Browser role | `MAIN` + `APP_BROWSER` | Lets the user pick us as default browser (`RoleManager.ROLE_BROWSER` on Android 10+) |
| Share | `SEND` `text/plain` | Share → Link & APK Guard, including from Instagram/Facebook in-app browsers |
| Select text | `PROCESS_TEXT` | Select a link in any app → "Check link" |

Unlike URLCheck, we do not ask to see every installed app: `<queries>` only asks for apps that open https links (browsers).

## What happens to a link

1. `LinkExtractor` pulls the link out of the intent or the shared/selected text.
2. **On the phone first** (`local/LocalStore`, instant, works offline):
   - **Layer 0**: bundled allowlist (`LocalLists.ALLOWLIST`, `*.gov.in`, `*.nic.in`; free-hosting hosts like sites.google.com excluded) → opens straight away.
   - **Layer 1**: shared blocklist (host or any parent domain) → Dangerous. Then cached verdicts, keyed by a SHA-256 of the link (the link itself is not stored). Safe ones are kept 24 h, Suspicious 6 h, Dangerous 21 days. Only final verdicts are cached: never a result that still needed the sandbox.
3. Otherwise `POST /v1/check` (layers 0–2). `VerdictPolicy` decides:
   - **Safe**: opens in the real browser straight away. No screen appears.
   - **Suspicious** (or a short link): show the verdict and start the **deep scan** (`POST /v1/deep-scan`, then polling). The verdict, reasons and sandbox screenshot update when it finishes.
   - **Dangerous**, or a link with a private code (no deep scan): show the verdict.
4. Buttons: **Go back** (also by tapping outside the card) or **Open / Open anyway**. A Dangerous link asks for confirmation first.
5. `Browsers.open` always names the target browser's package and never our own, so the link cannot loop back to us.

### When the server is slow or unreachable

Trusted and blocklisted links always get their answer from the phone. For any other link:
- **No connection:** the check fails at once without internet, and after 10 s per server address if nothing responds. The card shows "Couldn't check this link" and the user decides.
- **Sleeping server** (Render's free plan, 15 idle minutes): three wake-ups on 30 Dec 2026 took 63 s, about 45 s and under 33 s. Until then Render either holds a request or refuses it at once with a 502. So the app waits for the answer, asks again 2 s after a 502, and gives up after 90 s. After 5 s the card says the server may be waking up, and **Go back** works the whole time. Nothing opens by itself until there is a verdict.
- Opening the app wakes the server, so before a demo, open the app a minute early.

**Daily blocklist sync**: `sync/BlocklistSyncWorker` (WorkManager, needs network) pulls `GET /v1/blocklist?since=…` once a day into Room (`local/GuardDb`), scheduled from `GuardApp`. The setup screen shows "N known scam sites on this phone · updated …" with an **Update now** button. The app never contacts Safe Browsing, urlscan or VirusTotal itself: API keys stay on the server.

## APK scanner

`apk/ApkScanActivity` checks an app file before it is installed. Ways in:
- **Open with → "Scan app before installing"** on an `.apk` (from Downloads, WhatsApp, Files)
- **Share** an `.apk` to the app
- **Scan an app file** on the setup screen (system file picker)

`ApkInspector` copies the file to the app's cache while computing its SHA-256, reads it with Android's own `PackageManager.getPackageArchiveInfo` (static: no code from the APK runs), and deletes the copy. It collects:
- package name, label, version
- requested permissions
- whether it declares an Accessibility service, a notification listener or device admin
- the signing certificate's SHA-256 and subject
- the signing certificate of an installed app with the same package name, for the bank/UPI/government apps listed in `<queries>`

Only that report goes to `POST /v1/apk/check`; the file never leaves the phone. The card shows the verdict, reasons, "If installed, this app could: …" and the VirusTotal result.

The app never installs anything (it has no `REQUEST_INSTALL_PACKAGES` permission). For a Safe file it tells the user to open it again with Package installer.

## Signing in to the server

The app ships no key or password. The first time the server answers `401 login_required`, `GuardApi` calls `POST /v1/register`, stores the random login it gets and repeats the request. The user never sees this. The login is sent only to the server that issued it: changing the server address deletes it. If the server says there were too many checks, the card shows that message.

## Security notes

- Release builds allow HTTPS only (`res/xml/network_security_config.xml`). Debug builds allow http so the local backend works.
- The page title from the deep scan is attacker-controlled and is shown as plain text only. Screenshots are fetched only from `/v1/deep-scan/…` on our own server.
- No Accessibility permission; the only permission is `INTERNET`. No link history is stored on the phone.

## Not built yet

- A bigger allowlist (Tranco top sites filtered for India) shipped with the app or synced
- Safe Mode WebView (JavaScript off, no downloads) to open while the deep scan runs
- Hidden-launcher-icon check for APKs (needs manifest intent-filter parsing)
- A harmless demo APK with SMS + Accessibility declarations for the "fake challan.apk" demo scenario
- Custom Tabs service (so apps that open links in Custom Tabs also come through us), tracker-parameter stripping
