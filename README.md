<p align="center"><img src="assets/AppIcon.png" width="160" alt="DriveKey icon"></p>

<h1 align="center">DriveKey</h1>

<p align="center">
An unofficial, open-source unlocker for <b>WD Security</b> password-protected drives (My Passport and others) —
native on <b>every Apple Silicon Mac</b> (M1 and later) and on Intel Macs.<br>
Built because WD's own unlock app no longer runs on Apple Silicon.<br>
<a href="#日本語">日本語の説明はこちら</a>
</p>

---

## Why I made this

I made DriveKey because **WD's own unlock app stopped working on my Mac**.

*WD Drive Unlock*, the app that ships on the drive's "WD Unlocker" virtual CD, is an Intel-only app from 2015.
When I plugged my password-protected My Passport into a MacBook Air (M3), the app would not run, and
Western Digital has not released an Apple Silicon version. Password-protecting a drive and then
leaving people with no way to unlock it is not acceptable, so I wrote a replacement.

DriveKey sends the same SCSI commands as WD's app, natively on Apple Silicon, so you can open your drive again.

## Does this sound like your problem?

- **WD Drive Unlock** does not open, crashes, or asks to be updated on an **Apple Silicon Mac (M1 / M2 / M3 / M4 / M5 or later)**
- You see: *"You must run the WD Drive Unlock application from the WD Drive Unlock CD associated with the drive you want to unlock."*
- Your **My Passport** (or My Book / Elements with WD Security) shows only the **"WD Unlocker"** virtual CD and the real disk never mounts
- You know the password but have no way to enter it on macOS Sonoma / Sequoia / Tahoe or later

DriveKey replaces WD Drive Unlock in all of these cases.

## Features

- Unlock WD Security–locked drives with your existing password (no data is changed)
- Shows the drive's status and your password hint
- Universal binary: runs natively on all Apple Silicon chips (M1 and later) and on Intel; macOS 12 or later
- GUI and command line (`--status`, `--unlock`)
- English / Japanese UI (follows your macOS language)
- No kernel extension, no helper, no network access; your password never leaves the Mac

DriveKey only **unlocks**. It never changes or removes the password and never erases the drive.

## Install

1. Download `DriveKey-x.y.z.dmg` from [Releases](../../releases).
2. Open it and drag **DriveKey** to **Applications**.
3. First launch: release builds are not notarized by Apple yet, so macOS will block the app once.
   Open it, then go to **System Settings → Privacy & Security** and click **Open Anyway**.
   (Or run `xattr -dr com.apple.quarantine /Applications/DriveKey.app`.)

## Usage

1. Connect the drive. A "WD Unlocker" virtual CD appears — that's normal.
2. Launch DriveKey. It shows the drive name and **Locked**.
3. Type your password and click **Unlock**. The disk mounts a few seconds later.

Command line:

```bash
/Applications/DriveKey.app/Contents/MacOS/DriveKey --status   # show status and hint
/Applications/DriveKey.app/Contents/MacOS/DriveKey --unlock   # prompt for password and unlock
```

> After **5 wrong passwords** the drive refuses further attempts until it is unplugged and reconnected
> (this is the drive's own protection).

## Build from source

```bash
xcode-select --install        # once
bash scripts/build.sh         # -> build/DriveKey.app
bash scripts/package.sh       # -> build/DriveKey-<version>.dmg / .zip
```

Pushing a tag such as `v1.0.0` builds and publishes a release via GitHub Actions.

To ship a notarized build (no Gatekeeper warning) you need an Apple Developer Program membership:

```bash
DEVELOPER_ID="Developer ID Application: Your Name (TEAMID)" bash scripts/build.sh
NOTARY_PROFILE=your-notary-profile bash scripts/package.sh
```

## How it works

DriveKey finds the drive's SES device (or the virtual CD) in the I/O Registry, takes exclusive access through
`SCSITaskDeviceInterface`, and sends the same vendor-specific commands as WD's own tool:

| Step | CDB |
|---|---|
| Encryption status (read 32 bytes) | `C0 45 00 00 00 00 <LUN> 00 20 00` |
| Handy Store block 1 (salt, iterations, hint) | `D8 00 00 00 00 01 <LUN> 00 01 00` |
| Unlock (write 40 bytes) | `C1 E1 00 00 00 00 <LUN> 00 28 00` |

The key is `SHA-256` applied *iterations* times (default 1000) to `UTF-16LE(salt + password)` (default salt `WDC.`),
sent as `45 00 00 00 00 00 00 20` + 32-byte digest.

## Tested hardware

| Drive | Mac | macOS | Result |
|---|---|---|---|
| WD My Passport (25E3) | MacBook Air M3 | 27 | ✅ |

Any Apple Silicon chip should work (the app has no chip-specific code). Reports for other drives and Macs are welcome — please open an issue with the output of `--status`.

## Disclaimer

DriveKey is an independent project and is **not affiliated with, endorsed by, or supported by Western Digital**.
"WD", "My Passport" and "WD Security" are trademarks of Western Digital Corporation or its affiliates, used here only to
describe compatibility. The protocol was implemented from public research and interoperability analysis.
Use at your own risk; see [LICENSE](LICENSE).

Credits: protocol research by the [wdpassport-utils](https://github.com/0-duke/wdpassport-utils) contributors.

---

## 日本語

**DriveKey** は、WD Security でパスワードロックした My Passport などを **Apple Silicon（M1以降）の Mac** でロック解除するための、非公式・オープンソースのアプリです。

### 作った理由

**WD純正のロック解除アプリが、自分のMacで使えなくなったから**作りました。

ドライブの仮想CD（WD Unlocker）に入っている *WD Drive Unlock* は、2015年製の Intel 専用アプリです。パスワードをかけた My Passport を MacBook Air（M3）につないだところ、このアプリが動きませんでした。WD からも Apple Silicon 対応版は出ていません。パスワード付きのドライブを売っておいて、解除する手段がなくなるのは困るので、代わりのアプリを自作しました。

DriveKey は WD のアプリと同じ SCSI コマンドを Apple Silicon でネイティブに送るので、パスワード付きのドライブをまた開けるようになります。

### こんな症状で困っていませんか？

- Apple Silicon（M1 / M2 / M3 / M4 / M5 以降）の Mac で **WD Drive Unlock（WD ドライブ ロック解除）が起動しない・落ちる・アップデートを求められる**
- 「ロック解除するドライブに関連付けられている WD Drive Unlock CD から WD Drive Unlock アプリケーションを実行しなければなりません」と表示されて先に進めない
- **My Passport** をつないでも **「WD Unlocker」** の仮想CDしか出てこず、本体のディスクがマウントされない
- パスワードはわかっているのに、Mac で入力する手段がない（WD Security / WD Discovery でも解除できない）

どれも DriveKey で WD Drive Unlock の代わりにロック解除できます。

### インストール

1. [Releases](../../releases) から `DriveKey-x.y.z.dmg` をダウンロード
2. 開いて **DriveKey** を **アプリケーション** にドラッグ
3. 初回起動時は「開けません」と出ます（Apple の公証をまだ受けていないため）。
   **システム設定 → プライバシーとセキュリティ** の「このまま開く」を押してください。

### 使い方

1. ドライブを接続（「WD Unlocker」という仮想CDが出ればOK）
2. DriveKey を起動 → ドライブ名と「ロック中」が表示される
3. パスワードを入れて「ロック解除」→ 数秒でディスクがマウントされる

- 機能はロック解除のみです。パスワードの変更・削除やドライブの消去は行いません。
- パスワードを5回間違えると、ドライブを抜き差しするまで受け付けなくなります（ドライブ側の仕様）。
- 本ソフトは Western Digital とは無関係の非公式ツールです。自己責任でご利用ください。
