# muse-pair-win

[English](README.md) · **日本語**

Windows PC を Muse ガジェットとして Bluetooth でペアリングし、デバイストークンを取るための単体 exe（`muse-pair.exe`）と、
その過程で分かったことの備忘録。

最初の目的は、アイドルで止まった Muse の VM を、デバイストークンで `POST /vm/wake` を叩いて外から起こすことだった。
ペアリングまでは成功したが、**wake はサーバーがまだデバイストークンを受け付けないため不可**（2026-12-20 時点）。詳しくは「分かったこと」を参照。

- 対象: Muse Gadget SDK（[meta/muse-gadget-sdk](https://github.com/meta/muse-gadget-sdk)、Apache-2.0）の pairing v5 / Device API / Muse Link
- 動作確認: Windows 11 + Intel AX200（`USB\VID_8087&PID_0029`）で 2026-12-20 にペアリング成功
- 個人利用のための試作。SDK トークンは個人・非商用向け

## 使い方

```
muse-pair [--sdk-token mgst_...] [--timeout SECONDS] [--force] [-q] [--no-pause]
          [--winrt | --no-swap | --restore]
muse-pair --connect [SECONDS]
muse-pair --wake [VM_ID]
```

1. [gadgets.muse.ai の SDK トークン設定](https://gadgets.muse.ai/settings/sdk-tokens)で SDK トークンを発行する（`--sdk-token` か `$MUSEGADGET_SDK_TOKEN`）。
2. `muse-pair.exe` を実行する。管理者でなければ UAC で自分を昇格して再実行する。
3. USB の Bluetooth アダプタを一時的に WinUSB に切り替え、自前の BLE スタックで `MuseGadgetXXXXXX` として広告する。
   この間 Windows の Bluetooth は使えない。
4. Muse アプリのガジェット追加からこの PC を選び、ペアリングを完了する。
5. アダプタを Windows のドライバに戻し、トークンを保存して VM の一覧を表示する。

| オプション | 内容 |
| --- | --- |
| `--winrt` | Windows 標準の Bluetooth（WinRT GATT サーバー）を使う。PC 名で広告されるので Muse アプリには出ない |
| `--no-swap` | すでに WinUSB になっているアダプタ（Zadig などで設定）を使い、ドライバに触らない |
| `--restore` | アダプタを Windows に戻すだけ（途中で落ちたとき用） |
| `--connect [SECONDS]` | VM に Muse Link でつなぎ、ガジェットとして登録する（既定 120 秒）。これで Muse の Devices 一覧に出る |
| `--wake [VM_ID]` | 既定の VM（または VM_ID）に `POST /vm/wake` を送る。現状は 401 |
| `--force` | ペアリング済みでもやり直す |
| `-q` | ログを減らす（既定は詳細ログ） |
| `--state-dir DIR` | 状態の保存先（既定 `%LOCALAPPDATA%\muse-pair`、または `$MUSE_PAIR_STATE_DIR`） |

保存するファイル（**秘密情報を含むので共有しない**）:

- `identity.json`: このデバイスの鍵
- `pairing.json`: デバイストークン（アクセス / リフレッシュ）と device_id
- `driver-swap.json`: ドライバ切り替え中だけ存在する。元のドライバへ戻すための記録

## 構成

| ファイル | 内容 |
| --- | --- |
| `Program.cs` | 引数、全体の流れ、`--connect` / `--wake`、終了時の後片付け |
| `Pairing.cs` / `Framing.cs` / `Setup.cs` | SDK pairing v5 のデバイス側（GATT のセットアップサービス、分割、鍵交換、トークン受け取り） |
| `Identity.cs` | デバイス鍵、Device API（`fetch_vms`、`vm/wake`、`device_token/refresh`） |
| `BleServer.cs` | WinRT GATT サーバー版（`--winrt`） |
| `DriverSwap.cs` | アダプタのドライバを WinUSB と元のドライバの間で切り替える |
| `UsbHci.cs` | WinUSB 越しの HCI トランスポート（コマンド / イベント / ACL） |
| `HciGatt.cs` | 自前の最小 BLE ペリフェラル（広告、L2CAP、ATT/GATT サーバー） |
| `Link.cs` | Muse Link: X25519、Noise_XX_25519_AESGCM_SHA256、protobuf の封筒、`link.register` |
| `Native.cs` | SetupAPI / newdev / cfgmgr32 / WinUSB / DeviceIoControl の P/Invoke |

## ビルドとテスト

Linux でもビルドできる（実行は Windows のみ）。`mise` で .NET 10 を入れる。

```sh
# 単体 exe（self-contained, single file）→ out/muse-pair.exe
DOTNET_SYSTEM_NET_DISABLEIPV6=1 mise exec -- dotnet publish -c Release -o out

# テスト用ハーネス（Linux で動く）→ test/hbin/Harness
cd test/Harness && DOTNET_SYSTEM_NET_DISABLEIPV6=1 mise exec -- dotnet build -c Release -o ../hbin
```

`test/ref/` の Python は SDK 自身のコードを相手役にして C# 側を検証する（`cryptography` が要る。`test/pylib` に入れて `PYTHONPATH=pylib`）。

```sh
cd test
export DOTNET_ROOT=$HOME/.local/share/mise/dotnet-root MUSE_PAIR_STATE_DIR=$(mktemp -d)
PYTHONPATH=pylib python3 ref/phone.py hbin/Harness           # ペアリング一式（SDK の pairing.py がスマホ役）
PYTHONPATH=pylib python3 ref/phone.py hbin/Harness --hci     # 同じことを偽の HCI コントローラ越しに
PYTHONPATH=pylib python3 ref/vm.py hbin/Harness --link       # Muse Link（SDK の noise パッケージが VM 役）
```

`test/ref/sdk_pairing.py` と `test/ref/sdk_noise/` は SDK からのコピー（Apache-2.0）。

## 分かったこと

### 1. Windows 標準の Bluetooth ではペアリングできない

- Muse アプリのガジェット追加は、名前が `MuseGadget` で始まるデバイスしか一覧に出さない。
- WinRT の GATT サーバーは広告に PC 名を使い、名前を指定できない。
- PC 名を変える案は却下（PC 全体に影響する）。ラジオ名の書き換え（6fea0fb）も効かず、元に戻した（cb2d6b2）。

### 2. アダプタを WinUSB に移して HCI を直接叩く

- 広告の中身を自分で決めるには、Windows の Bluetooth スタックからアダプタを取り上げて、自前の BLE スタックを動かすしかない。
  必要なのは「広告 + 1 接続 + ATT/GATT サーバー」だけなので、ペリフェラル専用の最小実装で足りる。
- Intel AX200 は通常ファームウェアで起動していれば（0xFC05 の variant 0x23）、WinUSB 越しにそのまま HCI が通る。

### 3. Windows はアダプタを素直に止めてくれない

- ドライバを差し替えても「再起動が必要」になり、WinUSB が実際には有効にならない（`WinUsb_Initialize` がエラー 0）。
- `pnputil /disable-device` は「重要なシステム デバイスは無効にできません」で拒否。`/force` は次回再起動での無効化を予約するだけ。
- DevNodeStatus に「無効化不可」のフラグ（0x2000）は立っておらず、子は `BTH\MS_*` の列挙子だけ。それでも拒否される。
- **失敗談:** 切り替わっていないアダプタに対して「削除」を実行し、削除が保留（3010）になって Bluetooth が再起動まで使えなくなった。
  以後、戻す処理は「実際に WinUSB になっているときだけ」動く（d27cd97）。

### 4. 解決策: usbipd と同じくポートを入れ直す（022fad0）

usbipd-win がデバイスを奪うときの手順をまねた。

1. `CM_Query_And_Remove_SubTree` でスタックに外れてもらう（拒否されてもログに残して続行）
2. `DiInstallDevice` で WinUSB（`winusb.inf`、独自のインターフェース GUID）を入れる
3. `IOCTL_USB_HUB_CYCLE_PORT`（0x220444）でハブのポートを入れ直す。抜き差しと同じなのでどのドライバも拒否できない
4. `CM_Setup_DevNode` で起こし、サービスが WinUSB になるまで待つ

戻すときは逆に、最適なドライバ（`DiInstallDevice` に null）を入れてからポートを入れ直す。
実機で、ペアリング成功後に Bluetooth も元どおり使えることを確認した。

### 5. ペアリング後: Devices 一覧に出すには Muse Link での登録が要る

- ペアリングしただけでは、Muse アプリの Devices に出ない。
- `wss://hatch.metaaivm.com/v1/noise?vm_id=...`（`fetch_vms` が返す VM ごとのトークンを Bearer）に WebSocket でつなぎ、
  Noise XX のハンドシェイクのあと、制御ストリーム（`POST /api/gadget/control`）で `link.register` を送ると一覧に出る（`--connect`）。

### 6. VM を起こす（wake）は、今はできない

- `POST /vm/wake`（デバイストークン）は **401** `{"title":"Authentication Error"}`。
- SDK の [PR #798](https://github.com/meta/muse-gadget-sdk/pull/798)（2026-12-16 マージ）に明記されている:
  > The server does not accept device tokens on `/vm/wake` yet, so devices currently get `401`/`403`
  
  SDK の wake 実装（[PR #715](https://github.com/meta/muse-gadget-sdk/pull/715)）は、サーバーが対応する日に備えて先に入っているだけ。
- 寝ている VM には Muse Link もつながらない（`/v1/noise` の upgrade が **502**）。つなぎに行っても起きなかった（3 回試行）。
- 関連 issue: [#529](https://github.com/meta/muse-gadget-sdk/issues/529)（fetch_vms は通るのに 502）、[#701](https://github.com/meta/muse-gadget-sdk/issues/701)（ガジェットがつながっていても VM が SUSPENDED になる。公式な起こし方を質問中）。
- Web 版が使う `https://muse.ai/api/hatch/vm/wake` はブラウザのセッション Cookie（アカウント全体の権限）が要る。
  SDK の範囲外なので使わない。デバイストークンでは 403（[#701 の報告](https://github.com/meta/muse-gadget-sdk/issues/701#issuecomment-7606534602)）。
- Webhook を受けてガジェットとして Muse に送る例（Cloudflare Worker の [MuseKnock](https://github.com/Code-Hex/MuseKnock)、SDK の [`pebble_ring_bridge.py`](https://github.com/meta/muse-gadget-sdk/blob/main/linux/examples/pebble_ring_bridge.py)）も、起きている VM にメッセージを送るだけで、
  寝ている VM を起こす仕組みはない（届かなければ溜めて、あとで送り直す）。

対応したかどうかは、[#701](https://github.com/meta/muse-gadget-sdk/issues/701) への返答か、SDK の `muse_api.py` / AGENTS.md の wake の説明の変化で分かるはず。
対応したら `muse-pair --wake` で確かめられる。

### 7. 当面の回避策: Muse の定期タスク

[#701 のコメント](https://github.com/meta/muse-gadget-sdk/issues/701#issuecomment-7621778942)を参考に、
Muse に口頭で「数分おきに、通知なしで見回る」定期タスクを組んでもらった。

- 実際の間隔は 8 分。VM は起きたままにはならないが、定期タスクがサーバー側から 8 分ごとに VM を起こす。
  VM の中で待っている処理は、そのたびに動ける（寝ている間に溜まった仕事も、長くて 8 分ほどで片付く）。
- 利用枠: 3 時間・約 22 回で週間使用率の表示（1% 刻み）は動かなかった。1 回あたり 0.045 ポイント未満。
- VM の中で定期的に動くスクリプトは、VM が止まるのを防げない（5 秒おきに動いていても止まった）。

## 今後

- サーバーがデバイストークンでの wake を受け付けたら、`--wake` で確かめる。リフレッシュトークンは使うたびに回転するので、
  別の場所で使うなら refresh は 1 回だけ試し、結果を必ず保存する。
- トークンを伏せたままコピーして貼り付けられる GUI。

## ライセンス

Apache License 2.0（[LICENSE](LICENSE)）。`test/ref/sdk_pairing.py` と `test/ref/sdk_noise/` は Muse Gadget SDK
（Copyright (c) Meta Platforms, Inc. and affiliates.、Apache-2.0）から変更なしでコピーしたもの。
