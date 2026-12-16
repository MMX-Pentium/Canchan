# Canchan

Windows RT 8.1 (`ARMNT 6.3.9600`, Surface RT 等) 上で **ユーザーモード ARMv7 A32 (`CPSR.T = 0`) 命令実行** を有効化するためのカーネルモードドライバ（検証・開発用途）および動作確認プローブです。

`WCECL-and-PELauncher-for-ARMNT` (Issue #58) と組み合わせることで、Windows RT 8.1 実機上で WinCE ARMv4 (`0x01C0`) アプリをネイティブ A32 実行できるようになります。

## 背景

無改変の Windows RT 8.1 カーネル（`ntoskrnl.exe` 6.3.9600）はユーザーモード Thumb-2 専用ポリシーを強制しており、A32 (`T=0`) で以下が発生するとプロセスがクラッシュします。

1. タイマー割り込み（IRQ）やソフトページフォールト（Prefetch Abort）からの復帰時：`KiRestoreFromTrapFrame` が `CPSR.T == 0` を検知し `0xC000001D` (`STATUS_ILLEGAL_INSTRUCTION`) を送出する。
2. 例外ハンドラ（VEH）や APC からの `NtContinue` 復帰時：`KeContextToKframes` が `CPSR.T = 1` を強制し、A32 コードを Thumb として実行してしまう。
3. A32 の未定義命令（`SWP` / `MRC p15` 等）や初回 VFP 遅延有効化時：`KiUndefinedInstructionException` / `KiEnableVfp` が Thumb 固定（`LR - 2`）を前提としている。

## パッチ内容（すべて `.text` パターン検索・アンロード時原状復帰対応）

| # | 対象関数 (`ntoskrnl.exe`) | 内容 |
| --- | --- | --- |
| 1 | `KiRestoreFromTrapFrame` | ユーザーモード復帰時の `tst r1, #0x20; beq` および `orr r1, #0x20` を NOP 化し、`rfeia sp` で `CPSR.T=0` を保持 |
| 2 | `KeContextToKframes` | 20B スタブ：`User Mode (M[4:0]=0x10)` を厳守したまま、`Context->Pc & 1` が `1`（全 WinRT ネイティブコード／`RtlCaptureContext`）なら `T=1` を強制、`0`（4B 整列 A32）時のみ `T` ビットを保存 |
| 3 | `KiUndefinedInstructionException` | 16B スタブ：`SPSR.T=0` 時は `r0 = LR_und - 4`（bit0=0）として正確な A32 命令アドレスを通知 |
| 4 | `KiEnableVfp` | 22B スタブ：`SPSR_und.T=0` 時は `lr -= 2` してから `subs pc, lr, #2` で `LR_und - 4` に復帰 |
| 5 | `KeContextFromKframes` | 22B スタブ：`TrapFrame->Cpsr.T=0` 時は保存する `Context->Pc` の bit 0 をクリアし、A32 中の VEH / APC 復帰を安全化 |

> **ARMv7 Cortex-A9 の `MRS` に関する技術メモ**
> ARMv7 では `ntdll!RtlCaptureContext` の `mrs r1, apsr` が `M[4:0]=0x10, A=1, T=0` (`0x20000050`) を返す仕様のため、`KeContextToKframes` での Thumb/A32 判定は必ず `Context->Pc & 1` に基づいて行う必要があります。

## 重要な前提条件（PatchGuard / 署名）

- 本ドライバは **DSE（署名強制）回避や PatchGuard（KPP）回避機能を一切含みません**。
- Windows RT 8.1 ARM32 では Kernel Patch Protection（PatchGuard / BugCheck `0x109`）が有効です。`bcdedit /debug on` に加えて、**実際にカーネルデバッガ（WinDbg）が接続された開発・検証環境（`KdDebuggerNotPresent == 0`）** での利用を前提としています（WinDbg 非接続時は数分後に `0x109` が発生します）。
- カーネルデバッガが使用できない場合、PatchGuard無効化パッチの使用を検討してください( https://github.com/tandasat/meow 等)。
- ロード前に環境に応じたテスト署名を行ってください。

## ビルド方法（Linux + `llvm-mingw`）

```bash
make clean && make
```

生成物：
- `dist/canchan.sys`（ARMNT Native 6.3 / PE CheckSum 自動計算 / VFP・NEON・`sdiv`/`udiv` 命令ゼロ検証済み）
- `dist/canchan_probe.exe`（P1〜P5 A32 カーネル挙動プローブ＋ドライバ状態照会 IOCTL）
- `dist/canchan_ctl.bat`（Windows RT `cmd.exe` 向け CRLF 改行の制御スクリプト）

## 実機での使い方（Windows RT 8.1 管理者コマンドプロンプト）

`dist/canchan.sys`、`dist/canchan_probe.exe`、`dist/canchan_ctl.bat` を同一フォルダに配置し、以下を実行します：

```cmd
canchan_ctl.bat start
canchan_ctl.bat test
```

終了時（パッチをすべて原状復帰してアンロード）：

```cmd
canchan_ctl.bat stop
```

## ライセンス・免責事項

- 本プロジェクトは [MIT License](LICENSE) の下で提供されます。
- カーネルモードドライバのため、環境差異や非対応ビルドの `ntoskrnl.exe` 等によって予期しない動作や BugCheck（BSOD）が発生する可能性があります。検証用環境にて自己責任でご利用ください。
