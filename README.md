# 🐱 RemoteCat 遠端貓（純 Go × BSD-3 `tailcat` 商用遠端維運系統）

RemoteCat 是巨石電腦（GSCC）四大核心生態系（阿傑 AI ⇄ 我 ⇄ HWOO 喊我 ⇄ RemoteCat）中的商用遠端維運系統。
為維持開源合規與商用彈性，本專案與 AGPL-3.0 的 `tailremote-tailcat` **徹底解耦**，採純 Go 標準庫＋官方 BSD-3-Clause `tailcat` 外部呼叫架構。

## 核心安全與透明設計（回應小維 Q2 / Q3 / Q4）

1. **強制 `--allow <controller-nodekey>` 白名單**：客戶端未提供合法主控端公鑰一律拒絕啟動，防範未授權連入。
2. **雙重加密 Webhook 通道**：所有心跳、傳檔、執行指令與結果皆經 **AES-256-GCM + HMAC-SHA256 + 5 分鐘防重放 Nonce** 保護。
3. **顯式同意授權與一鍵斷線**：
   - 啟動即顯示本地浮動小視窗（`🐱 遠端貓協助連線中`），顯示客服 LINE@、免門號 QR Code（`hwoo.xdove.win`）與顯眼紅色 **`🛑 一鍵立即斷線`**。
   - **啟動前必經用戶點選同意**，檔案僅暫存並驗 SHA-256（嚴禁 `../` 路徑穿越、不自動執行），每次帶參數執行或錄影皆須客戶端視窗再次明確同意。
4. **Windows Defender 乾淨建置與送審包**：
   - 純 Go `CGO_ENABLED=0` 編譯，**零 UPX 加殼、零混淆、零 UAC 繞過**。
   - 產出雙版本 Windows 執行檔：標準版（`asInvoker`）與維護版（`requireAdministrator`），內嵌正統 COFF `RT_MANIFEST`。
   - `bash scripts/build.sh` 自動驗證 PE Manifest 並產出 `dist/wd_submission_report.json`、`dist/remotecat-0.2.0.zip` 與 `dist/SHA256SUMS.txt` 供提交至 [Microsoft Security Intelligence](https://www.microsoft.com/en-us/wdsi/filesubmission)。
5. **自建 DERP 中繼整合 (`deploy/derper/`)**：
   - 內建 `deploy/derper/compose.yaml` 與 `derpmap.json.example`，可直接以 `tailcat genkey --region=derp.xdove.win` 或 `--derpmap-url=https://derp.xdove.win/derpmap.json` 脫離公共測試中繼。

## 快速建置與測試

```bash
go test -v ./...
bash scripts/build.sh
./dist/remotecat-server --listen :8821 --dist-dir ./dist
```
