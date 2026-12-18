---
name: remotecat
description: Use for RemoteCat support. Verify consent and audit.
---

# RemoteCat 遠端貓：Hermes／阿傑 AI 操作手冊

## 安全與啟動
只操作已授權的 Hub 與客戶指定工作階段。管理 API 用 `X-Admin-Token`，支援 Bearer；避免 URL token、輸出憑證、請求 trace 或把憑證放進文件。非本機使用經核准的 HTTPS。Agent 與 Hub 的 `--webhook-secret` 須相同，與管理 token 不同；勿使用示範預設值。

```sh
remotecat-agent --hub "$RC_HUB" --webhook-secret "$RC_WEBHOOK_SECRET" \
  --allow "$CONTROLLER_NODE_KEY" --ui-addr 127.0.0.1:0 --stage-dir "$RC_STAGE_DIR"
```

`--allow` 一律強制，不使用任意節點；選配 `--tailcat-bin`、`--derp-region`、`--derpmap-url`、`--session-id`。`--no-tailcat` 與 `--auto-consent-loopback` 僅供本機測試，不能替客戶授權。客戶在浮動視窗同意連線；人工執行與錄影 start 每次再批准。不得自動批准、繞過 UAC、替客戶輸入權限提示，或把上傳變成自動執行。AI 僅預覽及受控稽核，不使用 `/exec` 來注入事件、繞過預覽限制或建立自主執行鏈。

## 讀取與判斷

```sh
: "${RC_HUB:=http://127.0.0.1:8821}"
: "${RC_ADMIN_TOKEN:?請在安全環境設定管理 token}"
auth() { curl --fail-with-body -sS -H "X-Admin-Token: $RC_ADMIN_TOKEN" "$@"; }
curl --fail-with-body -sS "$RC_HUB/health"
auth "$RC_HUB/api/sessions"
auth "$RC_HUB/api/audit"
curl --fail-with-body -sS "$RC_HUB/api/downloads"
```

`GET /health` 與 `GET /api/downloads` 無需 token；downloads 是發行檔，不是錄影。`GET /api/sessions`／`GET /api/sessions/{id}` 與 `GET /api/audit` 需管理認證。先辨識客戶指定的 session、`online`、`consent_granted`、`disconnected`；不要自動選第一筆。核准後執行下面單一對應動作，而不是整段批次執行。

```sh
: "${RC_SESSION_ID:?請設定經確認的工作階段 ID}"
S="$RC_HUB/api/sessions/$RC_SESSION_ID"
post() { auth -H 'Content-Type: application/json' --data "$2" "$1"; }
post "$S/push-file" '{"filename":"hello.txt","content_b64":"aGVsbG8K"}'
post "$S/message" '{"from":"巨石技術支援","text":"請確認浮動視窗的支援請求"}'
post "$S/record" '{"action":"start"}'
post "$S/record" '{"action":"stop"}'
post "$RC_HUB/api/ai/action" "$(jq -cn --arg id "$RC_SESSION_ID" '{session_id:$id,agent_name:"AJ-AI",action:"mouse_preview",params:{x:20,y:20}}')"
post "$S/disconnect" '{}'
auth "$S"
```

`POST /api/sessions/{id}/exec` 接受 `executable`、`args`、`reason`；只供人員發起經同意的單次維護。`POST /api/ai/action` 支援 `mouse_preview`、`type_preview`、`screenshot`，均需要客戶批准，當前皆只回傳預覽結果；`screenshot` 不傳真實畫面。push-file 只暫存資料，不自動執行；錄影僅接受 `start`／`stop`，不要傳非預期值。

HTTP 200 是入列，不是執行完成。用工作階段 detail 對照命令 ID，區分 `pending`、`awaiting_consent`、`done`、`rejected` 和 `error`；並查稽核事件。401 檢查認證、403 請客戶親自授權、409 停止對已斷線的 session 發命令。客戶可在本機一鍵斷線；不能只依 Hub UI 顯示判定實體連線已關閉。

## 錄影存證
需安裝有 `libx264` 的 FFmpeg（Linux 優先 `/usr/bin/ffmpeg`，也可走 PATH；Windows 需 PATH 上有 FFmpeg）。預設產生合成測試圖樣，不能當桌面證據。只有 Linux X11 且明確指定 `REMOTECAT_FFMPEG_X11=1` 與有效 `DISPLAY` 才嘗試桌面擷取；不可把 Windows 跨編譯視為已驗證原生錄屏。告知客戶錄製來源、範圍和留存政策，讓客戶親自批准 start。錄製最多 30 秒，stop 或斷線後封存；應查命令輸出與本機 mini-window 的 `staged_files` 核對檔案大小及 SHA-256。MP4 保存在客戶機 staging，不會出現在 `/api/downloads`，沒有自動上傳。禁止把錄影、token 或含客戶資料的稽核記錄貼入公開渠道。
