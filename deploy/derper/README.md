# 自建 Tailscale DERP 中繼

這是經核准的獨立環境部署手冊，不代表已部署。`compose.yaml` 使用第三方 `ip_derper` 映像，不是官方映像；上線前審核來源並固定 digest。`derp.xdove.win` 為設定範例，不假設現有 DNS、TLS 或服務可用。

1. 在核准的主機設定 `DERP_DOMAIN` 及 DNS A／AAAA。確保 TCP 443 可供 TLS/DERP、UDP 3478 可供 STUN，內建 Let's Encrypt 設定亦對外映射 TCP 80 供憑證流程使用。確保可續期並保護 `./certs`。
2. `DERP_VERIFY_CLIENTS=false` 為獨立 tailcat 模式，不要求 tailscaled 做 relay 客戶端驗證。它不是端點授權；未授權者仍可能消耗 relay 資源，須採取網路限制、監控與容量管理，並在 tailcat 端保留 `--allow`。
3. 在此目錄先用 `docker compose config` 驗證設定；經授權後才用 `docker compose up -d`。用 `docker compose ps` 與 `docker compose logs derper` 檢查啟動和憑證。確認 TLS 主機名有效，再透過獨立網路的授權客戶端驗證 STUN／relay；HTTPS 可讀不代表 UDP 可用。
4. 複製 `derpmap.json.example` 為 `derpmap.json`，改成核准的主機名與位址，不要照抄範例 IP。確認每區 `RegionID` 唯一，節點 `RegionID` 與所在區一致。Compose 未提供靜態檔案服務：方式 B 需另由核准的 HTTPS 站提供該 JSON，且不得破壞同主機的 DERP 協定路徑。

## A：在 `tc...` 位址內指定 relay
```sh
tailcat genkey --key=gscc-prod --region=derp.xdove.win
tailcat serve --key=gscc-prod --allow="$CONTROLLER_NODE_KEY" 7443:127.0.0.1:7443
```
`--region` 屬於 `genkey`；用同一把私鑰啟動 `serve` 才會發佈對應 `tc...`。保護私鑰與存取碼，不為輪替以外的用途覆寫既有 key。

## B：兩端載入自訂 map（支援多區域設定）
```sh
tailcat serve --derpmap-url=https://derp.xdove.win/derpmap.json --allow="$CONTROLLER_NODE_KEY" 7443:127.0.0.1:7443
tailcat forward --derpmap-url=https://derp.xdove.win/derpmap.json --bind=127.0.0.1 "$TC_ADDRESS" 17443:7443
```
新增備援區域時，為每區提供真正獨立的中繼節點。用 map 選區的能力不等於既有連線會無縫轉移：在隔離環境逐區測試重連，並注意 map HTTPS 端點自身的可用性。RemoteCat Agent 用 `--derpmap-url` 傳入 map；純 map 方式可同時設 `--derp-region=` 關閉預設 pin。這與另行運行的 AGPL TailRemote 橋接器無關。
