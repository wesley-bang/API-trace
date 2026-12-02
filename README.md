# LLM 串流 API Trace / Traffic 錄製環境

目的：錄下 LLM 串流回應時的 **應用層時序（API trace）** 與 **封包層流量（pcap）**，並以同一個時鐘對齊，作為之後分析 DRX / RRC 等省電機制的原始資料。

```
API trace/
├─ record.py                    # 一鍵錄製：封包擷取 + 流量來源 + 自動檢查
├─ setup.ps1                    # 建立 .venv、安裝套件、檢查工具（不需系統管理員）
├─ budget.json                  # 全域 token 預算上限（所有錄製共用）
├─ requirements.txt
├─ prompts/                     # sample_prompts（長短不一）、medium_prompt、short_prompt
├─ experiments/                 # 批次實驗腳本（batch1.ps1）與 --extra-body 用的 JSON 檔
├─ tools/
│  ├─ llm_stream_client.py      # 自製串流 client：記錄每個網路 chunk / SSE event 的到達時間與大小
│  ├─ dumpcap_capture.py        # Wireshark dumpcap 封包擷取（預設；不需管理員、可抓 loopback）
│  ├─ pktmon_capture.py         # Windows 內建 pktmon 封包擷取（備援；需管理員）
│  ├─ mitm_stream_logger.py     # mitmproxy addon：錄第三方 App / 網頁的串流 chunk 時序
│  ├─ check_keys.py             # 驗證 .env 裡的 API key、列出可用模型（不計費）
│  ├─ noise_check.py            # 錄製前檢查：哪些程式還在用網路（不呼叫 API）
│  ├─ mock_llm_server.py        # OpenAI 相容的假 LLM server，可控 token 速率/分塊/停頓
│  ├─ inspect_session.py        # 對齊、統計、匯出 CSV、畫 timeline.png
│  └─ drx_sim.py                # 用錄到的封包時序模擬 LTE C-DRX / RRC：狀態時間、能耗、額外延遲
└─ captures/<時間>_<名稱>/       # 每次錄製一個資料夾
```

## 0. 安裝（已完成，換機器時再跑）

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

已安裝：Python 3.13 venv、Wireshark 4.6.10 + Npcap 1.89、mitmproxy 12、adb；另有 Windows 內建 pktmon 當備援。

封包擷取後端（`record.py --backend`，預設 `auto`）：

| 後端 | 說明 |
|---|---|
| `dumpcap`（auto 時優先） | Wireshark 的擷取程式（走 Npcap）。**不需管理員**（安裝 Npcap 時沒勾「Restrict ... Administrators only」）；可抓 loopback；預設抓「預設路由」那張網卡，`--iface` 可指定（`python tools\dumpcap_capture.py` 列出介面） |
| `pktmon` | Windows 內建，沒裝 Wireshark 時使用；**需系統管理員 PowerShell**；抓所有實體網卡 |

換電腦重裝 Wireshark：請用官網的 **.exe** 安裝檔（內含 Npcap），不要用 winget（winget 裝的是 MSI 版，不含 Npcap）。

## 1. 工作流程

在專案資料夾下執行（用 dumpcap 時一般 PowerShell 即可）：

```powershell
cd "C:\Users\user\Desktop\API trace"
$py = ".\.venv\Scripts\python.exe"
& $py tools\check_keys.py    # 確認 key 有效並列出可用的模型 ID（只呼叫免費的模型清單 API，不計費）
```

API key 放在專案根目錄的 `.env`（`OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GOOGLE_API_KEY` 或 `GEMINI_API_KEY`），client 會自動讀取；已設定的環境變數優先。`.env` 已列入 `.gitignore`，不要分享。

計費保護（`llm_stream_client.py`）：
- 每個請求的輸出上限預設 `--max-tokens 4096`（含思考 token）。
- 一次執行超過 `--max-requests`（預設 30）個請求會直接拒絕。
- 送出前會先印出 `plan: N request(s) -> provider/model, max output tokens ...`。

### A. 直連 API + 封包擷取（最精準，建議主力）

```powershell
& $py record.py --name opus_base --note "WiFi, desk" -- `
    --provider anthropic --model claude-opus-5-5 `
    --prompt-file prompts\sample_prompts.txt --repeat 3 --interval 15
```

流程：開始擷取 → 閒置 3 秒 → 跑 client → 閒置 10 秒 → 停止擷取 → 產生內嵌 TLS 金鑰的 `traffic_with_keys.pcapng` → 自動執行 `inspect_session.py`。
用 Wireshark 直接開 `traffic_with_keys.pcapng` 就是解密後的內容（顯示過濾器可用 `http` / `http2` / `tls`）。
**請先在 Wireshark 開啟一次：Edit → Preferences → Protocols → TCP → 勾選「Reassemble out-of-order segments」。** 實測這些 API 伺服器常有封包亂序到達，沒勾的話，解密會在第一次亂序後中斷（例如 18 個回應只解出 3 個）。tshark 則加 `-o tcp.reassemble_out_of_order:TRUE`。
`--` 後面的參數都直接交給 `llm_stream_client.py`，常用實驗旋鈕：

| 參數 | 用途 |
|---|---|
| `--interval 15` | 請求之間閒置秒數。設得比 RRC inactivity timer 長，才看得到完整的 idle→connected 轉換 |
| `--repeat N` | prompt 清單重複 N 次 |
| `--multi-turn` | 保留對話歷史（模擬聊天 App，request 會越來越大） |
| `--new-conn` | 每個請求都重新建 TCP+TLS（預設 keep-alive，與官方 SDK 相同） |
| `--http2` | 改用 HTTP/2（瀏覽器的行為）；預設 HTTP/1.1（官方 SDK 的行為） |
| `--extra-body @檔案.json` | 把 JSON 檔內容合併進 request body，例如 `experiments\no_obfuscation.json`（關掉 OpenAI 的填充欄位）。Windows PowerShell 5.1 會吃掉命令列裡的雙引號，所以請用檔案，不要直接寫 `'{"..."}'` |
| `--base-url` | 任何 OpenAI 相容服務（vLLM、Ollama、DeepSeek…），搭配 `--provider openai` |
| `--no-text` | 不存生成文字，只存長度 |

Provider：`openai`（Chat Completions）、`anthropic`（Messages）、`gemini`（streamGenerateContent SSE）、`mock`。
各家的 model ID 用你們帳號可用的；推理型模型會先有一段「沒有輸出的思考時間」，對 DRX 來說是很關鍵的長空檔（trace 中 `kind=reasoning` 的 event 會分開記錄）。

### B. 瀏覽器網頁版（ChatGPT / Claude / Gemini web）

Chrome / Edge 支援 `SSLKEYLOGFILE`，不用 proxy 就能解密，流量最真實（含 HTTP/2、QUIC/HTTP3）。

```powershell
# 視窗 1（管理員）：開始錄，按 Enter 結束
& $py record.py --name chatgpt_web --manual

# 視窗 2：用獨立 profile 開新的瀏覽器 process，key log 寫到固定位置
$env:SSLKEYLOGFILE = "C:\Users\user\Desktop\API trace\captures\browser_sslkeys.log"
& "C:\Program Files\Google\Chrome\Application\chrome.exe" --user-data-dir="$env:TEMP\chrome-trace"
# 想強制走 TCP 而非 QUIC，可加 --disable-quic
```

這個模式沒有 app 層 chunk 記錄（只有 pcap）；要看內容請用 Wireshark 載入 key log 解密。

### C. 任意 App / 手機經 mitmproxy

```powershell
& $py record.py --name app_mitm --manual --mitm --mitm-hosts chatgpt.com,openai.com,anthropic.com,claude.ai
```

- 電腦端程式：設定 proxy 為 `127.0.0.1:8080`。
- 手機：Wi-Fi proxy 設為 `<電腦 IP>:8080`，瀏覽 `http://mitm.it` 安裝 CA。Android 7+ 的原生 App 預設不信任使用者 CA，很多 App 還有 certificate pinning，所以 **手機瀏覽器可行、原生 App 多半不行**。
- 輸出 `mitm_trace.jsonl`，記錄的是 proxy→server（上游）連線的 5-tuple，所以 pcap 中對得到那條 flow。
- 注意：proxy 會改變 TCP/TLS 行為與時序，DRX 分析請以 pcap 的上游 flow 為準，或盡量用 A/B。

### D. Mock server（不花 API 費用的對照實驗）

`mock_llm_server.py` 會依指定節奏吐 token，可用來重現特定流量型態（例如「每 N 個 token 合併成一個 chunk」對 DRX 的影響）。

```powershell
& $py tools\mock_llm_server.py --host 0.0.0.0 --port 8000 --rate 40 --chunk-tokens 1 --ttft 0.4
& $py record.py --name mock_r40 -- --provider mock --base-url http://<server-ip>:8000/v1 --model mock `
    --prompt x --repeat 10 --interval 12 --extra-body "@experiments\mock_slow.json"
# experiments\mock_slow.json 內容例如：{"mock": {"rate": 20, "chunk_tokens": 4, "pause_at": 100, "pause_s": 2}}
```

⚠ 要量真實網路行為時，server 必須跑在**另一台機器**（或雲端 VM）上，流量才會經過網卡/行動網路。
只想在本機驗證流程時，可以用 dumpcap 抓 loopback：
`& $py record.py --name mock_local --loopback --ports 8000 -- --provider mock --model mock --prompt x`

## 2. 行動網路（DRX 只存在於蜂巢網路）

這台電腦目前走有線網路，錄到的封包時序可以先用來建立流程，但 DRX 行為要在 LTE/NR 上量：

1. **手機 USB 網路共用（最簡單）**：電腦流量改走手機的 LTE/NR，所有工具照常在電腦上跑。pcap 時間點是封包抵達電腦的時間，與 UE 數據機收到的時間只差 USB 的幾 ms，適合做 trace-driven 的 DRX 模擬。用 `--note` 記下 RAT / 電信商 / 訊號狀況。
2. **手機端抓封包**：有 root 用 `tcpdump`；沒 root 用 PCAPdroid（可匯出 pcap）。把 `.pcap` 放進 session 資料夾，`inspect_session.py` 讀得懂（Ethernet / raw IP / Linux SLL 格式）。
3. **真正的 RRC / DRX 參數與狀態**：需要數據機診斷 log，例如 Qualcomm QXDM/QCAT、MTK ELT、Network Signal Guru（root），或開源的 SCAT（Qualcomm / Samsung，經 USB diag 輸出成 Wireshark 可讀的 GSMTAP）、MobileInsight。可以拿到 RRCReconfiguration 中的 `drx-Config`（inactivity timer、short/long cycle、on-duration）與 RRC 狀態轉換，用來校正模擬結果。

## 3. 輸出檔案

| 檔案 | 內容 |
|---|---|
| `api_trace.jsonl` | client 記錄：`session_start`、`request_start`、`response_headers`（含 5-tuple、TLS 版本、ALPN）、`chunk`（每次 socket read：`t_wall_ns`、`t_rel_ms`、`nbytes`）、`sse`（每個 SSE event：`kind`=text/reasoning/meta/done、字數、文字）、`request_end`（TTFB、TTFT、usage、stop_reason、錯誤） |
| `mitm_trace.jsonl` | mitmproxy 記錄，格式同上（另有 `ws_message`） |
| `traffic.pcapng` | 原始擷取（預設只抓 port 443 與 53，TCP+UDP；`--ports` 可改、`--all-traffic` 全抓）。pktmon 另有 `traffic.etl` |
| `traffic_with_keys.pcapng` | 同上，但內嵌 TLS 金鑰（`editcap --inject-secrets`），Wireshark 開啟即解密 |
| `sslkeys.log` | TLS key log（NSS 格式）；也可手動在 Wireshark：Preferences → Protocols → TLS → (Pre)-Master-Secret log filename 載入 |
| `requests.csv` | 每個請求的 TTFB / TTFT / 總時間 / chunk 數 / chunk 間隔 p50/p90/max / 5-tuple |
| `chunks.csv` | 每個 app chunk 的時間（`t_s` 為距離擷取開始的秒數）與大小 |
| `packets.csv` | 每個封包：時間、方向、5-tuple、長度、payload、TCP flags、是否屬於 LLM flow、對應的請求 |
| `timeline.png` | 封包/chunk 時間軸 + 封包間隔 CDF（虛線為參考 timer 值，`--drx-ref-ms` 可改） |
| `capture_info.json`, `session.json`, `dumpcap.log` / `pktmon_components.txt` | 擷取設定（後端、介面、filter）、本機 IP、session 參數、擷取程式輸出 |

時間戳：client、mitmproxy、dumpcap（`host_hiprec` 模式）、pktmon 都用 Windows 系統時鐘（UTC ns），可以直接對齊。`inspect_session.py` 的 `[align]` 表會列出「封包到達 → app 讀到 chunk」的延遲，正常應該是 0 到數 ms；若出現負值警告，代表時鐘或 flow 對應有問題。

重新分析某次錄製：`& $py tools\inspect_session.py captures\<session> [--iface ID] [--drx-ref-ms 40 100 320 10000]`

## 4. 注意事項

- 錄製前先跑 `& $py tools\noise_check.py --seconds 60`，確認背景流量來源（每個程式的封包數、是否在 port 443/53）。單純量 SSE 封包時有少量背景流量沒關係（分析會用 5-tuple 只挑 LLM 連線）；DRX 相關錄製則應該是 `quiet`。

- 換網路（例如改用手機 USB 網路共用）後，dumpcap 會自動抓新的預設路由網卡；開始錄製時畫面會印出正在抓哪張網卡，請確認。
- （pktmon）filter 是全系統共用的：`record.py` 開始時會清掉並重設，結束時移除。pktmon 會記錄每張網卡，若有 Hyper-V / WSL 虛擬交換器，同一封包可能出現在多個介面，`inspect_session.py` 會自動挑出 LLM flow 封包最多的介面（可用 `--iface` 指定）。
- `sslkeys.log` 與 `traffic_with_keys.pcapng` 可以解密該次錄製的所有 TLS 內容（包含帶 API key 的 header），不要外流。
- Npcap 免費版的授權有安裝數量與商業用途的限制，若在公司環境大量部署請先確認授權。
- 長時間全流量擷取（`--all-traffic`）檔案會變大；pktmon 預設上限 2 GB（循環覆寫）。

## 5. DRX 模擬（drx_sim.py）

把錄到的封包時間序列（`packets.csv`）套進簡化的 LTE 無線電狀態機：ACTIVE（inactivity timer 期間持續接收）→ C-DRX（short / long cycle，只在 on-duration 醒來）→ RRC_IDLE（paging），以及 IDLE→CONNECTED 的 promotion。

```powershell
& $py tools\drx_sim.py captures\<session1> captures\<session2> --plot --out drx_summary.csv
& $py tools\drx_sim.py captures\<session> --params experiments\my_drx.json   # 換成實際參數
```

- 輸出：每個 session 的 `drx_requests.csv`（每個請求的 +TTFT、DL 封包平均/p95 額外延遲、被延遲封包比例、各狀態時間、無線電開啟時間、能耗）、`drx_timeline.png`（`--plot`），以及跨 session 的總表。
- `--scope llm`（預設）只看 LLM 連線的封包；`--scope all` 包含所有擷取到的封包。
- **預設參數只是示意值**（inactivity 100 ms、short cycle 40 ms × 2、long cycle 320 ms、on-duration 10 ms、RRC release 10 s、paging 1.28 s、promotion 260 ms；功率為數量級估計）。要用電信商實際的 `drx-Config` / RRC timer（從數據機 log 取得）寫成 JSON 傳給 `--params`，只需列出要改的欄位。
- 簡化之處：on-duration 以「最後一次活動」為基準排列（實際網路依 SFN 對齊）；封包被延遲後不會回頭影響 TCP 的時序。

## 6. 計費保護

- `budget.json` 設定**所有錄製共用**的輸出 token 上限（含思考 token），用量記在 `captures/usage_ledger.jsonl`。每次執行前會檢查「已用量 + 本次最壞情況（請求數 × `--max-tokens`）」是否超過上限，超過就拒絕；執行中剩餘額度不足一個請求時會提前停止。
- 要提高上限就改 `budget.json` 的 `max_output_tokens`。
