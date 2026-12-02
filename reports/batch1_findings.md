# Batch 1：LLM 串流封包特性（有線網路，2026-12-02）

## 實驗設定

- 電腦端 SSE 直連各家 API，dumpcap 擷取網卡封包（`host_hiprec` 時間戳），HTTP/1.1、連線重用（keep-alive），請求間隔 3 秒。
- 網路：有線乙太網路（1 Gbps）。量到的主要是**伺服器端送出的流量型態**，不含行動網路效應。
- E2 主實驗：`prompts/sample_prompts.txt` 的 6 個 prompt（中英、長短混合）× 3 次 = 每個模型 18 個請求，`--max-tokens 4096`（含思考 token）。被上限截斷的組合在 E2b 以 16000 重跑。
- E1：OpenAI 填充欄位開／關各 5 次。E3：朋友的條件（Gemma、上限 300 token、每次新連線）5 次。
- 共 147 + 15 個請求，全部 HTTP 200。資料在 `captures/*_e1_*`、`*_e2_*`、`*_e2b_*`、`*_e3_*`；彙整在本資料夾的 CSV / PNG。

## 1. 各模型的串流型態（E2，18 個請求的中位數）

| 要求的模型 → 實際版本 | TTFB | TTFT | 事件間隔 p50 | 每事件字數 | 每字 body bytes | 串流速度（字/秒） |
|---|---|---|---|---|---|---|
| claude-haiku-5-5 | 0.56 s | 0.85 s | 21 ms | 5.0 | 39 | 595 |
| claude-opus-5-5 | 0.75 s | 3.24 s | 50 ms | 10.3 | 24 | 314 |
| gpt-5.4-nano → 2026-03-17 | 0.61 s | 0.63 s | 10 ms | 4.4 | 149 | 599 |
| gpt-5.5 → 2026-04-23 | 2.33 s | 2.33 s | 11 ms | 4.2 | 144 | 297 |
| gemini-3.5-flash → **gemini-3.6-flash** | 8.32 s | 8.32 s | 86 ms | 67 | 19 | 699 |
| gemini-pro-latest → **gemini-3.1-pro-preview** | 11.76 s | 11.76 s | 113 ms | 69 | 23 | 420 |
| gemma-4-31b-it | 1.04 s | 15.03 s | 655 ms | 61 | 21 | 124 |

（TTFB＝收到第一個回應 body；TTFT＝第一個非空答案文字。每事件字數受語言影響：英文一個 token 約 4 字元、中文約 1 字。）

可以分成三種串流型態：

- **細粒度（OpenAI）**：一個 token 一個事件，間隔約 10 ms；每個事件是約 290 bytes 的 JSON，所以每個答案字要傳 144–149 bytes，是其他家的 4–7 倍。
- **中粒度（Anthropic）**：每事件 5–10 字，間隔 21–50 ms，JSON 精簡。
- **粗粒度（Google）**：每事件 60–70 字；Gemini 間隔 86–113 ms，Gemma 約 655 ms。

## 2. 思考造成的長空檔

| 型態 | 模型 | 安靜發生在哪 | 最長安靜 |
|---|---|---|---|
| 先回標頭，串流中途安靜（思考內容不傳） | Claude Haiku / Opus | 標頭 1.5 s 內到 | 17 s / 30 s |
| 標頭等到第一個字才回 | GPT-5.5、Gemini Flash / Pro | TTFB = TTFT | 44 s / 15 s / 35 s |
| 把思考內容也串流出來 | Gemma | 不會長時間安靜 | 0.8 s |
| 幾乎不思考 | GPT-5.4-nano | — | 0.1 s |

18 個請求中有超過 10 秒安靜期的數量：Gemini Pro 11、Gemini Flash 7、Opus 5、GPT-5.5 4、Haiku 3、Gemma 0、nano 0。

## 3. OpenAI 填充欄位（E1）

- 預設每個事件都帶 `"obfuscation"` 欄位（平均 3.9 字元的隨機字串），用來防止從封包大小推測內容。
- 用 `experiments/no_obfuscation.json` 關掉後，解密確認欄位消失；每字 body bytes 從 236 降到 221，**只少約 6%**。OpenAI 流量大的主因是「一 token 一事件 + 冗長 JSON」，不是填充。

## 4. DRX 模擬（示意參數）

參數：inactivity 100 ms、short cycle 40 ms × 2、long cycle 320 ms、on-duration 10 ms、RRC release 10 s、paging 1.28 s、promotion 260 ms。**這些只是常見的示意值，結論的數字會隨實際電信商參數改變，但相對趨勢可以參考。**

| 模型 | 串流中被延遲的 DL 封包比例 | 平均額外延遲 | 額外 TTFT |
|---|---|---|---|
| gpt-5.4-nano | 8% | 7.5 ms | 199 ms |
| claude-opus-5-5 | 10% | 9.5 ms | 86 ms |
| gpt-5.5 | 15% | 18 ms | 189 ms |
| claude-haiku-5-5 | 24% | 34 ms | 249 ms |
| gemini-3.5-flash | 25% | 65 ms | 232 ms |
| gemini-pro-latest | 54% | 72 ms | 527 ms |
| gemma-4-31b-it | 95% | 140 ms | 61 ms |

- **事件間隔 < inactivity timer（OpenAI、Anthropic）**：串流期間無線電一直醒著，幾乎沒有額外延遲，但也完全沒有省電。
- **事件間隔接近 timer（Gemini 86–113 ms）**：在醒著與 DRX 之間來回，25–54% 的封包要等。
- **事件間隔遠大於 timer（Gemma 655 ms）**：幾乎每個事件都要等下一個 on-duration（平均 +140 ms），但無線電大部分時間在睡。
- **超過 10 秒的思考空檔**會讓手機回到 RRC_IDLE，第一個字要等 paging + promotion：Gemini Pro 的 TTFT 因此平均多 0.5 秒。
- 這呈現出研究要處理的取捨：**伺服器送事件的節奏，直接決定了延遲與耗電之間落在哪一點。**

### 長輸出（E2b，上限 16000，全部正常結束）

寫程式（約 5,000–9,000 字）與 Gemini Pro 的 TCP 摘要各 3 次：

| 模型 | TTFT | 事件間隔 p50 | 每字 body bytes | DRX 額外 TTFT | 被延遲封包比例 |
|---|---|---|---|---|---|
| claude-haiku-5-5（程式） | 12.9 s | 22 ms | 10 | 682 ms | 13% |
| claude-opus-5-5（程式） | 20.7 s | 50 ms | 9.5 | 858 ms | 7% |
| gpt-5.5（程式） | 40.0 s | 3.7 ms | 67 | 924 ms | 10% |
| gemini-3.5-flash（程式） | 14.0 s | 122 ms | 7.4 | 1,395 ms | 33% |
| gemini-pro-latest（TCP 摘要） | 8.5 s | 52 ms | 10.7 | 242 ms | 42% |

- 長輸出前的思考空檔普遍超過 10 秒（GPT-5.5 達 40 秒），模擬中手機都會回到 IDLE，第一個字因此多等 0.7–1.4 秒。
- 一旦開始輸出，OpenAI／Anthropic 的事件夠密，無線電持續醒著；Gemini Flash 的 122 ms 間隔仍有三分之一封包要等。
- GPT-5.5 一個程式答案就傳了 320–390 KB。

## 5. 朋友的設定（E3）

Gemma 4 31B、`maxOutputTokens` 300：**5 次全部沒有任何答案文字**，297 個 token 全用在思考，停止原因是 `MAX_TOKENS`。如果朋友的 `events.csv` 有記到文字量，可能是把思考內容也算進去了，或使用的模型不同。要比對需要他的 `gemma_request.json` 和 `runs` 結果。

## 6. 方法上的注意

- 模型別名會被換掉（`gemini-3.5-flash` 實際跑 3.6、`gemini-pro-latest` 實際跑 3.1-pro-preview），每次都要看 `requests.csv` 的 `model_resolved`。
- `max_tokens` 包含思考 token；4096 會讓推理模型在長輸出時被截斷（Haiku 在寫程式的 prompt 上一次 0 字輸出）。
- 網卡沒有 RSC，下行封包 = 線上真實封包；上行有 LSO，大的上行封包會被合併顯示。
- 限制：單一地點、單一時段、每個 prompt 3 次；有線網路；DRX 參數為示意值；模擬中延遲不回饋到 TCP。

## 用量

162 個請求，輸出 223,716 token（含思考，上限 500,000 的 45%）、輸入 3,825 token。Anthropic 部分約 0.81 美元（Haiku 0.02、Opus 0.79）；OpenAI／Google 依各自價目表計算，帳本在 `captures/usage_ledger.jsonl`。

## 檔案

- `batch1_models.csv / .png`：E2 模型比較；`batch1_obfuscation.csv / .png`：E1；`batch1_drx.csv`：DRX 模擬總表；`batch2_long_outputs.csv / .png`、`batch2_drx.csv`：E2b。
- 每個 session：`requests.csv`、`chunks.csv`、`packets.csv`、`timeline.png`、`drx_requests.csv`、`drx_timeline.png`、`traffic_with_keys.pcapng`（Wireshark 可解密，含 API key，勿外流）。
