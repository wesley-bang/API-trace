# E4：Gemini 思考模式對串流與 DRX 的影響（有線網路，2026-12-02）

## 實驗設定

- 模型 `gemini-3.5-flash`，prompt `prompts/medium_prompt.txt`（約 300 字中文說明），`--max-tokens 4096`（含思考 token），請求間隔 8 秒、連線重用。
- 用 `--extra-body` 設定 `generationConfig.thinkingConfig`，比較四種設定：

| 設定 | 設定檔 | thinkingConfig |
|---|---|---|
| minimal | `experiments/gemini_think_min.json` | `thinkingLevel: "minimal"`（最接近關閉） |
| default | （不加） | 不送，用模型預設 |
| show | `experiments/gemini_think_show.json` | `includeThoughts: true` |
| high + show | `experiments/gemini_think_high_show.json` | `thinkingLevel: "high", includeThoughts: true` |

- 兩輪：`captures/*_e4_think_*` 每組 5 次（只有 client trace）；`captures/*_e4p_think_*` 每組 3 次（dumpcap 封包，用來跑 DRX 模擬）。共 32 個請求（含 3 個 smoke test），全部 HTTP 200，用掉 39,150 output tokens。
- 修正：`--extra-body` 原本是淺層合併，傳 `generationConfig` 會把 `maxOutputTokens` 蓋掉。現在改成遞迴合併。

## 1. 預設就在思考，只是看不到

| 設定（5 次中位數） | 思考 token | 答案 token | TTFB | TTFT | 總時間 | 思考事件數 | 最長靜默 |
|---|---|---|---|---|---|---|---|
| minimal | 0 | 345 | 0.96 s | 0.96 s | 3.2 s | 0 | 0.96 s |
| default | 992 | 294 | 6.05 s | 6.05 s | 7.5 s | 0 | **6.05 s** |
| show | 1,025 | 301 | 1.98 s | 7.20 s | 8.5 s | 4 | 1.98 s |
| high + show | 1,053 | 326 | 1.62 s | 6.86 s | 8.4 s | 4 | 1.73 s |

（最長靜默＝送出請求到第一個 byte、以及相鄰 chunk 之間的最大間隔。）

- **預設的思考量和 `high` 一樣**（約 1,000 思考 token）。batch 1/2 的 Gemini 請求也都有 `thoughtsTokenCount`，所以當時 6–34 秒的 TTFT 幾乎都是思考時間。
- **`minimal` 是唯一真正減少思考的設定**：TTFT 從約 6 s 降到約 1 s，計費的 output token（思考 + 答案）約少 4 倍。
- **`includeThoughts` 不改變思考量，只改變流量形狀**：原本約 6 s 的完全靜默，變成約 4 段思考摘要，分散在約 4.3 s 內，每段之間隔 1.5–2 s；body bytes 多約 30%（約 12 KB → 約 16 KB）。答案的 TTFT 沒有變快，反而略慢約 1 s。

## 2. DRX 模擬（封包輪，3 次，參數為示意值）

| 設定 | 封包數 | 串流時間 | 開機時間 radio_on | 每請求能耗 | 第一個 token 被 DRX 多延遲 |
|---|---|---|---|---|---|
| minimal | 147 | 3.7 s | 7.2 s | 2.41 J | 211 ms |
| default | 154 | 8.4 s | 6.3 s | **2.10 J** | 121 ms |
| show | 173 | 8.7 s | 7.9 s | 2.64 J | 46 ms |
| high + show | 191 | 10.1 s | 8.9 s | 2.97 J | 146 ms |

- **隱藏的思考對無線電最省電**：約 6 s 完全沒有封包，UE 會進 long DRX；答案再一次性送出。
- **顯示思考讓能耗多 26–41%**：思考摘要每 1.5–2 s 來一次，間隔比 inactivity timer 長，所以 UE 每次都先進 DRX 再被叫醒，每段都多一個 inactivity timer 尾巴（四組都只有一次 RRC promotion，差別不在這裡）。
- **`minimal` 比 default 多耗電一點**：答案串流比較長，流量比較連續；但端到端時間短很多。只有 n=3，這個差距不一定顯著。
- DRX 多加給 TTFT 的延遲是 50–200 ms 級，和思考本身的數秒延遲比起來很小；n=3 下差異主要取決於第一個封包落在 DRX 週期的哪個位置。

## 注意

- 每組 3–5 次、有線網路、單一模型。DRX/功耗參數用 `drx_sim.py` 預設的示意值，不是實測。
- 只測了一個中等長度 prompt；思考量會隨題目難度變化（batch 2 的程式碼題，思考 token 可到 3,000 以上）。
- 彙整檔：`reports/e4_thinking.csv` / `.png`、`reports/e4_thinking_drx.csv`；每個 session 的 `drx_timeline.png` 在各自的資料夾。
