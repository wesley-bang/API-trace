# E2c：七個模型在 iPhone 4G 上（2026-12-03）

Batch 1 的 E2 實驗（`reports/batch1_findings.md`）原封不動，換到 iPhone 4G USB 網路共享上重做：7 個模型 × 6 題 × 3 次，請求間隔 3 秒，`--max-tokens 4096`。用 `experiments/e2_cellular.ps1` 跑，VS Code 關閉，時間 01:56–02:30。126 個請求全部 HTTP 200，用掉 154,047 output tokens。資料在 `captures/*_e2c_*`，分享用頁面是 `reports/e2c_4g_report.html`（由 `make_e2c_report_data.py` 產生）。

## 結論

1. **串流方式不變。** 18 次合併計算後，每事件字元、事件間隔、每字元 bytes 在有線和 4G 上幾乎一樣，送法是伺服器決定的。
2. **RTT（只看 LLM 連線，`tools/rtt_probe.py`）。** 連續傳輸時有線 3.4 ms、4G 32 ms。請求間隔 3 秒後送出問題，4G 上變成 65 ms，七個模型都一樣，有線則是 4.2 ms。多出約 30 ms 是 connected-mode DRX 喚醒加上 SR/grant 的時間。
3. **安靜 ≥ 10 秒時答案會排隊（`tools/wake_backlog.py`）。** 這裡的「安靜」指回答過程中最長完全沒有封包的時間。4G 上安靜 ≥ 10 秒的 23 次請求裡，有 15 次（65%）在安靜結束後幾毫秒內一次收到好幾塊，估計晚到中位數約 0.6 秒。安靜不到 10 秒時只有 2%，有線網路 0–1%。這符合 RRC 約 10 秒後釋放、下行資料要等 paging 和 RRC setup 的行為。
4. **誰會碰到。** Gemini Pro 11/18 次，Claude Haiku、Claude Opus、GPT-5.5、Gemini Flash 各 3/18 次。Claude 是先回應、再安靜思考最長約 30 秒，所以安靜發生在第一塊之後。Gemma（會送出思考內容）和 GPT-5.4 nano 都沒有安靜超過 10 秒。
5. **第一個字時間。** Haiku、nano 的 TTFB 在 4G 上晚約 0.2–0.3 秒。會思考的模型差異方向不一，主要是伺服器思考時間的變異。
6. **和模擬比較。** Batch 1 的示意參數假設：10 秒進 IDLE，重新連線要等 paging 0–1.28 秒再加 0.26 秒。實測門檻和晚到的量級都相符。

## 方法上的修正

- `rtt_probe.py`：一個請求常分成幾個緊鄰的上行封包，伺服器只回一個 ACK 確認最後一個。原本的「送出前閒置」算在最後一個封包上，幾乎是 0；現在改從這串封包的第一個往前算。E4c 的數字已一併更新，閒置約 8 秒後的 RTT 中位數約 60 ms，結論不變。
- `wake_backlog.py`：用塊數而不是 bytes 估算。Claude 思考結束時會先送一個約 10 KB 的簽章事件，用 bytes 會高估。

## 注意

- 只有一支 iPhone，顯示 4G，一個地點、凌晨時段，沒有記錄訊號強度。
- 手機狀態是從 PC 端推算的，沒有 modem log。
- 有線那次 PC 背景流量多，幾乎沒有 10 秒以上的完全安靜，所以有線組的「≥ 10 秒」樣本很少（5 次）。
- backlog 估計會把伺服器自己一次送一批也算進去，最大的幾個值不可盡信，請看中位數和比例。
