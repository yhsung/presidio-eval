# Rust Stage-1 vs Hybrid Python Presidio Sidecar（Stage-2）A/B 評測報告

> **文件資訊（Metadata）**
> - **建立日期**：2026-12-01
> - **文件定位**：Phase 3 / Gate 3 實測基準報告（僅使用 100% 合成語料）
> - **測試環境**：Apple Silicon（macOS `aarch64-apple-darwin`）、Rust `1.99.0`（`stable`）、`uv 0.13.5` 託管 Python `3.12.15`
> - **Presidio Sidecar 版本**：`presidio-analyzer 2.2.366`、`spacy 3.8.18`、`en_core_web_lg 3.8.0`（共 28 個註冊 Recognizer）
> - **評測腳本與語料**：[`benchmarks/synthetic_corpus.json`](../benchmarks/synthetic_corpus.json)（24 筆樣本、47 個標準標註 Span）、[`benchmarks/run_ab_benchmark.py`](../benchmarks/run_ab_benchmark.py)

---

## 1. 執行摘要（Executive Summary）

本報告針對 `presidio-gw` 的三種偵測配置進行對照評測：**`rust-only`**（純 Rust Stage-1 規則與自訂字典）、**`hybrid-default`**（Stage-1 + 啟用預設廣泛 NER 實體的 Python Presidio Sidecar，閾值 `0.50`）、以及 **`hybrid-tuned`**（Stage-1 + 停用高雜訊 `ORGANIZATION`/`LOCATION` 並調高閾值至 `0.75`）。

**核心結論與落地建議**：

1. **程式碼與系統 Log 熱路徑應預設採用 `rust-only`**：`rust-only` 在程式碼（`code`）與電信／Modem Log（`modem_log`）類別取得 **100% Precision 與 100% Recall（0 誤殺）**，且單次掃描 P95 延遲僅 **`0.105 ms`**、常駐實體記憶體僅 **`5024K`（約 4.9 MB）**。
2. **盲目開啟預設 Presidio NER（`hybrid-default`）會嚴重污染程式碼**：即使模型為 `en_core_web_lg`，`hybrid-default` 在 8 份程式碼樣本中產生 **8 個誤判（75% 樣本受污染）**，將 `ParisRouter`、`AppleClient`、`LinusAllocator`、`TitanEngine`、`MSISDN`、`IMSI` 等工程符號誤標為 `ORGANIZATION` 或 `PERSON`，使整體 Precision 跌至 `0.7759`。
3. **工單／雙語純文字場景建議選配 `hybrid-tuned`**：停用 `ORGANIZATION`/`LOCATION` 並將閾值調高至 `0.75` 後，`hybrid-tuned` 消除了全部 `ORGANIZATION` 誤判，整體 F1 提升至 **`0.9375`**（高於 `rust-only` 的 `0.9195`），並成功補抓 `bilingual_ticket` 中 **5/5 個英文人名**（P95 延遲 **`5.307 ms`**，但 Sidecar 常駐實體記憶體為 **`764.0 MB`**）。
4. **中文姓名仍是現行英語模型盲區**：`en_core_web_lg` 完全漏抓繁體中文人名（`陳小明`、`林志偉`），並將「現場工程師」誤判為 `PERSON`。若需保護中文人名，後續應引入自訂字典或中文／多語 NER 模型另行評測。

---

## 2. 實驗設計與對照配置

| 組別 | 偵測架構 | 啟用 Stage-2 NER 實體 | 分數閾值 | 額外白名單過濾 |
| :--- | :--- | :--- | :---: | :--- |
| **`rust-only`** | 僅 [`Stage1Detector`](../crates/gw-presidio/src/stage1.rs)（Regex + Luhn IMEI + Aho-Corasick 字典） | 無 | `0.70` | `127.0.0.1`、`0.0.0.0`、`::1`、`localhost`、`example.invalid` + RFC 5737 TEST-NET 排除 |
| **`hybrid-default`** | Stage-1 + [`SidecarClient`](../crates/gw-presidio/src/sidecar.rs)（HTTP `/analyze`） | `PERSON`, `LOCATION`, `ORGANIZATION`, `CREDIT_CARD`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `IP_ADDRESS` | `0.50` | 同上（未對 NER 符號加白名單，量化原始誤判率） |
| **`hybrid-tuned`** | Stage-1 + `SidecarClient` | `PERSON`, `CREDIT_CARD`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `IP_ADDRESS`（排除 `ORGANIZATION` / `LOCATION`） | `0.75`（Rust 合併底線 `0.70`） | 同上（不針對特定測試識別字作弊加白，維持真實泛化基準） |

語料涵蓋三大類共 24 筆合成樣本（每類 8 筆，含 4 筆無任何機敏值的負面控制組）：
- **`code`**（10 個標準答案）：Rust / Python / TypeScript / Go / YAML 片段，刻意納入 `WashingtonConfig`、`ParisRouter`、`AppleClient`、`LinusAllocator`、`TitanEngine`、`FlorenceHandler`、`v1.2.3.4`、`127.0.0.1`、`198.51.100.42` 等高誤殺誘因。
- **`modem_log`**（17 個標準答案）：含 `ue_imsi=`、Luhn 有效/無效 `IMEI`、`MSISDN`、`Cell_ID`、`ECGI`、`NCGI`、`TAC`、IPv4/IPv6、Bearer Token、PEM Private Key 與十六進位 dump。
- **`bilingual_ticket`**（20 個標準答案）：繁中英文夾雜之工單與除錯紀錄，包含 5 個英文人名、2 個繁體中文人名、台灣電話、Email、IPv4、API Key、IMSI 與專案代號。

---

## 3. 量化 A/B 評測結果

### 3.1 整體準確度、延遲與記憶體開銷

> 註：本次實驗中 Exact（精確邊界）與 Overlap（IoU ≥ 0.5）兩項評分完全一致。

| 指標 | `rust-only` | `hybrid-default` | `hybrid-tuned` |
| :--- | :---: | :---: | :---: |
| **True Positives / FP / FN**（總計 47） | `40 / 0 / 7` | `45 / 13 / 2` | `45 / 4 / 2` |
| **Overall Precision** | **`1.0000`** | `0.7759` | `0.9184` |
| **Overall Recall** | `0.8511` | **`0.9574`** | **`0.9574`** |
| **Overall F1** | `0.9195` | `0.8571` | **`0.9375`** |
| **單筆延遲 P50（ms）** | **`0.029 ms`** | `4.089 ms` | `3.313 ms` |
| **單筆延遲 P95（ms）** | **`0.105 ms`** | `12.104 ms` | `5.307 ms` |
| **單筆延遲 Max（ms）** | **`0.182 ms`** | `35.694 ms` | `6.955 ms` |
| **常駐記憶體（Physical footprint / RSS）** | **`5024K` / `8752 KB`** | `5024K` + **`764.0M` / `808,768 KB`** | `5024K` + **`764.0M` / `808,768 KB`** |

### 3.2 分類別 Precision / Recall / F1 與程式碼誤殺率

| 語料類別 | 指標 | `rust-only` | `hybrid-default` | `hybrid-tuned` |
| :--- | :--- | :---: | :---: | :---: |
| **`code`**（8 筆，10 GT） | Precision / Recall / F1 | **`1.000 / 1.000 / 1.000`** | `0.5556 / 1.000 / 0.7143` | `0.7692 / 1.000 / 0.8696` |
| **`code` 誤殺率** | FP 數量 / 受污染樣本比例 | **`0` / `0/8`（0%）** | `8` / `6/8`（75%） | `3` / `2/8`（25%） |
| **`modem_log`**（8 筆，17 GT） | Precision / Recall / F1 | **`1.000 / 1.000 / 1.000`** | `0.9444 / 1.000 / 0.9714` | **`1.000 / 1.000 / 1.000`** |
| **`modem_log` 誤殺** | FP 數量 / 受污染樣本比例 | **`0` / `0/8`（0%）** | `1` / `1/8`（12.5%） | **`0` / `0/8`（0%）** |
| **`bilingual_ticket`**（8 筆，20 GT） | Precision / Recall / F1 | `1.000 / 0.650 / 0.7879` | `0.8182 / 0.900 / 0.8571` | **`0.9474 / 0.900 / 0.9231`** |
| **`bilingual_ticket` 誤殺** | FP 數量 / 受污染樣本比例 | **`0` / `0/8`（0%）** | `4` / `4/8`（50%） | `1` / `1/8`（12.5%） |

---

## 4. 錯誤分析（Error Analysis）與實作修正紀錄

### 4.1 `hybrid-default` 誤判模式剖析

1. **CamelCase 類別／模組名稱被標記為 `ORGANIZATION`（`score = 0.85`）**：
   `en_core_web_lg` 將 `ParisRouter`、`AppleClient`、`LinusAllocator`、`TitanEngine`，以及縮寫關鍵字 `MSISDN`、`IMSI`、`Sprint`、`API` 全數視為 `ORGANIZATION`。若在 Coding Agent 工具流啟用 `ORGANIZATION`，會直接把原始碼的型別名稱替換成 `__PII_ORG_N__`，嚴重干擾程式理解。
2. **程式碼語法片段被標記為 `PERSON`（`score = 0.85`）**：
   即使進入 **`hybrid-tuned`** 並停用 `ORGANIZATION`/`LOCATION`，`en_core_web_lg` 仍於 `code-06` 與 `code-08` 誤判以下三個片段為 `PERSON`：
   - `jwt_token =`
   - `FlorenceHandler(w ResponseWriter`
   - `w.Header().Set("X-Trace`
   這顯示只要送進 spaCy NER 的內容是「原始程式碼」，即使將閾值調到 `0.75`，高信心誤判（`0.85`）依然會造成約 25% 程式碼片段受污染；程式碼檔案應以 `rust-only`（或僅對註解／純文字描述段送 Stage-2）為原則。

### 4.2 中英雙語場景表現

- **英文人名召回增益**：`hybrid-tuned` 補齊了 `rust-only` 無法偵測的 5 個人名（`David Lin`、`Sarah Connor`、`Michael Chen`、`Jennifer Wu`、`Robert Taylor`），將 `bilingual_ticket` Recall 從 `0.650` 拉升至 `0.900`。
- **中文模型限制**：`en_core_web_lg` 對繁體中文詞彙缺乏分詞與人名識別能力，導致漏抓 `陳小明`（`ticket-04`）與 `林志偉`（`ticket-06`），且在 `ticket-06` 將「現場工程師」誤標為 `PERSON`（`0.85`）。

### 4.3 評測過程中發現並修復的 Stage-1 / Hybrid 邊界 Bug

在第一輪跑完 A/B 評測後，錯誤分析直接揪出三項真實邊界缺陷並已於本次修正驗證完畢：
1. **複合前綴電信欄位漏抓**：`ue_imsi=466920123456789` 因原正則 `\b` 無法跨越底線 `_`，已修正為支援 `[a-z0-9_]*_` 前綴（涵蓋 `ue_imsi`、`ue_imei`、`device_tac` 等）。
2. **句尾句點誤擋 IPv4**：英文句尾 `10.12.0.5.` 原被視為版本號連續小數點而跳過，已修正為僅在 `.` 後緊接英數字（如 `1.2.3.4.5`）時視為版本號排除。
3. **Stage-2 重複誤抓 RFC 5737 保留網段**：Presidio 內建 `IpRecognizer` 會將文件保留網段 `198.51.100.42` 與 `203.0.113.5` 標記為 `IP_ADDRESS`（`0.95`）；已在 [`HybridDetector`](../crates/gw-presidio/src/lib.rs) 合併層補上 `is_test_or_loopback_ipv4` 防護，確保 Stage-2 不會覆寫 Stage-1 的白名單規範。

---

## 5. 限制與尚未驗證之落差（Gaps）

1. **語料規模與合成性質**：本次 24 筆樣本（47 個標註）皆為人工設計之合成資料，旨在精準重現高頻工程誤判模式，尚未涵蓋上千行真實專案長檔（長文件對 spaCy 分段耗時的線性放大尚未量測）。
2. **尚未納入中文 NER 後端**：現行 Sidecar 僅載入 `en_core_web_lg`；繁體中文人名需靠 Stage-1/Stage-2 自訂字典補位，或於後續視需求評估多語／中文 NER 模型。
3. **尚未串接真實 Agent E2E**：本報告量測單筆偵測延遲與準確度；`presidio-gw serve --hybrid` 搭配真實 Coding Agent 多輪對話的整體吞吐尚未在此階段重複實測（依單筆 `3.3–5.3 ms` P95 推估，相對於遠端 LLM 秒級 TTFT 仍屬可忽略範圍）。
