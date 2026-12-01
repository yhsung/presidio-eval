# Rust AI CLI 隱私保護閘道器：AI Coding Agent 可維護性與架構定案報告（Go / No-Go）

> **文件資訊（Metadata）**
> - **建立日期**：2026-12-01
> - **文件定位**：Phase 5 / Gate 5 最終架構評估與定案報告（依據 [`PLAN.md`](../PLAN.md) 全程實測數據撰寫）
> - **上游報告**：[`001-presidio-cli-agents-integration.md`](./001-presidio-cli-agents-integration.md)、[`002-rust-vs-hybrid-presidio-benchmark.md`](./002-rust-vs-hybrid-presidio-benchmark.md)
> - **工具鏈版本**：Apple Silicon（macOS `aarch64-apple-darwin`）、Rust `1.99.0`（`stable`）、`uv 0.13.5` 託管 Python `3.12.15`、`presidio-analyzer 2.2.366`、`spacy 3.8.18`、`en_core_web_lg 3.8.0`

---

## 1. 執行摘要與最終架構定案（Go / No-Go）

### 最終決策：**GO — 採雙軌混合架構（預設純 Rust 核心 ＋ 選配 `hybrid-tuned` Python Sidecar）**

經過 Phase 1～5 完整實作、A/B 評測與結構重構試煉，確認 **`presidio-gw` 應以純 Rust 單一二進位為核心部署形態，並在需要英語非結構化人名辨識時選配調優後的 Python Presidio Sidecar**：

1. **預設核心（`rust-only`）全面達標且零誤殺**：
   - 在 `code` 與 `modem_log` 兩大工程熱路徑上取得 **Precision = 1.000、Recall = 1.000（0 誤殺）**，整體 F1 = **`0.9195`**。
   - 偵測掃描 **`p50 = 0.029 ms` / `p95 = 0.105 ms`**；Local HTTP Proxy 100 次請求實測 **P95 額外延遲僅 `0.324 ms`**；`presidio-gw hook` 冷啟動 **`p50 = 6.43 ms` / `p95 = 6.57 ms`**（首次 macOS AMFI 檢查 `132.53 ms`）。
   - Release 二進位體積僅 **`8.5 MB`**，常駐記憶體 **`Physical footprint 5024K` / RSS `8752 KB`**。
2. **選配增強（`hybrid-tuned` Sidecar，Fail-Open 回退 Stage-1）**：
   - 停用高雜訊 `ORGANIZATION` / `LOCATION` 並將閾值調升至 `0.75` 後，整體 F1 提升至 **`0.9375`**，成功補抓 `bilingual_ticket` 中 **5/5 個英文人名**。
   - 代價為掃描延遲升至 **`p50 = 3.313 ms` / `p95 = 5.307 ms`**，且 Sidecar 常駐記憶體高達 **`Physical footprint 764.0 MB` / RSS `808,768 KB`**（不適合低記憶體環境預設常駐）。
3. **明確否決（No-Go）方案**：
   - **否決「預設全開 Presidio NER（`hybrid-default`）」**：未調優前在 8 份程式碼樣本中產生 **8 個誤判（75% 樣本受污染）**，將 `ParisRouter`、`AppleClient`、`LinusAllocator`、`TitanEngine`、`MSISDN`、`IMSI` 等工程符號誤當 PII，導致整體 Precision 跌至 `0.7759`、F1 跌至 `0.8571`、P95 延遲暴增至 `12.104 ms`。
   - **否決「放棄 Rust 改採純 Python / TypeScript Proxy」**：`presidio-gw hook` 在每次 CLI Hook 呼叫須於幾毫秒內完成冷啟動；純 Rust 可穩定守在 **`~6.4 ms` / `~5 MB`**，而 Python/spaCy 僅載入 Sidecar 即消耗 **`764.0 MB`** 實體記憶體，無法作為同步 Hook 或 MCP 單一執行檔散發。

---

## 2. Phase 1～5 Rust × AI Coding Agent 實證度量總覽

> 以下數據全數源自 Phase 1～5 每次變更後之實際編譯、Clippy、測試與計時結果。

| 評估維度 | 量測指標 | Phase 1 | Phase 2 | Phase 3 | Phase 4 | Phase 5（Trial A + B） | 全程總評（Phase 1～5） |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **AI 一次寫對率** | First-pass `cargo check` 通過率 | `0/1` | `1/3` | `1/1` | `2/2`（實作碼） | `2/2`（Trial A 與 Trial B 實作碼） | **總計 `6/9`（66.7%）；Phase 3～5 實作碼 `5/5`（100%）** |
| **所有權與非同步阻力** | Borrow-checker / `async` lifetime 修正輪數 | `0` 輪 | `0` 輪 | `0` 輪 | 實作 `0` 輪；測試閉包 `E0499` `1` 輪 | `0` 輪（兩次試煉均無生命週期修正） | **實作碼全程 `0` 輪**（仰賴 `mpsc` + `unfold` 與顯式迭代模式） |
| **生態系 API 幻覺** | Crate / 套件 API 差異次數 | Rust `1` 次（`zeroize` `Zeroizing: !Hash`） | Rust `2` 次（`axum 0.8` 狀態型別、Clippy `is_multiple_of`） | Rust `0` 次；Python `2` 次（Presidio `build_regex_explanation` 6 參數、`tldextract` 拒收 `.example`） | Rust `0` 次；`omp` TS `0` 次 | Rust `0` 次；Python `1` 次（`PatternRecognizer.__subclasses__()` 撞名） | **Rust Phase 3～5 降為 `0` 次**；Python 動態登錄機制共造成 `3` 次執行期故障 |
| **回饋迴圈速度** | 增量 `check` / `clippy` / `test` 耗時 | `0.20s` / `0.29s` / `0.99s` | `0.50s` / `0.22s` / `0.48s` | `0.30s` / `0.40s` / `6.13s` | `0.11s` / `0.21s` / `1.04s` | Trial A：`1.09s` / `1.13s` / `7.21s`<br>Trial B 增量：`0.103s` / `0.363s` / `2.060s` | 增量編譯與測試回饋穩定在 **0.1～2.1 秒**，支援高速迭代 |
| **型別安全紅利** | 編譯期與靜態分析攔截案件 | `SecretText` 禁止 `Display`/`Serialize` 隔離邊界 | `Value::as_str` 誤用攔截；Clippy `-D warnings` | `is_char_boundary` + byte range 檢查防 UTF-8 panic | `hook`/`mcp` 分離純同步入口，隔離 Tokio 誤用 | `EntityKind` exhaustiveness 強制更新預設清單與測試覆蓋 | 列舉窮舉（Exhaustiveness）確保新增實體或設定欄位時無靜默遺漏 |
| **可維護性結構** | 變動檔案數與新增行數 | `8` src (`907`) + `1` test (`274`) | `gw-presidio 573+111`；`gw-proxy 1,998+550`；`gw-cli 172` | Rust 13 檔 `+573/-91` + `100`；Python `508` | Rust 5 檔 `+248/-18` + `978`；`omp` TS `126` | Trial A：`7` 檔 `+87`<br>Trial B：`5` 檔 `+621`（總 `+708`） | `workspace` 分層清晰；新增偵測欄位與完整協議皆高度區域化 |
| **執行期開銷** | 掃描延遲 / Proxy P95 / Hook 冷啟動 / 記憶體 | —（純函式庫） | Proxy P95 `0.324 ms`；`check` p50 `6.32 ms`；`8.5 MB`、`5024K` | `rust-only` P95 `0.105 ms` vs `hybrid-tuned` P95 `5.307 ms`；Sidecar `764.0 MB` | `hook` 冷啟動 `p50=6.43 ms` / `p95=6.57 ms` | 23 個 Rust 測試全數於 `0.6s` 內跑完 | Rust 熱路徑維持亞毫秒延遲與 ~5 MB 常駐記憶體 |

---

## 3. Phase 5 結構重構試煉實錄

為驗證專案進入維護期後，由 AI Coding Agent 擴充系統的實際摩擦成本，於基準 Commit `96471a0` 之上執行兩項結構試煉：

### 3.1 Trial A：新增偵測實體 `EntityKind::MacAddress`

- **變更範圍（共 7 個檔案，合計 `+87` 行）**：
  - **Rust 端（5 個檔案，`+52` 行）**：
    - [`crates/gw-core/src/entity.rs`](../crates/gw-core/src/entity.rs)（`+2`）：新增 `EntityKind::MacAddress` 變體與 `tag() -> "MAC"`。
    - [`crates/gw-presidio/src/config.rs`](../crates/gw-presidio/src/config.rs)（`+1`）：於 `DetectorConfig::default().enabled_kinds` 註冊 `MacAddress`。
    - [`crates/gw-presidio/src/sidecar.rs`](../crates/gw-presidio/src/sidecar.rs)（`+1`）：將 Sidecar 回傳的 `"MAC_ADDRESS"` 對應至 `EntityKind::MacAddress`。
    - [`crates/gw-presidio/src/stage1.rs`](../crates/gw-presidio/src/stage1.rs)（`+33`）：新增 `mac_re` 正則、`has_mac_adjacent` 鄰接檢查與 `is_zero_or_broadcast_mac`（過濾 `00:00:00:00:00:00`、`ff:ff:ff:ff:ff:ff` 及 IPv6／hex 連字雜訊，信心分數 `0.91`）。
    - [`crates/gw-presidio/tests/stage1_tests.rs`](../crates/gw-presidio/tests/stage1_tests.rs)（`+15`）：新增 `detects_mac_address_and_excludes_zero_broadcast_and_ipv6`。
  - **Python Sidecar 端（2 個檔案，`+35` 行）**：
    - [`sidecar/src/presidio_sidecar/recognizers.py`](../sidecar/src/presidio_sidecar/recognizers.py)（`+22`）：新增 `CustomMacAddressRecognizer`。
    - [`sidecar/tests/test_sidecar.py`](../sidecar/tests/test_sidecar.py)（`+13`）：新增 `test_mac_address_recognizer_and_negative_controls`。
- **AI 開發摩擦對比（Rust vs Python）**：
  - **Rust 一次全過**：首次執行 `cargo check --workspace`（`1.09s`）、`cargo clippy --workspace --all-targets -- -D warnings`（`1.13s`）、`cargo test --workspace`（`7.21s`）皆一次通過，無任何型別或生命週期錯誤。
  - **Python 發生隱藏執行期撞名故障**：初版將自訂類別命名為 `MacAddressRecognizer` 時，Presidio 的 `AnalyzerEngine()` 在載入內建 `default_recognizers.yaml`（第 512 行亦名為 `MacAddressRecognizer`）時，會透過 `PatternRecognizer.__subclasses__()` 依類別名稱動態覆蓋解析，導致於啟動時期拋出 `TypeError: missing 'supported_entity'`。改名為 `CustomMacAddressRecognizer` 後通過 `uv run pytest -q`（`3 passed`，`2.30s`）。此案例實證：**Python 依賴基底類別 `__subclasses__()` 的隱式註冊機制，相較 Rust 顯式列舉與編譯期檢查，更容易讓 AI Agent 踩入靜默命名衝突。**

### 3.2 Trial B：新增 Google Gemini 協議適配器（`generateContent` / `streamGenerateContent`）

- **變更範圍（共 5 個檔案，合計 `+621` 行：程式碼／設定 `417` 行 ＋ 端對端測試 `204` 行）**：
  - [`crates/gw-proxy/src/gemini.rs`](../crates/gw-proxy/src/gemini.rs)（新檔，`402` 行）：實作 `/gemini/v1beta/models/{*rest}` POST 與 `/gemini/{*rest}` fallback；遮罩 `systemInstruction`/`system_instruction`、`contents[].parts[]`（含 `text`、`functionCall.args`、`functionResponse.response`）；重用共用 [`proxy_http`](../crates/gw-proxy/src/proxy_http.rs)、[`sse::SseDecoder`](../crates/gw-proxy/src/sse.rs) 與 [`HoldbackBuffer`](../crates/gw-core/src/surrogate.rs) 處理跨 SSE Frame 拆分的代理憑證與 `functionCall` 工具外洩阻斷，並刻意不於日誌輸出含 `?key=` 的 `uri.query()`。
  - [`crates/gw-proxy/src/lib.rs`](../crates/gw-proxy/src/lib.rs)（`+8`）：註冊 `gemini` 模組、`ProxyConfig::gemini_upstream`（預設 `https://generativelanguage.googleapis.com`）及 `/gemini/*` 路由。
  - [`crates/gw-cli/src/main.rs`](../crates/gw-cli/src/main.rs)（`+6`）：`serve` 子命令新增 `--gemini-upstream`。
  - [`config.example.toml`](../config.example.toml)（`+1`）：補充 `gemini_upstream` 範例鍵值。
  - [`crates/gw-proxy/tests/e2e_proxy.rs`](../crates/gw-proxy/tests/e2e_proxy.rs)（`+204`）：更新 `test_proxy_config` 並新增 `gemini_sse_tool_loop_zero_leak_and_clean_rehydration`（驗證 Mock Gemini `:streamGenerateContent?alt=sse&key=dummy-test-key` 請求零明文外洩、跨 SSE Frame Surrogate 還原、`Edit` 工具參數回填及非串流 `:generateContent` 外洩阻斷標頭 `x-presidio-exfil-blocked: 1`）。
- **AI 開發摩擦觀察**：
  - **實作碼與 CLI 接線零阻力一次通過**：`gemini.rs`、`lib.rs`、`main.rs` 首次 `cargo check --workspace`（`0.692s`）與 `cargo clippy --workspace --all-targets -- -D warnings`（`0.918s`）即通過，**`0` 輪 borrow-checker 或非同步生命週期修正**，主因是 Phase 2 建立的 `mpsc` + `unfold` 與 `proxy_http` 共用層成功隔離所有跨 `.await` 借用複雜度。
  - 唯一修正點位於測試檔 `e2e_proxy.rs`（兩處測試斷言微調：SSE 跨 Frame 應先經 `SseDecoder` 聚合再比對全文、非串流外洩標頭值為 `"1"` 且 payload 標記為 `__presidio_blocked: true`，外加 `cargo fmt`），修正後全工作區 23 項 Rust 整合測試於 `2.060s` 內全數通過。

---

## 4. 架構選項權衡矩陣

| 評估構面 | 方案 A：純 Rust 核心（預設推薦） | 方案 B：Rust + `hybrid-tuned` Sidecar（選配增強） | 方案 C：Rust + `hybrid-default` Sidecar（不建議） | 方案 D：純 Python / TS Proxy（已否決） |
| :--- | :---: | :---: | :---: | :---: |
| **熱路徑延遲（P95）** | **偵測 `0.105 ms` / Proxy `+0.324 ms`** | 偵測 **`5.307 ms`**（約慢 50 倍） | 偵測 `12.104 ms` | 依常駐實例而定，冷啟動遠高於 Rust |
| **常駐實體記憶體** | **`5024K`（RSS `8752 KB`）** | Rust `5 MB` ＋ Sidecar **`764.0 MB`** | 同右（`~769 MB`） | 含 spaCy 時約 `~764+ MB` |
| **CLI Hook 冷啟動** | **p50 `6.43 ms` / p95 `6.57 ms`** | 若 Hook 直連 Stage-1 仍為 `6.43 ms`；連 Sidecar 須常駐 | 同左 | Python + spaCy 冷啟動難達 10 ms 內 |
| **程式碼／Modem Log 誤殺** | **`0` 誤殺（100% P / R）** | `3` 處 code 邊界誤判（`jwt_token =` 等） | **75% 程式碼樣本遭污染（8 個 FP）** | 若直上 Presidio 預設 NER 同右 |
| **英文人名（NER）召回** | 不偵測通用人名（整體 F1 `0.9195`） | **5/5（100%，整體 F1 `0.9375`）** | 5/5（但被大量誤殺拖累至 F1 `0.8571`） | 依賴同一 spaCy 模型 |
| **中文人名辨識** | 無 | 漏抓（`en_core_web_lg` 限制） | 漏抓 | 同左 |
| **AI Agent 擴充維護性** | 高（型別窮舉 + 零跨進程註冊衝突） | 中高（Rust 主導，Python Sidecar 須防 `__subclasses__` 撞名） | 低（高誤判需大量特例補丁） | 缺編譯期型別邊界與窮舉防呆 |

---

## 5. 分層導入建議與已知落差（Gaps）

### 5.1 建議落地配置
1. **Codex / Claude Code / `omp` / `agy` Hook 與 MCP 整合（預設啟用 `rust-only`）**：
   - 使用 [`presidio-gw hook`](../crates/gw-cli/src/hook.rs) 與 [`presidio-gw mcp`](../crates/gw-cli/src/mcp.rs) 時預設停用 `sidecar_url`，將同步工具攔截延遲壓在 `~6.5 ms`、程式碼零誤殺。
   - 如 Phase 2–4 實測，`omp 19.3.0` 可透過 API Key Proxy（隔離 `models.yml` `baseUrl`）或 Extension（[`extensions/omp/presidio-guard.ts`](../extensions/omp/presidio-guard.ts)）雙路線運作；`agy` 優先採用 Hook／MCP 方案（參考 [`examples/agy-hooks.example.json`](../examples/agy-hooks.example.json) 與 [`examples/agy-mcp.example.json`](../examples/agy-mcp.example.json)）。
2. **高敏工單／英文自然語言代理（選配 `hybrid-tuned`）**：
   - 僅當代理目標包含非結構化英文客服／工單文字且主機記憶體充裕時，啟動 `sidecar` 並維持 `enabled_entities` 排除 `ORGANIZATION`/`LOCATION` 與閾值 `0.75`，同時保留 Fail-Open 機制確保 Sidecar 異常時自動退回 Stage-1。

### 5.2 未驗證範圍與後續補強項目（Gaps）
1. **繁體中文人名 NER 盲區**：`en_core_web_lg` 對繁中人名（如 `陳小明`、`林志偉`）無法辨識且將「現場工程師」誤標為 `PERSON`；未來若需中文 PII 遮罩，須另行導入專屬中文 NER 模型或團隊花名冊字典並重跑基準評測。
2. **外網實機金鑰／OAuth 全流程**：
   - Trial B 的 Gemini 適配器目前僅通過本機 Mock HTTP + SSE 端對端驗證，尚未對接真實 Google Gemini API Key 實網往返。
   - Phase 2 實機驗證中，`codex-cli 0.171.0` OAuth 觸及訂閱方案 `429 usage limit`、本地 `claude 2.1.325` OAuth token 已過期，均僅完成連線路由／錯誤轉發與 Mock 全雙工驗證，尚未在具備可用額度的實網 OAuth 工作階段完成多輪工具呼叫。
3. **macOS AMFI 首次執行延遲**：新編譯二進位首次執行時 macOS 簽章檢查約需 `132–310 ms`，第二次起穩定降至 `6.3–6.6 ms`；正式內部發佈建議完成開發者簽章或預熱（warm-up）流程。
