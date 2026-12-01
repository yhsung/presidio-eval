# Presidio Eval — 主執行計畫（SSOT）

> **單一事實來源（SSOT）**：本文件為 `presidio-eval` 全專案唯一的架構事實、進度與評測追蹤依據。任何核心重構、決策更新或報告／子計畫產出後，須同步回寫本文件。
> **核心技術堆疊**：以 **Rust** 為主體實作 Gateway／Hook／MCP Server；以 **`uv` 託管 Python Presidio Sidecar** 作為 Stage-2 NLP/NER 檢測後端並進行 A/B 對照。

---

## 1. 專案願景與雙軌評估目標

本專案同時驗證兩個互補目標：

1. **目標 A（資安與工具可用性）**：建置本機雙向擬名閘道（Reversible Surrogate Gateway），攔截並保護 `agy`、`omp`、`claude`、`codex` 送往遠端 LLM 的機敏資料（PII、憑證、專案代號與工程／電信 log），同時確保本地端 `Read`、`Edit`、`Grep`、`Bash` 等 tool call 與遠端 Prompt Caching 仍可正常運作。
2. **目標 B（工程與 AI 協作評測）**：系統性評估以 **Rust** 撰寫此類安全閘道時，透過 **AI Coding Agent** 進行設計、實作、除錯、重構與長期維護的開發便利性、編譯器／型別系統回饋品質與實際工程成本。

---

## 2. 全域追溯矩陣（Traceability Matrix）

> **命名與生命週期規範**：
> - `reports/` 與 `plans/` 下的文件採 `<3 digit id>-<slug>.md` 循序命名（`001`, `002`, `003`...），子計畫須在頂部附上依據報告連結。
> - **狀態 1（調研與決策參考）**：有 `report` → 無獨立 `plan` → 記錄決策依據，避免幽靈報告。
> - **狀態 2（推進中子計畫）**：有 `report` → 有 `plan` → 追蹤進度 %、階段、阻斷點與驗證指標。
> - **狀態 3（已結案閉環子計畫）**：有 `report` → 有 `plan` → 已完成、測試全綠、產物落盤。

| ID | 報告（`reports/`） | 子計畫（`plans/`） | 生命週期狀態 | 進度 / 結論摘要 | 關聯 Phase |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `001` | [001-presidio-cli-agents-integration.md](reports/001-presidio-cli-agents-integration.md) | —（已直接升格納入本主 `PLAN.md` 藍圖） | **狀態 1**：調研與決策參考 | 確立「本機常駐 Reversible Surrogate Vault + 分層接入」架構；確認 `agy` 無公開自訂 REST `base_url` 且 `PostToolUse` 固定回 `{}`。 | Phase 0 |
| `002` | *(預計：`002-rust-vs-hybrid-presidio-benchmark.md`)* | *(待 Phase 3 開立)* | 規劃中 | `rust-only`（Stage-1 規則）vs `hybrid`（Stage-1 + Python Presidio Sidecar）Precision/Recall/Latency A/B 評測。 | Phase 3 |
| `003` | *(預計：`003-rust-gateway-ai-maintainability-review.md`)* | *(待 Phase 5 開立)* | 規劃中 | 彙整 Rust × AI Coding Agent 開發便利性、可維護性與效能指標，給出 Go / No-Go 結論。 | Phase 5 |

---

## 3. 技術選型與 Rust-First 混合架構

### 3.1 為什麼選用「Rust Gateway + 選配 Python Presidio Sidecar」

- **熱路徑效能與單一二進位部署**：反向代理（HTTP/SSE 串流緩衝）、JSON 遞迴還原、CLI Hook（`agy` / `codex` 每次工具呼叫皆同步阻塞觸發）若每次啟動 Python 都會受冷啟動拖累；Rust 原生編譯為單一 `presidio-gw` 執行檔，可將 Hook 執行壓在毫秒級並維持極低常駐記憶體。
- **強制資安邊界（型別安全即規範）**：透過 Rust Newtype（例如 `SecretText` 不實作 `Display` 與未遮罩 `Debug`）與嚴格生命週期所有權，在編譯期降低「開發者或 AI Agent 不慎將 PII 明文寫入 log 或跨越安全邊界」的風險。
- **保留 Presidio 完整辨識能力**：以乾淨的 `Detector` trait 抽象偵測引擎，讓 Stage-1（Rust 毫秒級 Regex / Aho-Corasick / Checksum）與 Stage-2（`uv` 託管的本機 Python `presidio-analyzer` Sidecar）可插拔切換與對照。

```mermaid
flowchart LR
  subgraph Local["本機環境 (真值永不離開本機)"]
    Agents["Agent CLI (claude / codex / omp)"]
    Agy["agy CLI (Hooks + MCP)"]
    subgraph RustGW["Rust 單一執行檔: presidio-gw"]
      Proxy["gw-proxy (HTTP/SSE Reverse Proxy)"]
      HookMCP["gw-cli (Hook / MCP Server)"]
      Core["gw-core (Vault + SecretText + JSON/SSE Rehydrator)"]
      Stage1["gw-presidio Stage-1 (Regex / Aho-Corasick / Checksum)"]
    end
    Sidecar["Python Sidecar (uv + presidio-analyzer Stage-2 NER)"]
  end
  LLM["遠端 LLM API"]

  Agents -->|"base_url 導向本機"| Proxy
  Agy -->|"PreInvocation / PreToolUse / MCP"| HookMCP
  Proxy --> Core
  HookMCP --> Core
  Core --> Stage1
  Core -.->|"選配 UDS / HTTP (Hybrid 模式)"| Sidecar
  Proxy -->|"僅含確定性短代號 __PII_TYPE_N__"| LLM
  LLM -->|"SSE / tool_use (代號)"| Proxy
```

### 3.2 預計 Workspace 結構（針對 AI Coding Agent 最佳化切分）

刻意將 Cargo Workspace 拆為職責單一、依賴方向單向的小型 crate，讓 AI Coding Agent 修改特定能力時只需讀取局部檔案即可快速通過 `cargo check` 與測試：

| 路徑 | 職責 | 主要依賴方向 / 邊界 |
| :--- | :--- | :--- |
| `crates/gw-core` | `SecretText` newtype、`SessionVault`（`real <-> __PII_TYPE_N__`）、JSON 遞迴 mask/unmask、SSE holdback buffer 狀態機、統一錯誤型別 | 純邏輯（零網路與外部程序依賴），可全量單元測試 |
| `crates/gw-presidio` | `Detector` async/sync trait、Stage-1 高速規則偵測器（憑證/IP/電信欄位）、Stage-2 Python Sidecar Client（HTTP / Unix Domain Socket） | 依賴 `gw-core`；隔離偵測實作細節 |
| `crates/gw-proxy` | `axum` / `hyper` 本機反向代理、Anthropic `/v1/messages` 與 OpenAI `/v1/responses` 適配器、SSE parser 與 tool argument 緩衝還原、外洩防呆策略 | 依賴 `gw-core`、`gw-presidio` |
| `crates/gw-cli` | 單一 CLI 入口 `presidio-gw`：子命令 `serve`（Proxy）、`hook`（給 `agy`/`codex`/`claude` 用）、`mcp`（給 `agy` 用 stdio MCP Server） | 依賴上述 crates |
| `sidecar/` | `uv` 託管的 Python 專案（對接上游 `presidio-analyzer`，暴露 `/analyze` 與 `/health`） | 獨立環境，嚴禁污染系統或全域 Python |
| `extensions/omp/` | 選配的 `omp` TypeScript Extension（直接呼叫本機 `presidio-gw`） | 僅做薄層橋接 |

### 3.3 本機實測環境現況（已於 2026-11-30 ～ 2026-12-01 確認）

| 項目 | 實測結果 | 備註與處置 |
| :--- | :--- | :--- |
| **Rust Toolchain** | `rustc 1.86.0-nightly (9cd60bd2c 2025-02-15)`<br>`cargo 1.86.0-nightly (ce948f461 2025-02-14)` | 屬於較舊之 nightly 版本，不利 AI Agent 依賴穩定標準庫行為；建議 Phase 1 開工前以 `rust-toolchain.toml` 鎖定 `stable`。 |
| **Python 環境管理** | `uv 0.13.5`（`aarch64-apple-darwin`） | Sidecar 依規定一律使用 `uv` 託管直譯器，不用 `pip` / `venv` / `conda`。 |
| **本機 CLI Agents** | `agy 1.5.20`、`omp 19.1.1`、`claude 2.1.325`、`codex-cli 0.171.0` | `codex features list` 已確認 `hooks` 為 `stable (true)`。 |
| **遠端 Repo 屬性** | `https://github.com/yhsung/presidio-eval`（**Public**） | 任何真實專案 log、PII 樣本、憑證與執行期 vault 檔**絕對不可入庫**（已由 `.gitignore` 隔離）。 |

---

## 4. 分階段執行藍圖與決策關卡（Phase 0 ～ Phase 5）

### Phase 0：基礎治理與範圍拍板（進行中）
- **產出**：[`reports/001-presidio-cli-agents-integration.md`](reports/001-presidio-cli-agents-integration.md)、[`PLAN.md`](PLAN.md)、[`.gitignore`](.gitignore)。
- **Gate 0（進 Phase 1 前必決）**：確認 `rust-toolchain.toml` 是否鎖定 `stable`、優先納管的機敏資料清單、以及 `claude`/`codex` 現行認證模式（API Key vs OAuth）。

### Phase 1：Rust 核心 `gw-core`（確定性 Vault 與串流狀態機）
- **工作項目**：
  1. 初始化 Cargo workspace 與 `rustfmt.toml` / `clippy` 規範。
  2. 實作 `SecretText` newtype（禁止意外輸出明文）、`SessionVault`（Deterministic Surrogate + 格式保留選項）與外洩風險規則檢查。
  3. 實作 Tool Arguments **JSON 解析後遞迴還原**（避免真值含引號／換行損壞 JSON）與 SSE 文字流 **Holdback Buffer**（防止跨 chunk 切斷 `__PII_*__`）。
- **Gate 1（通過標準）**：`cargo test` 全綠，涵蓋多輪一致性、跨 chunk 切割、含特殊字元 JSON 參數還原與「日誌不含明文」斷言；同步記錄 Rust × AI Agent 指標。

### Phase 2：`gw-proxy` 接通 `claude` / `codex` / `omp` 並填補實機落差
- **工作項目**：
  1. 實作 `gw-proxy`（支援 Anthropic Messages API 與 OpenAI Responses API，含 SSE streaming）。
  2. 以最小 Stage-1 Regex 規則實機串接 `claude 2.1.325`、`codex-cli 0.171.0`、`omp 19.1.1`，執行包含 `Read` → `Edit` → `Grep` → `Bash` 的端到端閉環測試。
  3. 直接驗證 `reports/001` 標註的未決落差（OAuth 模式下 `ANTHROPIC_BASE_URL` 與 `codex` `base_url` 是否生效）。
- **Gate 2（通過標準）**：三者之中凡支援 `base_url` 轉發者，達成「遠端請求封包零外洩目標假機敏值 + 本地 `Edit` 檔案正確無代號殘留」。

### Phase 3：Python Presidio Sidecar（Stage-2）與合成語料評測
- **工作項目**：
  1. 在 `sidecar/` 以 `uv` 建立 Python Presidio Sidecar，對齊 [`/Volumes/Samsung970EVOPlus/dev-projects/presidio`](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio) 之設定規範並加入自訂工程／電信 `PatternRecognizer`、NER 閾值與 `allow_list`。
  2. 僅使用**合成語料**（程式碼片段、系統／Modem log、中英混合描述）對比 `rust-only` 與 `hybrid` 兩種模式。
- **Gate 3（通過標準）**：產出 `reports/002-rust-vs-hybrid-presidio-benchmark.md`，明確量化 Precision / Recall、NER 對程式碼誤殺率與 P95 延遲開銷。

### Phase 4：`agy` 組合拳與 `omp` Extension 落地
- **工作項目**：
  1. 實作 `presidio-gw hook`（支援 `agy` 的 `PreInvocation` 急停與 `PreToolUse` 路徑阻斷／指令改寫，對齊本機 `hooks.md` 契約）與 `presidio-gw mcp`（提供具雙向遮罩的讀取／搜尋 MCP 工具）。
  2. 實測並補齊 `omp 19.1.1` Extension API 實機整合驗證（視需要決定採 Proxy 或 Extension 為主）。
- **Gate 4（通過標準）**：`agy` 在觸及敏感測試檔時可正確阻斷原生直讀並透過 MCP 完成擬名化查詢與編輯；Hook 單次冷啟動實測 `< 15 ms`。

### Phase 5：Rust × AI Coding Agent 評估總結（Go / No-Go）
- **工作項目**：彙整 Phase 1～4 累積的開發與維護度量數據，完成結構重構試煉（例如新增一種協議適配器或新的偵測欄位），評估 AI Coding Agent 在 Rust 專案中的修改成本。
- **Gate 5（通過標準）**：產出 `reports/003-rust-gateway-ai-maintainability-review.md`，給出明確架構定案（全 Rust、Rust+Sidecar 混合、或降級改用其他棧）。

---

## 5. Rust × AI Coding Agent 便利性與可維護性評測框架

自 Phase 1 起，每次功能交付或 Bug 修復後於下表累積實證數據（禁止主觀臆測，僅填寫工具實測或逐次統計結果）：

| 評估維度 | 量測指標 | 紀錄方式 | Phase 1 | Phase 2 | Phase 3 | Phase 4 | Phase 5 總評 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **AI 一次寫對率** | First-pass `cargo check` 通過率 | 通過次數 / 任務次數 | — | — | — | — | — |
| **所有權與非同步阻力** | Borrow-checker / `async` lifetime 修正輪數 | 平均每項變更需額外修正幾輪 | — | — | — | — | — |
| **生態系 API 準確率** | Crate API 幻覺次數（如 `hyper`/`axum`/SSE crate 版本差異） | 發生次數與佔總除錯時間比 | — | — | — | — | — |
| **回饋迴圈速度** | 增量 `cargo check` / `cargo test` / `cargo clippy` 耗時 | 秒數（實測計時） | — | — | — | — | — |
| **型別安全紅利** | 編譯期實際攔截到的資安或邊界 Bug（如明文外洩、狀態遺漏） | 具體案例數與說明 | — | — | — | — | — |
| **可維護性結構** | 新增一條規則或適配器需跨幾個檔案／平均新增行數 | `git diff --stat` | — | — | — | — | — |
| **執行期開銷** | Proxy P95 額外延遲、Hook 冷啟動時間、常駐 RSS | 實機 benchmark 數值 | — | — | — | — | — |

---

## 6. 風險清單與待使用者確認事項

### 主要風險與緩解策略
1. **Public Repo 機敏外洩風險（極高）**：任何實測截圖、debug log、測試用真實檔案皆可能外洩。緩解：`.gitignore` 強制屏蔽高風險檔名與目錄，且僅允許合成（synthetic）測試語料入庫。
2. **舊版 Nightly Rust Toolchain 漂移**：目前系統預設 `rustc 1.86.0-nightly (2025-02-15)`，AI Agent 產出的 `stable` 語法或新版 crate 可能與舊 nightly 衝突。緩解：以 `rust-toolchain.toml` 鎖定本專案使用 `stable`。
3. **OAuth 認證與 Proxy 不相容風險**：`claude` 與 `codex` 若使用訂閱制 OAuth，自訂 `base_url` 可能遇到額外憑證或 header 校驗失敗。緩解：列為 Phase 2 第一優先實測項，若受阻即早調整為 Hook / MCP 補位。
4. **Presidio NER 對程式碼誤殺率高**：spaCy 預設英文模型易把符號名稱誤判為 `PERSON`。緩解：Phase 3 以「規則優先 + 受控 NER 實體清單 + `allow_list`」進行量化對比。

### 需要你確認的事項（啟動 Phase 1 前）
1. **Rust Toolchain 設定**：是否同意在專案加入 `rust-toolchain.toml` 鎖定 `stable`（並保留獨立執行檢查，不改動全域預設）？
2. **優先保護的機敏類型清單**：除了常見 PII（Email / 電話 / IP）與 API Key / JWT 之外，Phase 1/3 是否需優先納入特定領域規則（例如 IMSI / IMEI / MSISDN 或自訂內部代號）？
3. **目前 `claude` 與 `codex` 認證模式**：目前日常是使用 API Key 還是訂閱帳號 OAuth？
4. **Git 處置**：檢閱 `PLAN.md` 與 `.gitignore` 後，是否先 commit 並推上 `origin/main`，再展開 Phase 1？
