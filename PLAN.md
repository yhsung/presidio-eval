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
| `002` | [002-rust-vs-hybrid-presidio-benchmark.md](reports/002-rust-vs-hybrid-presidio-benchmark.md) | —（已直接納入主 `PLAN.md` Phase 3 交付） | **狀態 1**：調研與評測基準（Gate 3 已簽核） | `rust-only` F1 `0.9195`（`code`/`modem_log` Precision `1.000`、`0` 誤殺、P95 `0.105 ms`）vs `hybrid-default` F1 `0.8571`（`code` 誤殺 `75%`）vs `hybrid-tuned` F1 `0.9375`（P95 `5.307 ms`、Sidecar `764.0M`）。 | Phase 3 |
| `003` | [003-rust-gateway-ai-maintainability-review.md](reports/003-rust-gateway-ai-maintainability-review.md) | 主計畫 [`PLAN.md`（Phase 5）](#phase-5rust--ai-coding-agent-評估總結go--no-go已完成-gate-5-已簽核) | 已完成 ✅（Gate 5 已簽核） | **GO（雙軌混合）**：程式碼/Log 預設純 Rust（P/R 100%、偵測 P95 `0.105 ms`、Hook `6.43 ms`、`5024K`），英文純文字選配 `hybrid-tuned`（F1 `0.9375`）；Trial A `+87`（Rust 一次過，Python 撞 `__subclasses__`）與 Trial B Gemini 適配器 `+621`（實作 0 輪 borrow-checker 修正）實證完成。 | Phase 5 |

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
| **Rust Toolchain** | 全域預設為 `nightly-2025-02-16`；專案已透過 [`rust-toolchain.toml`](rust-toolchain.toml) 鎖定 `stable`（`rustc 1.99.0` / `cargo 1.99.0`） | 不改動全域預設；專案內統一使用 `stable` + `rustfmt` / `clippy`。 |
| **Python 環境管理** | `uv 0.13.5`（`aarch64-apple-darwin`） | Sidecar 依規定一律使用 `uv` 託管直譯器，不用 `pip` / `venv` / `conda`。 |
| **本機 CLI Agents** | `agy 1.5.20`、`omp 19.3.0`、`claude 2.1.325`、`codex-cli 0.171.0` | `claude`/`codex` 日常採訂閱 **OAuth**；`omp` 採 **API Key** 登入；`codex` `hooks` 為 `stable (true)`。 |
| **遠端 Repo 屬性** | `https://github.com/yhsung/presidio-eval`（**Public**） | 任何真實專案 log、PII 樣本、憑證與執行期 vault 檔**絕對不可入庫**（已由 `.gitignore` 隔離）。 |

---

## 4. 分階段執行藍圖與決策關卡（Phase 0 ～ Phase 5）

### Phase 0：基礎治理與範圍拍板（已完成 ✅）
- **產出**：[`reports/001-presidio-cli-agents-integration.md`](reports/001-presidio-cli-agents-integration.md)、[`PLAN.md`](PLAN.md)、[`.gitignore`](.gitignore)。
- **Gate 0 決策紀錄**：
  1. 以 `rust-toolchain.toml` 鎖定專案使用 `stable`（`rustc 1.99.0`），不變動全域工具鏈。
  2. 優先納管三類機敏資料：一般 PII（Email/電話/IPv4/IPv6）與憑證（API Key/Bearer/JWT/Private Key/DB Password）、電信／Modem 欄位（IMSI/IMEI/MSISDN/Cell ID/TAC）、自訂內部代號字典。
  3. 認證模式確認：`claude` 與 `codex` 為訂閱 **OAuth**；`omp` 為 **API Key**。

### Phase 1：Rust 核心 `gw-core`（確定性 Vault 與串流狀態機，已完成 ✅）
- **產出**：[`rust-toolchain.toml`](rust-toolchain.toml)、[`rustfmt.toml`](rustfmt.toml)、[`Cargo.toml`](Cargo.toml)、[`crates/gw-core/`](crates/gw-core/src/lib.rs)（`error.rs`、`secret.rs`、`entity.rs`、`vault.rs`、`json_rehydrate.rs`、`sse_holdback.rs`、`exfil.rs`、`tests/core_tests.rs`）。
- **Gate 1 驗證結果**：`cargo test -p gw-core` 8/8 通過（涵蓋 `SecretText`/`SessionVault`/`CoreError` 無明文輸出、多輪冪等、Format-Preserving 與前綴碰撞、含引號/換行/反斜線 JSON 還原、逐字元跨 chunk UTF-8 Holdback 壓測、ExfilPolicy 阻斷測試）；`clippy -- -D warnings` 與 `fmt --check` 全綠。

### Phase 2：`gw-proxy` 接通 `claude` / `codex` / `omp` 並填補實機落差（已完成 ✅，Gate 2 已簽核）
- **產出**：[`crates/gw-presidio/`](crates/gw-presidio/src/lib.rs)（Stage-1 15 類規則 + Luhn IMEI + 自訂字典）、[`crates/gw-proxy/`](crates/gw-proxy/src/lib.rs)（Anthropic `/v1/messages` + OpenAI `/v1/responses` & `/v1/chat/completions` + SSE/JSON 雙向引擎 + `e2e_proxy.rs`）、[`crates/gw-cli/`](crates/gw-cli/src/main.rs)（`presidio-gw` 執行檔）、[`config.example.toml`](config.example.toml)。
- **Mock E2E 驗證**：`cargo test --workspace` 15/15 通過（含 `gw-presidio` 3 項、`gw-proxy` 4 項：`Read→Edit→Grep→Bash` 閉環零外洩與零代號殘留、Exfil guard 阻斷 `curl` 外傳、100 次請求延遲基準）。
- **實機 OAuth / API-Key 探測結果（2026-12-01，未修改任何全域設定與憑證）**：
  - **`omp 19.3.0`（API Key）— 實機閉環通過**：透過隔離 `models.yml` 將 `vercel-ai-gateway` `baseUrl` 指向 `presidio-gw`（轉發 `https://ai-gateway.vercel.sh/v1`），完成 `Read → Edit` 實機任務（4 requests `200 OK` SSE、`masked_spans=27`、`rehydrated_tool_calls=3`、暫存檔 IP 成功改寫為 `10.24.8.15:8443` 且零 `__PII_*__` 殘留）。註：實測 `omp` 內建 `openai` provider 未套用 `OPENAI_BASE_URL`，需以 `models.yml` 覆寫 `baseUrl`。
  - **`codex-cli 0.171.0`（ChatGPT OAuth）— 證實可路由與帶入 OAuth，待額度重置補測 `Edit`**：實測需於自訂 `model_provider` 加上 `requires_openai_auth=true` 才會夾帶 OAuth `Authorization`（否則 `401`），且上游須設為 `https://chatgpt.com/backend-api/codex`（對應 `/openai` 路由；`api.openai.com/v1` 會回 `403 Missing scopes: api.model.read`）。導向 `chatgpt.com/backend-api/codex` 後 `/models` 回 `200 OK`、`/responses` 通過授權（本次因訂閱額度達上限收到 `429 usage limit`）。
  - **`claude 2.1.325`（OAuth）— 證實 `ANTHROPIC_BASE_URL` 可路由，待更新登入後補測 `Edit`**：以 `--setting-sources local` 測試確認 `ANTHROPIC_BASE_URL` 可導向 `presidio-gw`（`api/hello` `200 OK`）；但使用者 `~/.claude/settings.json` 內建之 `env.ANTHROPIC_BASE_URL` 會覆蓋 shell 變數（導向 `/zen/go/v1/messages`），且本機 Anthropic first-party OAuth session 已過期，尚未跑完實機 `Edit` 回合。

### Phase 3：Python Presidio Sidecar（Stage-2）與合成語料評測（已完成 ✅，Gate 3 已簽核）
- **政策定案**：程式碼／Log 熱路徑預設採用 `rust-only`；工單／雙語純文字場景選配 `hybrid-tuned`（停用 `ORGANIZATION`/`LOCATION`，閾值 `0.75`）。
- **產出**：[`sidecar/`](sidecar/pyproject.toml)（`uv` 託管 Python 3.12 + `presidio-analyzer 2.2.366` + `spacy 3.8.18` / `en_core_web_lg 3.8.0`）、[`SidecarClient` / `HybridDetector`](crates/gw-presidio/src/lib.rs)、[`gw-proxy` 非同步偵測](crates/gw-proxy/src/proxy_http.rs)、[`presidio-gw bench`](crates/gw-cli/src/main.rs)、[`benchmarks/synthetic_corpus.json`](benchmarks/synthetic_corpus.json)、[`benchmarks/run_ab_benchmark.py`](benchmarks/run_ab_benchmark.py)、[`reports/002-rust-vs-hybrid-presidio-benchmark.md`](reports/002-rust-vs-hybrid-presidio-benchmark.md)。
- **Gate 3 實測結果**：
  - `rust-only`：Overall `P=1.000 / R=0.8511 / F1=0.9195`，`code` 與 `modem_log` 誤殺 `0`（P95 `0.105 ms`）。
  - `hybrid-default`（含 `ORGANIZATION`/`LOCATION`、閾值 `0.50`）：Overall `P=0.7759 / R=0.9574 / F1=0.8571`，`code` 誤殺 `8` 次（`6/8` = 75% 受污染）。
  - `hybrid-tuned`（排除 `ORGANIZATION`/`LOCATION`、閾值 `0.75`）：Overall `P=0.9184 / R=0.9574 / F1=0.9375`，補齊 5/5 英文人名（P95 `5.307 ms`、Sidecar `Physical footprint 764.0M` / RSS `808,768 KB`）。
  - 測試全綠：Rust workspace `17/17`、Sidecar `pytest` `2/2`、`clippy -- -D warnings` 與 `fmt --check` 全過。

### Phase 4：`agy` 組合拳與 `omp` Extension 落地（已完成 ✅，Gate 4 已簽核）
- **產出**：[`crates/gw-cli/src/hook.rs`](crates/gw-cli/src/hook.rs)（純同步 `PreInvocation` / `PreToolUse` Hook，支援 `agy` 與 `claude`/`codex` 契約）、[`crates/gw-cli/src/mcp.rs`](crates/gw-cli/src/mcp.rs)（stdio JSON-RPC MCP：`presidio_safe_read` / `presidio_safe_grep` / `presidio_safe_edit` / `presidio_vault_status`）、[`gw-core::ExfilPolicy`](crates/gw-core/src/exfil.rs)（新增 `protected_paths` 與 `view_file`/`grep_search`）、[`gw-proxy` Vault API](crates/gw-proxy/src/lib.rs)（`POST /v1/vault/mask` 與 `/v1/vault/unmask`）、[`extensions/omp/presidio-guard.ts`](extensions/omp/presidio-guard.ts)、[`examples/agy-hooks.example.json`](examples/agy-hooks.example.json)、[`examples/agy-mcp.example.json`](examples/agy-mcp.example.json)、[`crates/gw-cli/tests/hook_mcp_tests.rs`](crates/gw-cli/tests/hook_mcp_tests.rs)。
- **Gate 4 實測結果**：
  - **Hook 冷啟動實測**：`./target/release/presidio-gw hook --event pre-tool-use` 10 次實測 **`p50 = 6.43 ms`、`p95 = 6.57 ms`、`max = 6.57 ms`**（首次 macOS AMFI 簽章驗證 `132.53 ms`），遠低於 `< 15 ms` 標準。
  - **`agy` Hook + MCP 契約測試**：`hook_mcp_tests.rs` 3/3 通過——`PreInvocation` 偵測到明文秘密立即回 `terminationBehavior: "terminate"`；`PreToolUse` 阻斷 `.env`、`--protect-path` 與 `curl` 外傳並引導改用 MCP；`presidio_safe_read` → `presidio_safe_grep`（以 `__PII_IMSI_1__` 查回真實行）→ `presidio_safe_edit` 寫入 `10.24.8.15:8443` 且零代號殘留。
  - **`omp 19.3.0` Extension API 實機驗證**：以 `-e <abs_path>/presidio-guard.ts` 搭配本機 Mock OpenAI 端點實機跑通（4 次 Vault API 請求、`masked_spans=8`、`rehydrated_tool_calls=2`、`demo.cfg` 正確改寫且 Turn 2 送往模型封包零外洩）。結構比較：Extension 僅攔截 `tool_result`/`tool_call`（無法遮罩使用者手貼 `user` prompt，且 `details.displayContent` 保留本地 UI 原文），故日常優先採 **Proxy 模式**、無自訂 provider 場景可輔以 **Extension**。

### Phase 5：Rust × AI Coding Agent 評估總結（Go / No-Go，已完成 ✅，Gate 5 已簽核）
- **工作項目**：
  - [x] **Trial A（新增偵測實體 `EntityKind::MacAddress`）**：跨 Rust 5 檔（`+52` 行）與 Python Sidecar 2 檔（`+35` 行），Rust 首次即編譯並通過全數測試（`cargo check 1.09s` / `clippy 1.13s` / `test 7.21s`）；Python 發現並修正 Presidio `PatternRecognizer.__subclasses__()` 與 `default_recognizers.yaml` 既有 `MacAddressRecognizer` 撞名問題（改名為 `CustomMacAddressRecognizer`，`pytest 3 passed / 2.30s`）。
  - [x] **Trial B（新增 Google Gemini `generateContent` / `streamGenerateContent` 適配器）**：新增 `crates/gw-proxy/src/gemini.rs`（`402` 行）並接線 `lib.rs` / `gw-cli` / `config.example.toml` / `e2e_proxy.rs`（共 5 檔 `+621` 行）；實作碼首次 `cargo check`（`0.692s`）與 `clippy`（`0.918s`）即通過，僅調整 E2E 測試兩處斷言與 `cargo fmt`。
  - [x] **產出最終定案報告與同步鏡像**：產出 [`reports/003-rust-gateway-ai-maintainability-review.md`](reports/003-rust-gateway-ai-maintainability-review.md) 並同步複製至 Obsidian wiki `assets/presidio-eval/`，確立 **GO（雙軌混合：預設純 Rust 核心 ＋ 選配 `hybrid-tuned` Python Sidecar）** 定案。
- **Gate 5（通過標準）**：產出 `reports/003-rust-gateway-ai-maintainability-review.md`，給出明確架構定案（全 Rust、Rust+Sidecar 混合、或降級改用其他棧）並完成全區回歸驗證。

---

## 5. Rust × AI Coding Agent 便利性與可維護性評測框架

自 Phase 1 起，每次功能交付或 Bug 修復後於下表累積實證數據（禁止主觀臆測，僅填寫工具實測或逐次統計結果）：

| 評估維度 | 量測指標 | 紀錄方式 | Phase 1 | Phase 2 | Phase 3 | Phase 4 | Phase 5 總評 |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **AI 一次寫對率** | First-pass `cargo check` 通過率 | 通過次數 / 任務次數 | 0/1（`Zeroizing: !Hash`） | 1/3（`gw-presidio` 一次過；`gw-proxy`/`gw-cli` 各 1 處修正） | 1/1（4 crate 跨模組非同步重構一次通過） | 2/2（實作碼一次過；測試檔閉包借用修正 1 輪） | **Trial A `1/1`＋Trial B 實作 `1/1`（全程 `6/9`，Phase 3–5 實作 `5/5`）** |
| **所有權與非同步阻力** | Borrow-checker / `async` lifetime 修正輪數 | 平均每項變更需額外修正幾輪 | 0 輪 | 0 輪（`mpsc` + `unfold` 解耦生命週期） | 0 輪（`Pin<Box<Future>>` + 顯式堆疊遍歷） | 實作 0 輪；測試閉包 `E0499` 1 輪 | **Trial A/B `0` 輪（全程實作 `0` 輪）** |
| **生態系 API 準確率** | Crate API 幻覺次數（如 `hyper`/`axum`/SSE crate 版本差異） | 發生次數與佔總除錯時間比 | 1 次（`zeroize v1.9.2` `Zeroizing<String>` 未實作 `Hash`） | 2 次（`axum 0.8` `MethodRouter<S>` 狀態型別、Clippy 1.99 `is_multiple_of`） | Rust `0` 次（1 筆 Clippy `needless_bool_assign`）；Python Presidio `2` 次（`build_regex_explanation` 6 參數與 `tldextract` 拒收 `.example`） | Rust `0` 次；`omp` ExtensionAPI `0` 次（僅相對 `-e` 路徑受 `--cwd` 影響） | **Rust `0` 次（Phase 3–5 `0` 次）；Python `1` 次（`__subclasses__()` 撞名）** |
| **回饋迴圈速度** | 增量 `cargo check` / `cargo test` / `cargo clippy` 耗時 | 秒數（實測計時） | check `0.20s` / test `0.99s` / clippy `0.29s` | check `0.50s` / test `0.48s` / clippy `0.22s` | check `0.30s` / clippy `0.40s` / test（重編後）`6.13s` | check `0.11s` / clippy `0.21s` / test `1.04s` | **Trial A `1.09s`/`1.13s`/`7.21s`；Trial B 增量 `0.103s`/`0.363s`/`2.060s`** |
| **型別安全紅利** | 編譯期實際攔截到的資安或邊界 Bug（如明文外洩、狀態遺漏） | 具體案例數與說明 | `SecretText` 禁止 `Display`/`Serialize` 隔離邊界 | `Value::as_str` 型別不符於編譯期攔截；Clippy `-D warnings` 擋下無效賦值 | Rust `is_char_boundary` + `byte_start/end` 強檢避免 UTF-8 中英混合切片 panic | `hook`/`mcp` 分離純同步入口，編譯期保證不誤引入 Tokio runtime | **`EntityKind` 窮舉強制更新預設/測試；Gemini `?key=` query 隔離不入日誌** |
| **可維護性結構** | 新增一條規則或適配器需跨幾個檔案／平均新增行數 | `wc -l` / `git diff --stat` | `gw-core`: 8 src (907 行) + 1 test (274 行) | `gw-presidio`: 573+111 行；`gw-proxy`: 1,998+550 行；`gw-cli`: 172 行 | Rust 13 檔 `+573/-91` + `hybrid_tests.rs` 100 行；Python Sidecar `508` 行（含測試） | Rust 5 檔 `+248/-18` + `hook.rs`/`mcp.rs`/`tests`（`978` 行）+ `omp` TS (`126` 行) | **Trial A `7` 檔 `+87` 行；Trial B `5` 檔 `+621` 行（實作 `417` + E2E `204`）** |
| **執行期開銷** | Proxy P95 額外延遲、Hook 冷啟動時間、常駐 RSS | 實機 benchmark 數值 | —（純函式庫） | P95 額外延遲 `0.324 ms`（100 req debug）；`check` 冷啟動 p50 `6.32 ms`（首次簽章檢查 `309.74 ms`）；Release `8.5 MB`、`Physical footprint 5024K` / RSS `8752 KB` | `rust-only` P95 `0.105 ms` vs `hybrid-tuned` P95 `5.307 ms`；Sidecar `Physical footprint 764.0M` / RSS `808,768 KB` | `presidio-gw hook` 冷啟動 **`p50=6.43 ms` / `p95=6.57 ms`**（首次 AMFI `132.53 ms`） | **定案預設純 Rust（偵測 P95 `0.105 ms`、Hook `6.43 ms`、`5024K`）；Sidecar 選配** |

---

## 6. 風險清單與待使用者確認事項

### 主要風險與緩解策略
1. **Public Repo 機敏外洩風險（極高）**：任何實測截圖、debug log、測試用真實檔案皆可能外洩。緩解：`.gitignore` 強制屏蔽高風險檔名與目錄，且僅允許合成（synthetic）測試語料入庫。
2. **舊版 Nightly Rust Toolchain 漂移**：目前系統預設 `rustc 1.86.0-nightly (2025-02-15)`，AI Agent 產出的 `stable` 語法或新版 crate 可能與舊 nightly 衝突。緩解：以 `rust-toolchain.toml` 鎖定本專案使用 `stable`。
3. **OAuth 認證與 Proxy 不相容風險**：`claude` 與 `codex` 若使用訂閱制 OAuth，自訂 `base_url` 可能遇到額外憑證或 header 校驗失敗。緩解：列為 Phase 2 第一優先實測項，若受阻即早調整為 Hook / MCP 補位。
4. **Presidio NER 對程式碼誤殺率高**：spaCy 預設英文模型易把符號名稱誤判為 `PERSON`。緩解：Phase 3 以「規則優先 + 受控 NER 實體清單 + `allow_list`」進行量化對比。

### 專案結案狀態（Gate 1～5 全數簽核 ✅）
- **定案結論**：**GO（雙軌混合：預設純 Rust 核心 ＋ 選配 `hybrid-tuned` Python Sidecar）**。程式碼／Modem Log 熱路徑採純 Rust（P/R 100%、偵測 P95 `0.105 ms`、Hook `p50=6.43 ms`、Release `8.5 MB`、`5024K`）；英文純文字高敏工單可選配調優後 Python Sidecar（F1 `0.9375`）。
- **交付閉環**：Phase 0～5 全數 Gate 已簽核通過，所有報告與評測數據均已寫入 `reports/001`～`003` 並匯總至本 `PLAN.md`（僅使用合成測試資料）。
