# Presidio 整合至本機 AI Coding CLI（agy / omp / claude / codex）之機敏資料防護與 Tool Call 保全架構分析

> **文件資訊（Metadata）**
> - **建立日期**：2026-11-30
> - **文件定位**：調研與架構決策參考（未修改既有程式碼）
> - **對象專案**：[`/Volumes/Samsung970EVOPlus/dev-projects/presidio`](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio)
> - **對象工具與本機已確認版本**：
>   - `agy`：`1.5.20`（`/Users/yhsung/.local/bin/agy`）
>   - `omp`：`19.1.1`（`/opt/homebrew/bin/omp`）
>   - `claude`（Claude Code）：`2.1.325`（`/Users/yhsung/.local/bin/claude`）
>   - `codex`（Codex CLI）：`0.171.0`（`/opt/homebrew/bin/codex`）

---

## 1. 執行摘要（Executive Summary）

要將 Presidio 套用到 `agy`、`omp`、`claude`、`codex` 四套本機 CLI Agent，同時達成「**機敏資料不流向遠端 LLM**」與「**本地端 tool call 仍能正確執行**」，**不能直接使用 Presidio 預設的不可逆遮罩（`<PERSON>`、`redact`）或內建 `encrypt`/`decrypt`**。

**建議核心架構**：採用「**單一本機常駐 Presidio Vault Daemon + 分層接入**」：

1. **核心層（Reversible Surrogate Vault）**：在本機常駐一個 Presidio 服務（以 `uv` 管理 Python 環境，預先載入 `AnalyzerEngine` 與 `AnonymizerEngine`），在記憶體中維護每個 Session 的雙向映射表（`真值 ↔ 確定性短代號`，例如 `10.24.8.15 ↔ __PII_IP_1__`）。
   - **Outbound（Agent → LLM）**：將提示詞、檔案內容與工具輸出中的機敏值替換為短代號。
   - **Inbound（LLM → Agent）**：在工具呼叫（`tool_use` / `function_call`）返回本機後、實際執行本地工具前，於本機將代號精準還原為真值，使 `Read`、`Edit`、`Grep`、`Bash` 等工具對真值無感且 100% 正常運作。
2. **接入層（依工具原生能力分層）**：
   - **`claude`、`codex`、`omp`（首選 Local LLM Proxy）**：透過設定 `baseUrl` / `ANTHROPIC_BASE_URL` / `model_providers.<id>.base_url` 導向本機反向代理，在單一位置一次攔截所有使用者提示詞、檔案讀取結果、指令輸出與回傳的 tool call 參數。其中 `omp` 亦支援透過原生 TypeScript Extension 攔截 `tool_result` 與 `tool_call`。
   - **`agy`（Hook 阻斷 + Presidio MCP Server 組合拳）**：依本機規則與參考文件確認，`agy` 無公開自訂 REST `base_url` 設定，且其 `PostToolUse` hook 不回傳工具輸出並固定回傳 `{}`。因此 `agy` 無法以透明 Proxy 攔截內建 `read_file`/`run_command` 輸出，需改採 `PreInvocation` 急停阻斷、`PreToolUse` 擋掉直接讀取敏感路徑／指令改寫，並將敏感查詢改道至**內建 Presidio 雙向遮罩的 MCP Server**。

---

## 2. 問題本質：為何原生 Presidio 遮罩會破壞本地 Tool Call

### 2.1 不可逆遮罩會直接打壞所有寫入與精準比對工具

若直接使用 Presidio 預設的 `replace`（產生 `<PERSON>`、`<EMAIL_ADDRESS>`、`<IP_ADDRESS>`）或 `redact` / `hash` / `mask`：

- **`Edit` / `apply_patch` 失敗**：LLM 看到的檔案內容是 `host = "<IP_ADDRESS>"`，產生 `Edit(old_string='host = "<IP_ADDRESS>"', ...)` 時，本機檔案實際內容為 `host = "10.24.8.15"`，字串比對失敗。
- **`Write` / `Edit` 污染原始碼**：即便寫入成功，本機程式碼或設定檔中的真實設定會被覆寫成 `<IP_ADDRESS>` 佔位符。
- **`Grep` / `Bash` 查詢失效**：LLM 想追查某位使用者或某個主機 IP 的關聯 log 時，會下出 `rg "<IP_ADDRESS>"` 或 `ssh <IP_ADDRESS>`，導致本地工具查無結果或執行錯誤。

### 2.2 內建 `encrypt` / `DeanonymizeEngine` 不適用於 Agent Tool Call

檢視 Presidio 原始碼可確認兩項架構上的不相容：

1. **`DeanonymizeEngine` 依賴原始字元偏移量**：
   [deanonymize_engine.py](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/presidio-anonymizer/presidio_anonymizer/deanonymize_engine.py#L16-L30) 的 `deanonymize(text, entities: List[OperatorResult], operators)` 必須傳入先前記錄的精確位置清單（`start` / `end` offset）。當資料經過 LLM 推理並在全新的 JSON tool argument 中重組、移動位置或局部引用時，原始偏移量完全無效。
2. **AES-CBC 密文過長且破壞結構與 Prompt Cache**：
   Presidio 內建的 `encrypt`（`aes_cipher.py`）輸出為較長的 Base64 字串，會消耗大量 token、破壞 JSON/程式碼排版、容易在 LLM 編輯或截斷時損毀，且若採隨機 IV 會讓相同真值在不同 turn 變成不同密文，破壞 LLM 的 Prompt Caching 與跨段落關聯推理。

> [!IMPORTANT]
> 本機官方已提醒（見 [README.MD](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/README.MD#L55)）：Presidio 仰賴自動偵測機制，**無法保證 100% 找出所有機敏資訊**，必須搭配外洩阻斷與權限隔離等額外防線。

---

## 3. 核心架構設計：Reversible Surrogate Vault + Local Proxy

### 3.1 系統架構與資料流（Architectures）

```mermaid
flowchart LR
  subgraph Local["本機環境（真值永不離開本機）"]
    Tools["本地工具（Read / Edit / Bash / MCP）"]
    Agent["Agent CLI（claude / codex / omp）"]
    Proxy["本機 Presidio Proxy（127.0.0.1 常駐）"]
    Vault["Session Vault（real <-> __PII_TYPE_N__）"]
  end
  LLM["遠端 LLM API"]

  Tools <-->|"100% 真值執行"| Agent
  Agent -->|"Outbound: Prompt + Tool Output"| Proxy
  Proxy <-->|"Analyzer + Custom Operator 遮罩"| Vault
  Proxy -->|"僅含代號（無真值）"| LLM
  LLM -->|"回傳文字 + tool_use（含代號）"| Proxy
  Proxy <-->|"JSON 解析後遞迴還原代號"| Vault
  Proxy -->|"還原為真值的 tool_use"| Agent
```

### 3.2 一次完整 Tool Call 往返時序（Sequence）

```mermaid
sequenceDiagram
  participant User as 使用者 / 本機檔案
  participant CLI as Agent CLI (claude/codex/omp)
  participant Proxy as 本機 Presidio Proxy + Vault
  participant LLM as 遠端 LLM API

  CLI->>User: 本地 Read("config.yaml") 取得真值 10.24.8.15
  CLI->>Proxy: 送出對話歷史 + tool_result（含 10.24.8.15）
  Proxy->>Proxy: Presidio 偵測並映射 10.24.8.15 -> __PII_IP_1__
  Proxy->>LLM: 轉送已遮罩 payload（僅含 __PII_IP_1__）
  LLM-->>Proxy: 回傳 SSE tool_use: Edit(old="__PII_IP_1__", new="__PII_IP_1__:8443")
  Proxy->>Proxy: 緩衝完整 tool arguments JSON，解析後還原 __PII_IP_1__ -> 10.24.8.15
  Proxy-->>CLI: 回傳已還原的 tool_use（10.24.8.15 -> 10.24.8.15:8443）
  CLI->>User: 本地執行 Edit，檔案正確修改且未殘留代號
```

### 3.3 四大關鍵工程設計

1. **單一常駐 Daemon（避免冷啟動延遲）**：
   `presidio-analyzer` 載入 spaCy 模型（如 `en_core_web_lg`）需要數秒與可觀記憶體。不可在每次 hook 或每次 CLI 呼叫時重新啟動 Python；應使用 `uv` 在本機啟動一個常駐的 FastAPI（或 Unix Domain Socket）Daemon，供所有 Agent、Hook 與 MCP Server 共用。
2. **Session 內確定性短代號（Deterministic Surrogate）**：
   利用 `presidio-anonymizer` 的 `custom` operator（實作基礎可參考 [example_custom_lambda_anonymizer.py](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/docs/samples/python/example_custom_lambda_anonymizer.py#L15-L21)），在同一 Session 內將相同的唯一真值穩定映射至同一個短代號（如 `__PII_EMAIL_1__`、`__PII_IP_1__`）。
   - **優點**：相同實體在多輪對話與多個檔案間保持一致（LLM 能判斷兩處為同一個人/IP），且不變動歷史前綴，完整保留遠端 LLM 的 **Prompt Caching**。
   - **格式保留變體（選用）**：針對有嚴格語法校驗的欄位（例如合法 IPv4 網段或 Email 格式），可改用保留格式的擬名（如 RFC 5737 文件保留網段 `198.51.100.1` 或 `pii-1@example.invalid`），避免在語言分析或語法檢查中報錯。
   - **生命週期**：映射表僅存於記憶體（或加密暫存檔），Session 結束即清除，**嚴禁在 log 中寫入 `entity.text` 明文**。
3. **Tool 參數「解析 JSON 後遞迴還原」與 Streaming 邊界處理**：
   - **Structured JSON Rehydration**：遠端 LLM 回傳 `tool_use` / `function_call` 時，其 `arguments` / `input` 常以分段 JSON token 串流。Proxy 應將該筆 tool call 的 JSON 參數完整緩衝，以 `json.loads()` 解析後遞迴替換字串節點中的 `__PII_*__` 代號，再 `json.dumps()` 送回 CLI。這能避免真值本身含有雙引號 `"`、換行 `\n` 或反斜線 `\` 時直接字串替換把 JSON 弄壞；且本來就須等完整參數才能執行本地工具，實務上幾乎無額外體感延遲。
   - **文字流 Holdback Buffer**：針對 LLM 回傳給使用者看的一般文字串流（SSE delta），維護一個小型滑動緩衝區（當結尾出現未閉合的 `__PII_` 前綴時暫緩幾個字元再輸出），即可防止代號跨 chunk 被切斷而漏還原。
4. **外洩防呆（Exfiltration Guard）**：
   雙向還原意味著只要 LLM 在 tool 參數寫出 `__PII_IP_1__`，本地工具就會取得真值。因此必須搭配 `PreToolUse` / `tool_call` 規則防呆：禁止未經確認將敏感檔案或疑似外傳指令（`curl`、`wget`、`scp`、`nc`、`git push` 等）透過本地工具送往外部網路。

---

## 4. 四個 CLI Agent 整合能力矩陣與落地方案

以下根據本機實際安裝的檔案、手冊與公開能力查證結果整理（尚未於本機實機起 Proxy 測試的部分於第 8 節標明）：

| 工具（本機版本） | 攔截機制與已查證邊界 | 推薦落地方案 | 限制與注意事項 |
| :--- | :--- | :--- | :--- |
| **`claude`**<br>(Claude Code `2.1.325`) | • 支援 `ANTHROPIC_BASE_URL` 覆寫<br>• `PreToolUse` 支援 `updatedInput` 與 `deny`<br>• `PostToolUse` 的 `updatedMCPToolOutput` 對 MCP 穩定，但對內建 `Read`/`Bash` 改寫視版本而異（常被忽略或受限） | **首選 Local Proxy**：設定 `ANTHROPIC_BASE_URL` 指向本機 Proxy（攔截 `/v1/messages` 與 SSE）；搭配 `PreToolUse` 阻擋直讀 `.env`/金鑰檔與外傳指令。 | 覆蓋 100% 使用者輸入與所有內建工具結果，且不依賴不穩定的 `PostToolUse` 內建工具改寫。 |
| **`codex`**<br>(Codex CLI `0.171.0`) | • `~/.codex/config.toml` 支援 `model_providers.<id>.base_url`（`wire_api = "responses"`）<br>• `codex features list` 確認 `hooks` 為 `stable` (`true`)<br>• `PreToolUse` 可阻擋/改寫；`PostToolUse` 僅能 audit 或加 `additionalContext`，無法替換原生工具輸出 | **首選 Local Proxy**：於 `config.toml` 切換至指向本機 Proxy 的 `model_provider`；搭配 `~/.codex/hooks.json` 的 `PreToolUse` 做外洩防護。 | 若使用 ChatGPT 訂閱 OAuth 登入而非 API Key，需先實測 `model_providers.*.base_url` 在該認證模式下是否如預期轉發。 |
| **`omp`**<br>(Oh My Pi `19.1.1`) | • 支援自訂 provider `baseUrl`<br>• 原生 TS Extension（`~/.omp/agent/extensions/`）透過 `ExtensionAPI` 提供 `tool_call`（可回 `{ block, input, additionalContext }`）與 `tool_result`（可回 `{ content, details, isError, additionalContext }`） | **雙軌可選**：<br>1. 共用同一套 **Local Proxy**（覆蓋率最完整，包含手貼 prompt）<br>2. 輕量 **TS Extension**：在 `tool_result` 呼叫本機 Presidio Daemon 遮罩、在 `tool_call` 還原參數。 | 四者中本地 Hook/Extension 能力最完整；若單靠 `tool_call`/`tool_result`，使用者手動輸入的 prompt 仍需補攔截或配合 Proxy。 |
| **`agy`**<br>(Antigravity CLI `1.5.20`) | • **無**公開自訂 REST `base_url`（透過系統 OAuth/keyring 直連 Google 端點）<br>• 依本機 [hooks.md](file:///Users/yhsung/.gemini/antigravity-cli/builtin/skills/agy-customizations/docs/hooks.md) 實測文件：<br>  - `PreToolUse` 支援 `decision: "deny"` 與頂層 `overwrite`<br>  - `PostToolUse` **input 不含工具輸出，且 stdout 固定期待 `{}`**<br>  - `PreInvocation` 僅能 `injectSteps` 或 `terminationBehavior: "terminate"`（不能改寫既有訊息） | **組合拳防禦（無法透明 Proxy）**：<br>1. **Presidio MCP Server**：把查 log、查 DB、讀機敏目錄包成 MCP 工具，在 MCP 內部執行「先遮罩再回傳 / 收參先還原再執行」。<br>2. **`PreToolUse`（`hooks.json`）**：擋掉直接 `read_file`/`run_command` 讀取敏感目錄，要求改用安全 MCP；或用 `overwrite` 把特定指令管線導向本機遮罩器。<br>3. **`PreInvocation`**：掃描 `lastUserInput`（及 `transcriptPath` 最新紀錄），命中機敏直接回 `"terminationBehavior": "terminate"` 急停。 | 無法對內建 `read_file` 做「透明遮罩後放行」，只能採取「**事前急停阻斷**」或「**強制改道走 Presidio MCP / 離線先擬名之工作區**」。 |

### 各工具整合設定示意（概念範例）

#### A. `claude`（透過環境變數導向 Local Proxy）
```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8787/anthropic"
claude
```

#### B. `codex`（透過 `~/.codex/config.toml` 自訂 provider）
```toml
model = "your-model-id"
model_provider = "presidio_proxy"

[model_providers.presidio_proxy]
name = "Local Presidio Vault Proxy"
base_url = "http://127.0.0.1:8787/openai/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
```

#### C. `omp`（Extension 攔截範例骨架：`~/.omp/agent/extensions/presidio-guard.ts`）
```typescript
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

export default function presidioGuard(pi: ExtensionAPI): void {
  // Outbound before model sees tool output: mask via local Presidio Daemon
  pi.on("tool_result", async (event) => {
    const masked = await callLocalPresidioDaemon("/mask", {
      sessionId: event.toolCallId,
      content: event.content,
    });
    return { content: masked.content };
  });

  // Inbound before local tool executes: rehydrate surrogates back to real values
  pi.on("tool_call", async (event) => {
    const restored = await callLocalPresidioDaemon("/unmask", {
      input: event.input,
    });
    return { input: restored.input };
  });
}
```
*(註：上述 `ExtensionAPI` 呼叫方式係依據公開文件整理，正式啟用前需依 `omp 19.1.1` 實際型別定義調整欄位細節。)*

#### D. `agy`（`.agents/hooks.json` 急停 + 路徑阻斷）
依本機 [hooks.md](file:///Users/yhsung/.gemini/antigravity-cli/builtin/skills/agy-customizations/docs/hooks.md#L183-L349) 規格，`PreInvocation` 可用 `terminationBehavior: "terminate"` 搭配 `errorMessage` 阻斷送往模型；`PreToolUse` 可對 `read_file` / `run_command`（或其他工具）做 `deny` 或頂層 `overwrite`：

```json
{
  "presidio-dlp-guard": {
    "PreInvocation": [
      {
        "type": "command",
        "command": "uv run ~/.local/share/presidio-guard/agy_pre_invocation.py",
        "timeout": 5
      }
    ],
    "PreToolUse": [
      {
        "matcher": "read_file|run_command",
        "hooks": [
          {
            "type": "command",
            "command": "uv run ~/.local/share/presidio-guard/agy_pre_tool.py",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

---

## 5. Presidio 偵測與工程場景調校要點

若直接套用 Presidio 預設設定於程式開發與系統除錯場景，會遇到「**該抓的抓不到、不該抓的亂換**」兩個問題，務必先做以下客製化：

### 5.1 補寫工程與領域專屬 `PatternRecognizer`

Presidio 預設識別器主要涵蓋一般 PII（人名、Email、電話、信用卡、SSN、IP 等），對開發與電信／系統工程常見機敏格式涵蓋不足，建議在獨立設定檔或 Python 註冊層補齊：
- **憑證與密鑰**：API Key（`sk-...`、`AIza...`、`ghp_...`）、JWT（`eyJ...`）、PEM Private Key 區塊、DB Connection String 密碼。
- **基礎設施與內部識別**：公司內部網段（CIDR）、內部網域、特定客戶或專案代號字典（使用 `PatternRecognizer(deny_list=...)`）。
- **無線通訊／Modem Log 專屬欄位**（若用於分析電信或測試 log）：IMSI、IMEI、MSISDN、SUPI、基地台識別碼（Cell ID / ECGI / NCGI）等，建議依格式規則搭配上下文關鍵字（`context`）撰寫精確 `PatternRecognizer`，避免誤傷一般十六進位數值或序號。

### 5.2 降低程式碼與 Log 的 NER 誤判（False Positive）

`en_core_web_lg` 等 spaCy NER 模型容易把程式變數名稱、函式名、Class 名或縮寫誤判為 `PERSON` 或 `LOCATION`。一旦誤換，會大幅降低 LLM 讀寫程式碼的正確率。建議參考 [presidio-cli/README.md](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/presidio-cli/README.md#L71-L93) 的配置思路：
1. **明確限制 `entities` 清單**：程式開發場景優先開啟高精準度規則型實體（憑證、Email、IP、電話、自訂專案代號），對高雜訊 NER 實體（如 `PERSON`、`NRP`、`DATE_TIME`）視場景關閉或僅在純文字／工單／Log 描述欄位開啟。
2. **調高 `threshold`**（例如 `0.7`～`0.85`）過濾低信心誤判。
3. **維護專案級 `allow_list`**：將常見模組名、技術詞彙、公開 RFC 測試值加入白名單。

### 5.3 已知極限邊界（不可逆失效場景）

即使採用 Reversible Surrogate Vault，以下邊界仍須預先認知並以規範避開：
- **雜湊／校驗和工具**：若本地指令對輸入字串計算 SHA256 / CRC，LLM 無法憑代號推算真值的 hash。
- **Byte-offset / 字串長度依賴邏輯**：若程式碼依賴目標字串的精確字元長度（例如定長 binary parser 測試範例），長度改變會影響判斷（可改用「等長格式保留代號」部分緩解）。
- **LLM 拆解重組代號**：若 LLM 把 `__PII_EMAIL_1__` 拆成前半與後半再拼接，或只取使用者名稱部分，則無法觸發精確代號還原。使用完整的 `__PII_TYPE_N__` 邊界 token 並於 system prompt 提醒「勿拆解佔位符」可顯著降低此問題。

---

## 6. 建議導入路線與待決事項

### 導入方案比較

| 方案 | 範圍與做法 | 優點 | 缺點／工作量 |
| :--- | :--- | :--- | :--- |
| **方案 A（推薦先做）** | 建置一個 `uv` 託管的本機 `presidio-vault-proxy`（同時相容 Anthropic Messages + OpenAI Responses API），先打通 `claude` + `codex` + `omp`；另為 `agy` 補上 `PreInvocation` 急停 hook 與一個示範用 **Presidio MCP Server**。 | 一處實作涵蓋三套主流 CLI，且同時保住 100% 原生工具能力與 Prompt Cache。 | 需實作 HTTP/SSE 雙協議代理與 JSON tool argument 緩衝還原邏輯。 |
| **方案 B（最輕量試水溫）** | 先只建常駐 `presidio-vault` HTTP Daemon，搭配 `omp` TS Extension 與 `agy` 急停 Hook + MCP Server，暫不動用 LLM Reverse Proxy。 | 無需處理 SSE streaming 與 OAuth header 相容性，最快可驗證 Presidio 偵測率與工程誤判率。 | 無法為 `claude` 與 `codex` 的內建 `Read`/`Bash` 輸出提供透明雙向遮罩。 |

### 下一步需確認的決策事項

1. **機敏資料清單與領域範圍**：除基本 PII 外，需納管哪些憑證規則、內部專案代號或電信／Modem log 欄位（IMSI/IMEI/MSISDN 等）？
2. **優先採行方案**：先走 **方案 A**（Proxy 一次覆蓋 `claude`/`codex`/`omp` + `agy` 防呆）或 **方案 B**（Daemon + `omp` Extension 試水溫）？
3. **驗證認證模式**：目前本機 `claude` 與 `codex` 主要以 API Key 運作，或使用訂閱帳號 OAuth？

---

## 7. 佐證與已驗證來源

- Presidio 偵測侷限性聲明（自動偵測無法保證 100% 召回）：[`README.MD`](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/README.MD#L55)
- `DeanonymizeEngine` 必須傳入原始 `OperatorResult` 位置偏移量，無法直接還原重組字串：[`deanonymize_engine.py`](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/presidio-anonymizer/presidio_anonymizer/deanonymize_engine.py#L16-L30)
- `custom` operator 支援傳入 lambda 做客製雙向/擬名替換：[`example_custom_lambda_anonymizer.py`](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/docs/samples/python/example_custom_lambda_anonymizer.py#L15-L21)
- Presidio CLI 的 `entities` / `allow` / `threshold` 過濾設計：[`presidio-cli/README.md`](file:///Volumes/Samsung970EVOPlus/dev-projects/presidio/presidio-cli/README.md#L71-L93)
- `agy` Hook 規格（`PreToolUse` 頂層 `overwrite`、`PostToolUse` 不含工具輸出且固定 `{}`、`PreInvocation` 支援 `terminationBehavior: "terminate"`）：[`hooks.md`](file:///Users/yhsung/.gemini/antigravity-cli/builtin/skills/agy-customizations/docs/hooks.md#L222-L349)
- 本機工具版本與旗標實查：`agy 1.5.20`、`omp 19.1.1`、`claude 2.1.325`、`codex-cli 0.171.0`（`codex features list` 顯示 `hooks` 為 `stable: true`）。

---

## 8. 尚未驗證的落差（Verification Gaps）

以下項目在本次純分析階段尚未進行實機執行測試，進入 PoC 實作時應優先驗證：

1. **OAuth 訂閱模式下的 Proxy 相容性**：當 `claude` 或 `codex` 使用訂閱 OAuth 而非純 API Key 時，覆寫 `ANTHROPIC_BASE_URL` 或 `model_providers.*.base_url` 是否仍可正常通過授權標頭與憑證驗證，尚未實測。
2. **`claude 2.1.325` 內建工具的 `PostToolUse` 行為**：公開討論顯示 `updatedMCPToolOutput` 針對 MCP 有效，但 `updatedToolOutput` 對 `Read`/`Bash` 等內建工具的支持度隨版本變動，本機尚未實測；故本報告以 Local Proxy 作為主方案。
3. **`omp 19.1.1` Extension API 型別與載入實測**：第 4 節之 `ExtensionAPI`（`tool_call` / `tool_result`）依公開文件整理，尚未在 `~/.omp/agent/extensions/` 寫入測試檔驗證實際執行與返回值格式。
4. **中文／雙語與工程 Log 偵測基準（Precision / Recall）**：Presidio 預設英文模型對繁體中文姓名及複雜系統／Modem log 的誤報與漏報尚未以去識別化樣本跑過基準測試。
