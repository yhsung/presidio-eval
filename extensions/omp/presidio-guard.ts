interface ToolCallEvent {
  toolCallId?: string;
  toolName?: string;
  input?: unknown;
}

interface ToolResultEvent {
  toolCallId?: string;
  toolName?: string;
  content?: unknown;
  isError?: boolean;
}

interface ExtensionContext {
  sessionManager?: {
    getSessionId?: () => string;
  };
}

interface ExtensionAPI {
  on(
    event: "tool_call",
    handler: (
      event: ToolCallEvent,
      ctx?: ExtensionContext,
    ) => Promise<{ block?: boolean; reason?: string; input?: unknown } | void>,
  ): void;
  on(
    event: "tool_result",
    handler: (
      event: ToolResultEvent,
      ctx?: ExtensionContext,
    ) => Promise<{ content?: unknown } | void>,
  ): void;
}

const DEFAULT_GATEWAY_URL = "http://127.0.0.1:8787";

function getGatewayUrl(): string {
  return (process.env.PRESIDIO_GW_URL ?? DEFAULT_GATEWAY_URL).replace(/\/+$/, "");
}

function getSessionId(ctx?: ExtensionContext): string {
  const fromCtx = ctx?.sessionManager?.getSessionId?.();
  if (fromCtx && fromCtx.trim().length > 0) {
    return fromCtx;
  }
  return process.env.PRESIDIO_SESSION_ID ?? "omp-ext";
}

function isFailClosed(): boolean {
  return process.env.PRESIDIO_GW_FAIL_CLOSED === "1";
}

async function postVaultJson<T>(path: string, body: unknown): Promise<T> {
  const resp = await fetch(`${getGatewayUrl()}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    throw new Error(`presidio-gw HTTP ${resp.status}`);
  }
  return (await resp.json()) as T;
}

export default function presidioGuard(pi: ExtensionAPI): void {
  pi.on("tool_result", async (event, ctx) => {
    if (event.content === undefined) {
      return;
    }
    try {
      const data = await postVaultJson<{ content: unknown }>("/v1/vault/mask", {
        session_id: getSessionId(ctx),
        content: event.content,
      });
      return { content: data.content };
    } catch (err) {
      if (isFailClosed()) {
        return {
          content: [
            {
              type: "text",
              text: `[presidio-gw blocked tool_result: daemon unavailable (${String(err)})]`,
            },
          ],
        };
      }
      console.error("[presidio-guard] /v1/vault/mask failed; passing through:", err);
    }
  });

  pi.on("tool_call", async (event, ctx) => {
    if (event.input === undefined) {
      return;
    }
    try {
      const data = await postVaultJson<{
        blocked: boolean;
        rule?: string;
        reason?: string;
        input: unknown;
      }>("/v1/vault/unmask", {
        session_id: getSessionId(ctx),
        tool_name: event.toolName ?? "unknown",
        input: event.input,
      });

      if (data.blocked) {
        return {
          block: true,
          reason: data.reason ?? `Blocked by presidio-gw (${data.rule ?? "exfil_guard"})`,
        };
      }
      return { input: data.input };
    } catch (err) {
      if (isFailClosed()) {
        return {
          block: true,
          reason: `Blocked by presidio-gw fail-closed policy (${String(err)})`,
        };
      }
      console.error("[presidio-guard] /v1/vault/unmask failed; passing through:", err);
    }
  });
}
