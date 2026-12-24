import {
  extractClientIp,
  getAuthSecret,
  jsonResponse,
  verifyAdultSessionToken,
} from "./_lib/auth.js";
import {
  buildUpstreamMessages,
  checkAndConsumeChatRate,
  getLlmConfig,
  runSafetyPrecheck,
} from "./_lib/chat_engine.js";
import { retrieveKbContext } from "./_lib/rag.js";

function sseEvent(eventName, dataObj) {
  return `event: ${eventName}\ndata: ${JSON.stringify(dataObj)}\n\n`;
}

export async function handleChatRequest(request, deps = {}) {
  const env = deps.env || process.env;
  const nowMs = deps.nowMs || Date.now();
  const fetchImpl = deps.fetchImpl || fetch;

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "请求格式错误，请使用 JSON 发送消息。" }, 400);
  }

  const rawMessage = typeof body?.message === "string" ? body.message.trim() : "";
  if (!rawMessage) {
    return jsonResponse({ ok: false, error: "请输入你想咨询的问题。" }, 400);
  }
  if (rawMessage.length > 1500) {
    return jsonResponse({ ok: false, error: "单条提问请控制在 1500 字以内。" }, 400);
  }

  const requestedMode = body?.mode === "adult" ? "adult" : "minor";

  // Hard server-side age isolation: adult mode requires valid HMAC session token
  if (requestedMode === "adult") {
    const secret = getAuthSecret(env);
    if (!secret) {
      console.error("[api/chat] AUTH_SECRET missing in production while verifying adult session.");
      return jsonResponse({ ok: false, error: "服务端认证未配置，当前仅开放青少版。" }, 503);
    }
    const authHeader = request.headers.get("authorization") || "";
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    const token = match ? match[1].trim() : "";
    const verified = verifyAdultSessionToken({ token, secret, nowMs });
    if (!verified.ok) {
      return jsonResponse(
        { ok: false, code: "ADULT_AUTH_REQUIRED", error: "成年版对话需先完成 18+ 邮箱验证登录。" },
        401
      );
    }
  }

  // Per-IP abuse protection
  const ip = extractClientIp(request);
  const rate = checkAndConsumeChatRate(ip, nowMs);
  if (!rate.allowed) {
    return jsonResponse(
      { ok: false, error: `提问频率较高，请 ${rate.retryAfterSec} 秒后再试。`, retryAfterSec: rate.retryAfterSec },
      429,
      { "Retry-After": String(rate.retryAfterSec) }
    );
  }

  // 1. Deterministic 0ms safety & crisis short-circuit (runs even without LLM key!)
  const safety = runSafetyPrecheck(rawMessage, requestedMode);
  if (safety.intercepted) {
    return jsonResponse(
      {
        ok: true,
        mode: requestedMode,
        intercepted: true,
        rule: safety.rule,
        reply: safety.reply,
        sources: safety.sources,
      },
      200
    );
  }

  // 2. Check OpenAI-compatible provider config (TokenPony / TokenDance / etc.)
  const llm = getLlmConfig(env);
  if (!llm.apiKey) {
    console.error("[api/chat] LLM_API_KEY is not configured.");
    return jsonResponse(
      {
        ok: false,
        code: "LLM_NOT_CONFIGURED",
        error: "实时大模型接口尚未配置 API Key（请管理员在 Vercel 填入 TokenPony / TokenDance 的 LLM_API_KEY、LLM_BASE_URL 与 LLM_MODEL）。你仍可使用「离线示范」体验精选问答。",
      },
      503
    );
  }

  // 3. Local isolated RAG retrieval (strictly scoped to minor or adult)
  const ragChunks = retrieveKbContext(rawMessage, requestedMode, 3);
  const sources = ragChunks.map((c) => `${c.docTitle} · ${c.heading}`);
  const messages = buildUpstreamMessages({
    mode: requestedMode,
    message: rawMessage,
    history: body?.history,
    ragChunks,
  });

  const wantStream = body?.stream !== false;
  const endpoint = `${llm.baseUrl}/chat/completions`;

  try {
    const upstream = await fetchImpl(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${llm.apiKey}`,
      },
      body: JSON.stringify({
        model: llm.model,
        messages,
        temperature: requestedMode === "minor" ? 0.55 : 0.65,
        max_tokens: requestedMode === "minor" ? 550 : 900,
        stream: wantStream,
      }),
    });

    if (!upstream.ok) {
      const errText = await upstream.text().catch(() => "");
      console.error(`[api/chat] upstream error status=${upstream.status} detail=${errText.slice(0, 260)}`);
      const statusMsg =
        upstream.status === 402
          ? "上游模型账户额度不足（402），请管理员检查 TokenPony / TokenDance 余额。"
          : upstream.status === 429
            ? "当前咨询人数较多，模型接口限流，请几秒后重试。"
            : upstream.status === 401
              ? "模型 API Key 无效或已过期，请管理员核对 Vercel 环境变量。"
              : "模型服务暂时开小差了，请稍后重试或切到「离线示范」。";
      return jsonResponse({ ok: false, code: `UPSTREAM_${upstream.status}`, error: statusMsg }, 502);
    }

    const contentType = upstream.headers.get("content-type") || "";
    if (!wantStream || !contentType.includes("text/event-stream") || !upstream.body) {
      const data = await upstream.json();
      const reply = data?.choices?.[0]?.message?.content?.trim() || "";
      if (!reply) {
        return jsonResponse({ ok: false, error: "模型未返回有效内容，请稍后重试。" }, 502);
      }
      return jsonResponse(
        {
          ok: true,
          mode: requestedMode,
          model: llm.model,
          reply,
          sources,
        },
        200
      );
    }

    // Stream clean normalized SSE events to browser
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();

    const stream = new ReadableStream({
      async start(controller) {
        controller.enqueue(
          encoder.encode(sseEvent("meta", { mode: requestedMode, model: llm.model, sources }))
        );
        const reader = upstream.body.getReader();
        let buffer = "";
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split(/\r?\n/);
            buffer = lines.pop() || "";

            for (const line of lines) {
              const trimmed = line.trim();
              if (!trimmed.startsWith("data:")) continue;
              const payloadStr = trimmed.slice(5).trim();
              if (!payloadStr || payloadStr === "[DONE]") continue;
              try {
                const parsed = JSON.parse(payloadStr);
                const delta = parsed?.choices?.[0]?.delta?.content;
                if (typeof delta === "string" && delta.length > 0) {
                  controller.enqueue(encoder.encode(sseEvent("delta", { text: delta })));
                }
              } catch {
                // Ignore partial/comment SSE frames
              }
            }
          }
          controller.enqueue(encoder.encode(sseEvent("done", { ok: true })));
          controller.close();
        } catch (err) {
          console.error("[api/chat] stream relay error:", err?.message || err);
          controller.enqueue(encoder.encode(sseEvent("error", { error: "流式连接中断，请重试。" })));
          controller.close();
        }
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-store, must-revalidate",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (err) {
    console.error("[api/chat] fetch upstream failed:", err?.message || err);
    return jsonResponse({ ok: false, error: "连接大模型服务超时，请稍后重试。" }, 502);
  }
}

export async function POST(request) {
  return handleChatRequest(request);
}
