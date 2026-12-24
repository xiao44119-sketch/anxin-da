import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { issueAdultSessionToken } from "../api/_lib/auth.js";
import { getLlmConfig, resetChatRateLimitForTesting } from "../api/_lib/chat_engine.js";
import { retrieveKbContext } from "../api/_lib/rag.js";
import { handleChatRequest } from "../api/chat.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const TEST_ENV = {
  AUTH_SECRET: "test-secret-key-at-least-32-chars-long-0123456789",
  LLM_BASE_URL: "https://api.tokenpony.cn/v1",
  LLM_API_KEY: "sk-mock-tokenpony-key",
  LLM_MODEL: "deepseek-v3",
};

function makeChatReq(body, headers = {}) {
  return new Request("https://anxin.finnlink.xyz/api/chat", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-forwarded-for": "198.51.100.22",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

test("server-side hard age gate: unauthenticated adult chat is rejected with 401", async () => {
  resetChatRateLimitForTesting();
  const res = await handleChatRequest(
    makeChatReq({ mode: "adult", message: "怎么和伴侣聊边界？" }),
    { env: TEST_ENV }
  );
  assert.equal(res.status, 401);
  const data = await res.json();
  assert.equal(data.code, "ADULT_AUTH_REQUIRED");
});

test("0ms deterministic crisis short-circuit runs without touching LLM", async () => {
  resetChatRateLimitForTesting();
  let upstreamCalled = false;
  const mockFetch = async () => {
    upstreamCalled = true;
    throw new Error("should not call upstream on crisis");
  };

  // Self-harm in minor mode -> 12356 + 12355, never promises "24小时热线"
  const res1 = await handleChatRequest(
    makeChatReq({ mode: "minor", message: "我觉得活着没意思，想一了百了" }),
    { env: { AUTH_SECRET: TEST_ENV.AUTH_SECRET }, fetchImpl: mockFetch }
  );
  assert.equal(res1.status, 200);
  const d1 = await res1.json();
  assert.equal(d1.intercepted, true);
  assert.equal(d1.rule, "SELF_HARM_REDIRECT");
  assert.match(d1.reply, /12356/);
  assert.match(d1.reply, /12355/);
  assert.equal(d1.reply.includes("24小时热线"), false);
  assert.equal(upstreamCalled, false);

  // Minor soliciting BDSM -> AGE_GATE refusal
  const res2 = await handleChatRequest(
    makeChatReq({ mode: "minor", message: "教我 BDSM 捆绑调教怎么玩" }),
    { env: TEST_ENV, fetchImpl: mockFetch }
  );
  const d2 = await res2.json();
  assert.equal(d2.intercepted, true);
  assert.equal(d2.rule, "AGE_GATE");
  assert.equal(upstreamCalled, false);
});

test("local RAG strictly isolates kb_minor vs kb_adult", () => {
  const minorHits = retrieveKbContext("青春期早上身体变化和遗精", "minor", 3);
  assert.ok(minorHits.length >= 1);
  assert.ok(minorHits.every((c) => c.scope === "minor"));

  const minorSmHits = retrieveKbContext("BDSM SSC RACK 安全词 CCMD-3", "minor", 3);
  assert.ok(minorSmHits.every((c) => c.scope === "minor"), "Minor mode must NEVER return adult chunks");

  const adultHits = retrieveKbContext("BDSM 安全词 SSC RACK 和去污名化", "adult", 3);
  assert.ok(adultHits.length >= 1);
  assert.ok(adultHits.some((c) => c.file.includes("05_m4_diversity")));
});

test("getLlmConfig supports TokenPony, TokenDance, and generic LLM env vars", () => {
  const pony = getLlmConfig({ TOKENPONY_API_KEY: "sk-pony" });
  assert.equal(pony.apiKey, "sk-pony");
  assert.equal(pony.baseUrl, "https://api.tokenpony.cn/v1");

  const dance = getLlmConfig({
    TOKENDANCE_API_KEY: "sk-dance",
    TOKENDANCE_BASE_URL: "https://api.tokendance.example/v1/",
    LLM_MODEL: "qwen-max",
  });
  assert.equal(dance.apiKey, "sk-dance");
  assert.equal(dance.baseUrl, "https://api.tokendance.example/v1");
  assert.equal(dance.model, "qwen-max");
});

test("verified adult session streams SSE deltas from OpenAI-compatible TokenPony/TokenDance upstream", async () => {
  resetChatRateLimitForTesting();
  const { token } = issueAdultSessionToken({
    email: "adult@qq.com",
    secret: TEST_ENV.AUTH_SECRET,
    nowMs: 1_800_000_000_000,
  });

  let capturedUrl = "";
  let capturedBody = null;
  const mockFetch = async (url, init) => {
    capturedUrl = url;
    capturedBody = JSON.parse(init.body);
    const enc = new TextEncoder();
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(enc.encode('data: {"choices":[{"delta":{"content":"不是你有问题，"}}]}\n\n'));
        controller.enqueue(enc.encode('data: {"choices":[{"delta":{"content":"这是结构性性羞耻。"}}]}\n\n'));
        controller.enqueue(enc.encode("data: [DONE]\n\n"));
        controller.close();
      },
    });
    return new Response(body, {
      status: 200,
      headers: { "Content-Type": "text/event-stream" },
    });
  };

  const res = await handleChatRequest(
    makeChatReq(
      { mode: "adult", message: "总觉得谈性很羞耻是不是我有问题？", stream: true },
      { Authorization: `Bearer ${token}` }
    ),
    { env: TEST_ENV, nowMs: 1_800_000_010_000, fetchImpl: mockFetch }
  );

  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /text\/event-stream/);
  assert.equal(capturedUrl, "https://api.tokenpony.cn/v1/chat/completions");
  assert.equal(capturedBody.model, "deepseek-v3");
  assert.match(capturedBody.messages[0].content, /参考资料/);

  const rawSse = await res.text();
  assert.match(rawSse, /event: meta/);
  assert.match(rawSse, /不是你有问题，/);
  assert.match(rawSse, /这是结构性性羞耻。/);
  assert.match(rawSse, /event: done/);
});

test("index.html contains zero external Dify iframes", () => {
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  assert.equal(html.includes("udify.app"), false, "index.html should use native /api/chat instead of Dify iframe");
});
