#!/usr/bin/env node
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { POST as sendCodePost } from "../api/auth/send-code.js";
import { POST as verifyCodePost } from "../api/auth/verify-code.js";
import { GET as sessionGet } from "../api/auth/session.js";
import { POST as chatPost } from "../api/chat.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// Minimal .env.local loader for local dev (never overrides explicit process.env)
for (const envFile of [".env.local", ".env"]) {
  const fullPath = path.join(ROOT, envFile);
  if (!fs.existsSync(fullPath)) continue;
  const lines = fs.readFileSync(fullPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".webp": "image/webp",
  ".md": "text/markdown; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
};

const API_ROUTES = new Map([
  ["POST /api/auth/send-code", sendCodePost],
  ["POST /api/auth/verify-code", verifyCodePost],
  ["GET /api/auth/session", sessionGet],
  ["POST /api/chat", chatPost],
]);

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks);
}

const PORT = Number(process.env.PORT || 3088);

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://127.0.0.1:${PORT}`);
    const routeKey = `${req.method} ${url.pathname}`;

    if (url.pathname.startsWith("/api/")) {
      const handler = API_ROUTES.get(routeKey);
      if (!handler) {
        res.writeHead(404, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ ok: false, error: "Not Found" }));
        return;
      }

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) headers.set(k, v.join(", "));
        else if (typeof v === "string") headers.set(k, v);
      }
      if (!headers.has("x-forwarded-for") && req.socket?.remoteAddress) {
        headers.set("x-forwarded-for", req.socket.remoteAddress);
      }

      const hasBody = !["GET", "HEAD"].includes(req.method || "GET");
      const rawBody = hasBody ? await readBody(req) : undefined;
      const webReq = new Request(url.toString(), {
        method: req.method,
        headers,
        body: rawBody && rawBody.length ? rawBody : undefined,
      });

      const webRes = await handler(webReq);
      const outHeaders = {};
      webRes.headers.forEach((v, k) => {
        outHeaders[k] = v;
      });
      res.writeHead(webRes.status, outHeaders);
      const buf = Buffer.from(await webRes.arrayBuffer());
      res.end(buf);
      return;
    }

    // Static file serving (prevent path traversal & block sensitive files)
    let relPath = decodeURIComponent(url.pathname);
    if (relPath === "/") relPath = "/index.html";
    const safePath = path.resolve(ROOT, "." + relPath);
    if (!safePath.startsWith(ROOT)) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
    const base = path.basename(safePath);
    if (base.startsWith(".env") || relPath.startsWith("/api/") || relPath.startsWith("/.git")) {
      res.writeHead(403);
      res.end("Forbidden");
      return;
    }
    if (!fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
      res.writeHead(404);
      res.end("Not Found");
      return;
    }
    const ext = path.extname(safePath).toLowerCase();
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    fs.createReadStream(safePath).pipe(res);
  } catch (err) {
    console.error("[dev_server]", err);
    res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ ok: false, error: "Internal Server Error" }));
  }
});

server.listen(PORT, "127.0.0.1", () => {
  const mode = process.env.SMTP_USER && process.env.SMTP_PASS
    ? `SMTP (${process.env.SMTP_HOST || "smtp.qq.com"})`
    : process.env.DEV_OTP_PREVIEW === "true"
      ? "DEV_OTP_PREVIEW (mock code returned in response)"
      : "Unconfigured SMTP (returns 503 safely)";
  console.log(`[anxin-da] Local server listening at http://127.0.0.1:${PORT} | Auth mail mode: ${mode}`);
});
