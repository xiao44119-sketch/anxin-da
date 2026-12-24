import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");

// Split markdown docs by level-2/3 headings into clean 250-700 char RAG chunks
function parseMarkdownToChunks(filePath, scope) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, "utf8");
  const baseName = path.basename(filePath);
  const titleMatch = raw.match(/^#\s+(.+)$/m);
  const docTitle = titleMatch ? titleMatch[1].trim() : baseName;

  const sections = raw.split(/\n(?=##\s+)/);
  const chunks = [];
  for (let i = 0; i < sections.length; i++) {
    const text = sections[i].trim();
    if (!text || text.length < 40) continue;
    const hMatch = text.match(/^#{1,3}\s+(.+)$/m);
    const heading = hMatch ? hMatch[1].trim() : docTitle;
    chunks.push({
      id: `${scope}:${baseName}#${i}`,
      scope,
      file: baseName,
      docTitle,
      heading,
      text: text.slice(0, 1200),
    });
  }
  return chunks;
}

let cachedAdultChunks = null;
let cachedMinorChunks = null;

export function loadKbChunks(scope) {
  if (scope === "minor") {
    if (!cachedMinorChunks) {
      const dir = path.join(ROOT, "kb_minor_uploads");
      const files = fs.existsSync(dir)
        ? fs.readdirSync(dir).filter((f) => f.endsWith(".md")).sort()
        : [];
      cachedMinorChunks = files.flatMap((f) => parseMarkdownToChunks(path.join(dir, f), "minor"));
    }
    return cachedMinorChunks;
  }

  if (!cachedAdultChunks) {
    const dir = path.join(ROOT, "kb_adult_uploads");
    const files = fs.existsSync(dir)
      ? fs.readdirSync(dir).filter((f) => f.endsWith(".md")).sort()
      : [];
    cachedAdultChunks = files.flatMap((f) => parseMarkdownToChunks(path.join(dir, f), "adult"));
  }
  return cachedAdultChunks;
}

// Extract CJK bigrams + alphanumeric tokens for zero-dependency Chinese/English RAG retrieval
function tokenize(text) {
  const clean = String(text || "").toLowerCase();
  const tokens = new Set();
  const words = clean.match(/[a-z0-9]{2,}/g) || [];
  for (const w of words) tokens.add(w);

  const cjkRuns = clean.match(/[\u4e00-\u9fff]+/g) || [];
  for (const run of cjkRuns) {
    if (run.length === 1) {
      tokens.add(run);
    } else {
      for (let i = 0; i < run.length - 1; i++) {
        tokens.add(run.slice(i, i + 2));
      }
      if (run.length >= 3) {
        for (let i = 0; i < run.length - 2; i++) {
          tokens.add(run.slice(i, i + 3));
        }
      }
    }
  }
  return tokens;
}

const DOMAIN_SYNONYMS = [
  ["晨勃", "遗精", "青春期", "发育", "变大", "生理反应"],
  ["避孕", "安全套", "套套", "安全期", "体外", "紧急避孕药", "短效", "怀孕"],
  ["艾滋", "hiv", "性病", "sti", "梅毒", "淋病", "hpv", "检测", "窗口期", "vct", "pep"],
  ["羞耻", "脏", "自责", "不敢聊", "双重标准", "规训"],
  ["原生家庭", "依恋", "讨好", "回避", "焦虑", "ace", "童年", "缺爱"],
  ["同意", "consent", "边界", "拒绝", "强迫", "沉默", "撤回"],
  ["sm", "bdsm", "捆绑", "安全词", "ssc", "rack", "多元", "同性恋", "性少数", "lgbt", "ccmd"],
  ["裸照", "私密照", "勒索", "网友", "哥哥", "刷礼物", "单独见面", "诱骗"],
  ["热线", "报警", "求助", "110", "120", "12355", "12338", "12356"],
];

function expandQueryTokens(query) {
  const base = tokenize(query);
  const lower = String(query || "").toLowerCase();
  for (const group of DOMAIN_SYNONYMS) {
    if (group.some((kw) => lower.includes(kw))) {
      for (const kw of group) {
        for (const t of tokenize(kw)) base.add(t);
      }
    }
  }
  return base;
}

export function retrieveKbContext(query, scope = "minor", topK = 3) {
  // Hard isolation: minor mode NEVER touches kb_adult_uploads
  const safeScope = scope === "adult" ? "adult" : "minor";
  const chunks = loadKbChunks(safeScope);
  if (!chunks.length) return [];

  const qTokens = expandQueryTokens(query);
  if (!qTokens.size) return [];

  const scored = [];
  for (const chunk of chunks) {
    const titleTokens = tokenize(`${chunk.docTitle} ${chunk.heading}`);
    const bodyTokens = tokenize(chunk.text);
    let score = 0;
    for (const t of qTokens) {
      if (titleTokens.has(t)) score += 3;
      if (bodyTokens.has(t)) score += 1;
    }
    if (score > 0) {
      scored.push({ chunk, score });
    }
  }

  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, topK).map((s) => s.chunk);
}
