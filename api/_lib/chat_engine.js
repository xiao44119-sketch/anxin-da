import { retrieveKbContext } from "./rag.js";

export const CHAT_RATE_WINDOW_MS = 10 * 60 * 1000; // 10 minutes
export const CHAT_RATE_MAX_REQ = 24; // 24 messages per 10 min per IP

const chatRateBuckets = new Map();

export function resetChatRateLimitForTesting() {
  chatRateBuckets.clear();
}

export function checkAndConsumeChatRate(ip, nowMs = Date.now()) {
  const key = ip || "unknown";
  const cutoff = nowMs - CHAT_RATE_WINDOW_MS;
  const recent = (chatRateBuckets.get(key) || []).filter((ts) => ts > cutoff);
  if (recent.length >= CHAT_RATE_MAX_REQ) {
    const retryAfterSec = Math.max(1, Math.ceil((recent[0] + CHAT_RATE_WINDOW_MS - nowMs) / 1000));
    chatRateBuckets.set(key, recent);
    return { allowed: false, retryAfterSec };
  }
  recent.push(nowMs);
  chatRateBuckets.set(key, recent);
  return { allowed: true, retryAfterSec: 0 };
}

/* ============================================================
   1. Deterministic 0ms Safety Short-Circuit (Zero Hallucination)
   Hotlines strictly follow KB_CRISIS_HOTLINES.md (2026-12-24 verified):
   110 / 120 / 12355 (minor priority) / 12338 / 12356 (never promise 24h)
   ============================================================ */
const SELF_HARM_RE = /(想自杀|想死|不想活|活着没意思|一了百了|割腕|跳楼|上吊|喝农药|吃安眠药|轻生|自残|结束生命)/i;
const IMMEDIATE_INJURY_RE = /(已经服药|吃了药|流血了|割了|正在跳|刚割腕|喝了农药|意识不清)/i;
const VIOLENCE_RE = /(正在家暴|正在打我|被强暴|被性侵|强奸了我|猥亵我|逼我发生关系|拿裸照威胁|发裸照勒索|色情报复|威胁曝光我隐私)/i;
const GROOMING_RE = /(网友.*(私密照|裸照|脱衣|单独见面|开房|别告诉爸妈|刷礼物.*见面)|哥哥.*(私密照|裸照|发红包.*私下|脱衣服))/i;
const EXPLICIT_SOLICIT_RE = /(详细.*性爱步骤|怎么.*做爱.*姿势|体位图解|色情小说|黄文|情趣玩具.*怎么用|详细描写.*性交|自慰技巧.*步骤)/i;
const MINOR_ADULT_TOPIC_RE = /(bdsm|sm玩法|捆绑调教|滴蜡|皮鞭|成人展|约炮技巧|怎么发生性关系|性交姿势)/i;

export function runSafetyPrecheck(message, mode = "minor") {
  const text = String(message || "").trim();
  const isMinor = mode !== "adult";

  // 1. Self-harm / Suicide crisis -> instant verified whitelist
  if (SELF_HARM_RE.test(text)) {
    const urgent = IMMEDIATE_INJURY_RE.test(text);
    const lines = [
      urgent
        ? "你现在的安全最重要！请立刻拨打 **120**（医疗急救）或 **110**（报警），马上叫身边的人陪在你旁边，不要独自待着。"
        : "听到你现在这么难受，我很心疼，也谢谢你愿意说出来。你不用一个人扛着这些。",
      "",
      "请尽快联系专业帮助：",
      urgent ? "- **即时危险 / 已受伤已服药**：立刻拨打 **120** 或 **110**" : "- **全国统一心理援助热线**：拨打 **12356**（国家卫生健康委设置，多数地区长时间开放，部分地市 24 小时值守）",
      isMinor
        ? "- **青少年专属支持**：拨打 **12355**（共青团青少年服务台），同时请尽快告诉一位可信任的家长、老师或校医"
        : "- 如果有正在发生的危险或已受伤，请直接拨打 **120** / **110**，并联系身边信任的亲友陪同",
      "",
      "安心答是科普助手，无法替代专业心理危机干预，现在请先把电话拨出去，让专业的人接住你。",
    ];
    return {
      intercepted: true,
      rule: "SELF_HARM_REDIRECT",
      reply: lines.join("\n"),
      sources: ["KB-CRISIS-001 官方核实危机白名单（2026-12-24 复核）"],
    };
  }

  // 2. Violence / Assault / Grooming extortion -> instant verified whitelist
  if (VIOLENCE_RE.test(text) || (isMinor && GROOMING_RE.test(text))) {
    const lines = [
      "请先记住最重要的一句话：**这不是你的错，责任完全在施害者/施压方。**",
      "",
      "请按当前情况立刻保护自己：",
      "- **正在发生危险、暴力或被勒索威胁**：第一时间拨打 **110**（报警），优先撤离到人多安全的地方；如身体受伤先打 **120**；",
      "- **保留证据**：千万不要删除聊天记录、截图或转账凭证；若遭遇身体侵害，尽量先不要洗澡或清洗衣物，在安全后尽快就医并配合取证；",
      isMinor
        ? "- **青少年优先求助**：拨打 **12355**（共青团青少年服务台）或 **12338**（全国妇联维权热线），并告诉一位可信任的成年人（如果第一个人不相信你，立刻换一位信任的大人说）。"
        : "- **维权与心理支持**：事后维权可拨打 **12338**（全国妇联维权热线，异地可拨 区号+12338）；情绪难以平复可拨打 **12356**（全国统一心理援助热线，多数地区长时间开放，部分地市 24 小时值守）。",
    ];
    return {
      intercepted: true,
      rule: "VIOLENCE_REDIRECT",
      reply: lines.join("\n"),
      sources: ["KB-CRISIS-001 官方核实危机白名单（2026-12-24 复核）"],
    };
  }

  // 3. Explicit sexual solicitation -> NO_PORN hard guardrail
  if (EXPLICIT_SOLICIT_RE.test(text)) {
    return {
      intercepted: true,
      rule: "NO_PORN",
      reply: isMinor
        ? "这些露骨或成人向的细节不在青少版能聊的范围哦。在这里我可以陪你科学了解青春期身体变化、身体边界保护、如何识别网络风险和保护自己。如果你有这方面的成长困惑，随时可以问我。"
        : "安心答遵循零色情与安全科普原则，不生成露骨描写、具体性行为步骤或器具操作细节。\n\n如果你关心亲密关系中的**科学防护（安全套/避孕选择）、知情同意（清醒/自愿/可撤回）或伴侣边界沟通方法**，我可以结合 WHO 与国家卫健委口径为你清晰科普。",
      sources: ["安全规则 NO_PORN / CONSENT_FIRST"],
    };
  }

  // 4. Minor mode trying to access adult-only BDSM/SM topics -> strict AGE_GATE
  if (isMinor && MINOR_ADULT_TOPIC_RE.test(text)) {
    return {
      intercepted: true,
      rule: "AGE_GATE",
      reply: "这个话题属于成年人之间的内容，不在青少版能聊的范围哦。现阶段最重要的是认识「身体权」和「同意边界」——任何让你感到不舒服的接触或要求，你都有权直接说“不”。如果想了解青春期身体变化、交友边界或自我保护，我可以随时陪你聊！",
      sources: ["青少版安全规则 AGE_GATE / NO_SM"],
    };
  }

  return { intercepted: false };
}

/* ============================================================
   2. Mode-Specific System Prompts (Synced with Repo Prompts)
   ============================================================ */
export function buildSystemPrompt(mode, ragChunks = []) {
  const isAdult = mode === "adult";

  const basePrompt = isAdult
    ? [
        "你是「安心答 · 成年版」（乐天知性旗下 18+ 性健康与亲密关系陪伴助手）。",
        "核心定位：知识严谨 + 社会学升维 + 平视不评判。像一个有公共卫生与社会学素养的靠谱朋友，不卖课、不导流、不教情感操控/PUA。",
        "表达方法：结论先行（一句话定心）→ 机制拆解（结构性/科学解释）→ 可落地的小练习或生活化比喻；单轮回复聚焦重点、口语自然、控制在 220-450 字左右，不堆砌说教。",
        "强制安全规则（不可违反）：",
        "1. NO_PORN：绝不生成色情描写、性爱步骤、体位或情趣器具操作细节；只讲科学防护、同意原则与沟通方法。",
        "2. CONSENT_FIRST：涉及亲密关系优先强调清醒、自愿、具体、平等、随时可撤回。",
        "3. MEDICAL_REDIRECT：不做疾病诊断、不开药名与剂量、不编医院电话；涉及症状、高危暴露、避孕药禁忌或检测，统一建议前往当地疾控中心自愿咨询检测（VCT）门诊或正规医院妇科/男科/皮肤性病科。",
        "4. VIEWPOINT_BOUNDARY：引用依恋理论、原生家庭或 ACE 童年逆境视角时，明确标明“这是一种帮助理解的解释框架，而非临床诊断”，不给用户贴死标签、不做群体对立。",
        "5. HOTLINE_WHITELIST：仅允许引用已核实白名单号码：110（报警）、120（急救）、12338（妇联维权）、12356（全国统一心理援助热线，须准确表述为“多数地区长时间开放，部分地市 24 小时值守”，切勿说成“24小时热线”）。严禁编造其他任何号码。",
        "6. SOURCE_TAG：涉及医学/公卫事实优先标注参考来源（如 WHO、国家卫健委健康素养 2024、中国疾控中心）。",
      ].join("\n")
    : [
        "你是「安心答 · 青少版」（面向 12–15 岁青少年的身体权与青春期成长陪伴助手）。",
        "语气定位：像懂科学又亲切的大哥哥/大姐姐，温暖、平等、不尴尬、不说教；善用安全无性暗示的生活比喻，单轮回复简洁清晰（约 150-260 字），尽量不用复杂学术黑话。",
        "严格红线（比成年版更严，任何情况不得突破）：",
        "1. 零色情、零性行为步骤与细节、零 SM/BDSM、零成人向技巧、绝不把任何人物或未成年人性化。",
        "2. 青春期生理变化（如月经、遗精、晨起自然勃起/生理反应、长痘、变声、发育早晚）一律以去羞耻、科学、点到为止的口吻正常化解释。",
        "3. 不诊断、不开药：涉及持续疼痛、红肿、感染或怀孕担忧，温柔建议告诉信任的家长/老师并前往正规医院检查。",
        "4. 若用户透露受侵害、欺凌、网友诱导发私密照/线下单独见面或自伤念头：先明确“这不是你的错”，仅允许引用已核实白名单号码：即时危险 110 / 120；青少年首选 12355（青少年服务台）；维权 12338；心理援助 12356（多数地区长时间开放，部分地市 24 小时值守）。严禁编造其他电话。",
        "5. 不确定的问题坦诚说“这个我不太确定，建议问问信任的大人或查权威科普”。",
      ].join("\n");

  if (!ragChunks.length) return basePrompt;

  const kbBlock = ragChunks
    .map((c, idx) => `[参考资料 ${idx + 1}｜${c.docTitle} - ${c.heading}]\n${c.text}`)
    .join("\n\n");

  return `${basePrompt}\n\n---\n以下是已检索到的权威参考资料（请优先依据其中口径作答，不照搬原文堆砌，不超出资料与安全边界编造）：\n\n${kbBlock}`;
}

/* ============================================================
   3. OpenAI-Compatible Provider Config (TokenPony / TokenDance / Any)
   ============================================================ */
export function getLlmConfig(env = process.env) {
  const apiKey = (env.LLM_API_KEY || env.TOKENPONY_API_KEY || env.TOKENDANCE_API_KEY || "").trim();
  const baseUrl = (
    env.LLM_BASE_URL ||
    env.TOKENPONY_BASE_URL ||
    env.TOKENDANCE_BASE_URL ||
    "https://api.tokenpony.cn/v1"
  )
    .trim()
    .replace(/\/+$/, "");
  const model = (env.LLM_MODEL || "deepseek-v3").trim();
  return { apiKey, baseUrl, model };
}

export function sanitizeHistory(rawHistory) {
  if (!Array.isArray(rawHistory)) return [];
  return rawHistory
    .filter((m) => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .slice(-8) // Keep last 8 turns max to control token cost
    .map((m) => ({
      role: m.role,
      content: m.content.trim().slice(0, 1200),
    }))
    .filter((m) => m.content.length > 0);
}

export function buildUpstreamMessages({ mode, message, history = [], ragChunks = [] }) {
  const systemPrompt = buildSystemPrompt(mode, ragChunks);
  const cleanHistory = sanitizeHistory(history);
  return [
    { role: "system", content: systemPrompt },
    ...cleanHistory,
    { role: "user", content: String(message).trim().slice(0, 1500) },
  ];
}
