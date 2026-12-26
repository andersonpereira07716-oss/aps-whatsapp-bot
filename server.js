const crypto = require("crypto");
import "dotenv/config";
import express from "express";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { GoogleGenAI } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();


app.use(express.json({ verify: (req, res, buf) => { req.rawBody = buf; } }));
// APS_CORS_FORCE
app.use((req, res, next) => {
  const origin = req.headers.origin;
  res.setHeader("Access-Control-Allow-Origin", origin || "*");
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET,HEAD,PUT,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type,x-admin-token,Authorization");
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
});

app.use((req, res, next) => {
  const origin = req.headers.origin;
  const allowed = (process.env.ALLOWED_ORIGINS || "http://127.0.0.1:4173,http://localhost:4173")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (!origin || allowed.includes("*") || allowed.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin || "*");
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET,PUT,POST,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type,x-admin-token");
  }
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
});

const port = Number(process.env.PORT || 3000);
const modelName = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
const verifyToken = process.env.WEBHOOK_VERIFY_TOKEN || "";
const RULES_FILE = path.join(__dirname, "regras.json");

if (!process.env.GEMINI_API_KEY) {
  console.error("ERRO: defina GEMINI_API_KEY no arquivo .env");
  process.exit(1);
}

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

app.use(express.json({ limit: "64kb" }));
app.use(express.static(__dirname));

const BASE_SYSTEM = [
  "Você é o assistente APS ONE do ambiente de trabalho de Anderson Pereira Silva (Patos-PB).",
  "Responda de forma objetiva, educada e prática em português.",
  "Use estritamente as regras e a base de conhecimento fornecidas.",
  "Se uma informação não estiver nas regras, diga que não consta na base e oriente falar com o suporte no WhatsApp (83) 99876-5554."
].join(" ");

const DEFAULT_KB =
  "Expediente: seg-sex 08h-18h. Suporte: (83) 99876-5554. Responda de forma objetiva e cite quando não souber.";

function loadRules() {
  try {
    if (!fs.existsSync(RULES_FILE)) {
      fs.writeFileSync(RULES_FILE, JSON.stringify({ rules: DEFAULT_KB }, null, 2));
      return DEFAULT_KB;
    }
    const data = JSON.parse(fs.readFileSync(RULES_FILE, "utf8"));
    return String(data.rules || "").trim() || DEFAULT_KB;
  } catch {
    return DEFAULT_KB;
  }
}

function saveRules(rules) {
  fs.writeFileSync(
    RULES_FILE,
    JSON.stringify({ rules: String(rules || "").trim(), updatedAt: new Date().toISOString() }, null, 2)
  );
}

async function askGemini(question, overrideRules = "") {
  const activeRules = (overrideRules || "").trim() || loadRules();
  const systemInstruction = `${BASE_SYSTEM}\n\nRegras do ambiente de trabalho:\n${activeRules}`;

  const response = await ai.models.generateContent({
    model: modelName,
    contents: question,
    config: { systemInstruction }
  });

  return (response.text || "").trim() || "Não consegui gerar uma resposta agora.";
}

// Regras centralizadas para o painel
app.get("/api/rules", (_req, res) => {
  res.json({ rules: loadRules() });
});

app.post("/api/rules", (req, res) => {
  const rules = String(req.body?.rules || "").trim();
  if (!rules) {
    return res.status(400).json({ error: "As regras não podem ficar vazias." });
  }
  saveRules(rules);
  res.json({ ok: true, rules });
});

// Chat do painel index.html
app.post("/api/reply", async (req, res) => {
  try {
    const question = String(req.body?.question || "").trim();
    const rules = String(req.body?.rules || "").trim();

    if (!question) {
      return res.status(400).json({ error: "Campo 'question' é obrigatório." });
    }

    const reply = await askGemini(question, rules);
    return res.json({ reply, model: modelName });
  } catch (err) {
    console.error("Erro em /api/reply:", err);
    return res.status(500).json({ error: "Falha ao consultar a API do Gemini." });
  }
});

// Verificação oficial da WhatsApp Cloud API (Meta)
app.get("/api/webhook/whatsapp", (req, res) => {
  const mode = req.query["hub.mode"];
  const token = req.query["hub.verify_token"];
  const challenge = req.query["hub.challenge"];

  if (mode === "subscribe" && verifyToken && token === verifyToken) {
    console.log("Webhook do WhatsApp verificado com sucesso.");
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// Recebimento de mensagens (aceita formato da Meta ou JSON simples { message })

function verifyMetaSignature(req) {
  const secret = process.env.META_APP_SECRET;
  if (!req.headers["x-hub-signature-256"]) {
    return !secret || req.headers["x-simulador"] === "1";
  }
  if (!secret || !req.rawBody) return false;
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(req.rawBody).digest("hex");
  const sig = Buffer.from(req.headers["x-hub-signature-256"]);
  const exp = Buffer.from(expected);
  return sig.length === exp.length && crypto.timingSafeEqual(sig, exp);
}

async function sendWhatsAppReply(to, text) {
  const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  const token = process.env.WHATSAPP_ACCESS_TOKEN;
  const version = process.env.WHATSAPP_GRAPH_VERSION || "v26.0";
  if (!phoneNumberId || !token || !to || !text) return;
  const res = await fetch(`https://graph.facebook.com/${version}/${phoneNumberId}/messages`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      messaging_product: "whatsapp",
      to,
      type: "text",
      text: { body: text },
    }),
  });
  if (!res.ok) {
    console.error("Erro Cloud API:", res.status, await res.text());
  }
}

app.post("/api/webhook/whatsapp", async (req, res) => {
  try {
    if (typeof verifyMetaSignature === "function" && !verifyMetaSignature(req)) {
      return res.status(401).json({ error: "Assinatura HMAC inválida" });
    }

    const metaMsg = req.body?.entry?.[0]?.changes?.[0]?.value?.messages?.[0];
    const incomingText = String(
      metaMsg?.text?.body || req.body?.message || req.body?.text || ""
    ).trim();

    if (!incomingText) {
      return res.status(200).json({ status: "ignored" });
    }

    const from = metaMsg?.from || req.body?.from || null;
    const reply = await askGemini(incomingText);

    const isRealMetaWebhook = Boolean(req.headers["x-hub-signature-256"] && metaMsg?.from);
    if (isRealMetaWebhook) {
      await sendWhatsAppReply(metaMsg.from, reply);
      return res.sendStatus(200);
    }

    return res.json({ reply, from });
  } catch (err) {
    console.error("Erro em /api/webhook/whatsapp:", err);
    return res.status(500).json({ error: "Erro no webhook." });
  }
});

app.listen(port, () => {
  console.log(`APS ONE Server rodando em http://localhost:${port} (modelo: ${modelName})`);
});
