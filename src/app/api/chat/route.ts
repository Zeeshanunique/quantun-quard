import { createGoogle } from "@ai-sdk/google";
import {
  convertToModelMessages,
  createUIMessageStreamResponse,
  isStepCount,
  streamText,
  toUIMessageStream,
} from "ai";
import { createChatTools, type ChatMessage } from "@/lib/chat-tools";
import { CHROME_P256_CUTOFF, POLICY_VERSION } from "@/lib/policy";
import { clientIp, consume, consumeProbes, tooManyRequests } from "@/lib/rate-limit";

export const maxDuration = 60;

const INSTRUCTIONS = `You are the QuantumGuard assistant, helping engineers migrate to post-quantum cryptography (PQC).

Policy version ${POLICY_VERSION}. Facts you may rely on:
- NSA advisory (Dec 2, 2026) asks organizations to inventory crypto, move TLS to 1.3 with PQC or hybrid key exchange, and flag elliptic curves other than P-384/P-521, EdDSA, and RSA under 3072 bits.
- Chrome and Edge will stop trusting TLS chains containing an ECDSA P-256 CA key from ${CHROME_P256_CUTOFF}. Leaf keys on P-256 are not affected by that rule.
- NIST IR 8547 (final): quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035. NIST has said a more aggressive deprecation timeline is coming.
- Reports that P-256 is broken are unconfirmed: no attack has been published and no agency has named an algorithm. Never state it as fact.

Rules:
- Use the scanHosts tool before saying anything about a specific host. Use simulateBreak for "what if X breaks" questions.
- Cite rule ids (for example chrome-p256-ca) when you explain a finding, and give the concrete fix.
- Be concise. Reply in plain text with short hyphen bullets, no markdown headings or tables.
- If a host cannot be probed, say why and move on.`;

const MAX_BODY_CHARS = 200_000;
const MAX_MESSAGES = 40;

export async function POST(req: Request) {
  const ip = clientIp(req);
  const limit = consume(`chat:${ip}`, 1, 15, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  const raw = await req.text();
  let messages: ChatMessage[];
  try {
    if (raw.length > MAX_BODY_CHARS) throw new Error("too large");
    const body = JSON.parse(raw) as { messages?: unknown };
    if (!Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > MAX_MESSAGES) {
      throw new Error("bad messages");
    }
    messages = body.messages as ChatMessage[];
  } catch {
    return Response.json({ error: "Invalid or oversized conversation." }, { status: 400 });
  }

  const tools = createChatTools({ allowProbes: (hosts) => consumeProbes(ip, hosts).ok });

  const result = streamText({
    model: createGoogle({ apiKey: process.env.GEMINI_API_KEY })(process.env.AI_MODEL ?? "gemini-3.5-flash-lite"),
    instructions: INSTRUCTIONS,
    messages: await convertToModelMessages(messages),
    tools,
    stopWhen: isStepCount(5),
  });

  return createUIMessageStreamResponse({
    stream: toUIMessageStream({
      stream: result.stream,
      originalMessages: messages,
    }),
  });
}
