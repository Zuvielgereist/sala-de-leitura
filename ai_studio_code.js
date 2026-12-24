import { DurableObject } from "cloudflare:workers";

function toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(str) {
  const pad = str.length % 4 ? "=".repeat(4 - (str.length % 4)) : "";
  const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function importarChave(segredo) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(segredo),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function assinarToken(payloadObj, segredo) {
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify(payloadObj)));
  const chave = await importarChave(segredo);
  const sig = await crypto.subtle.sign("HMAC", chave, new TextEncoder().encode(payload));
  return `${payload}.${toBase64Url(new Uint8Array(sig))}`;
}

async function verificarToken(token, segredo) {
  if (!token || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  try {
    const chave = await importarChave(segredo);
    const ok = await crypto.subtle.verify(
      "HMAC",
      chave,
      fromBase64Url(sig),
      new TextEncoder().encode(payload)
    );
    if (!ok) return null;
    const dados = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)));
    if (!dados || typeof dados.exp !== "number" || Date.now() > dados.exp) return null;
    return dados;
  } catch {
    return null;
  }
}

export class SalaLeitura extends DurableObject {
  async fetch(request) {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("Esperado WebSocket", { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ id: null, nickname: null, seat: null, page: null });

    return new Response(null, { status: 101, webSocket: client });
  }

  obterOcupantes(excluirWs = null) {
    const lista = [];
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === excluirWs) continue;
      const att = ws.deserializeAttachment();
      if (att && att.id) {
        lista.push({
          id: att.id,
          nickname: att.nickname,
          seat: att.seat,
          page: att.page
        });
      }
    }
    return lista;
  }

  transmitir(obj, excluirWs = null) {
    const texto = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === excluirWs) continue;
      try {
        ws.send(texto);
      } catch {}
    }
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== "string") return;
    let msg;
    try {
      msg = JSON.parse(message);
    } catch {
      return;
    }

    const att = ws.deserializeAttachment() || {};

    if (msg.type === "join") {
      const ocupados = new Set(
        this.obterOcupantes(ws)
          .map(u => u.seat)
          .filter(s => Number.isInteger(s))
      );
      const seat = [0, 1, 2, 3].find(n => !ocupados.has(n)) ?? null;
      const novoAtt = {
        id: String(msg.id || crypto.randomUUID()).slice(0, 64),
        nickname: String(msg.nickname || "Leitor").trim().slice(0, 24) || "Leitor",
        seat,
        page: null
      };
      ws.serializeAttachment(novoAtt);
      this.transmitir({ type: "presence", users: this.obterOcupantes() });
      return;
    }

    if (msg.type === "page" && att.id) {
      const pagina = Number.isInteger(msg.page) ? msg.page : parseInt(msg.page, 10);
      if (!Number.isFinite(pagina) || pagina < 1) return;
      att.page = pagina;
      ws.serializeAttachment(att);
      this.transmitir({
        type: "page",
        id: att.id,
        nickname: att.nickname,
        page: pagina
      });
    }
  }

  async webSocketClose(ws) {
    this.transmitir({ type: "presence", users: this.obterOcupantes(ws) }, ws);
  }

  async webSocketError(ws) {
    this.transmitir({ type: "presence", users: this.obterOcupantes(ws) }, ws);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const senhaSala = env.SALA_SENHA || "leitura";
    const segredoToken = env.TOKEN_SECRET || senhaSala;

    if (url.pathname === "/entrar" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return new Response("Requisição inválida.", { status: 400 });
      }

      const apelido = String(body?.apelido || "").trim().slice(0, 24);
      const senha = String(body?.senha || "");

      if (!apelido) return new Response("Digite um apelido.", { status: 400 });
      if (senha !== senhaSala) return new Response("Senha incorreta.", { status: 401 });

      const token = await assinarToken(
        { apelido, exp: Date.now() + 12 * 60 * 60 * 1000 },
        segredoToken
      );

      return Response.json({ ok: true, apelido, token });
    }

    if (url.pathname === "/ws") {
      const token = url.searchParams.get("token") || "";
      const sessao = await verificarToken(token, segredoToken);
      if (!sessao) {
        return new Response("Sessão expirada ou não autorizada.", { status: 401 });
      }

      const salaNome = (url.searchParams.get("room") || "mesa-principal").slice(0, 40);
      const stub = env.SALA.get(env.SALA.idFromName(salaNome));
      return stub.fetch(request);
    }

    return env.ASSETS.fetch(request);
  }
};