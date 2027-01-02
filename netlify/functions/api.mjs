import { getStore } from "@netlify/blobs";
import { randomInt, timingSafeEqual } from "node:crypto";

// Zona horaria para decidir cuándo termina el mes (se puede cambiar con la variable TZ_NAME)
const TZ = process.env.TZ_NAME || "America/Bogota";
const MAX_FALLOS = 6;               // intentos fallidos permitidos...
const VENTANA = 15 * 60 * 1000;     // ...cada 15 minutos por conexión

const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const mesActual = () => new Intl.DateTimeFormat("en-CA", { timeZone: TZ }).format(new Date()).slice(0, 7); // AAAA-MM
const limpiar = (c) => String(c || "").replace(/\D/g, "");
const adminOk = (k) => {
  const a = Buffer.from(String(k || "")), b = Buffer.from(process.env.ADMIN_KEY || "");
  return b.length > 0 && a.length === b.length && timingSafeEqual(a, b);
};

export default async (req, ctx) => {
  if (req.method !== "POST") return J({ error: "metodo" }, 405);
  let b;
  try { b = await req.json(); } catch { return J({ error: "json" }, 400); }

  const users = getStore("usuarios2"), datos = getStore("datos2"), intentos = getStore("intentos");
  const ip = String((ctx && ctx.ip) || req.headers.get("x-nf-client-connection-ip") || "x").replace(/[^a-zA-Z0-9]/g, "_");
  const now = Date.now();
  const rec = await intentos.get(ip, { type: "json" });
  const vigente = rec && now - rec.t < VENTANA;
  if (vigente && rec.n >= MAX_FALLOS) return J({ error: "espera" }, 429);
  const fallo = async () => {
    await intentos.setJSON(ip, { n: (vigente ? rec.n : 0) + 1, t: vigente ? rec.t : now });
    await sleep(600);
  };
  const act = b.action, cm = mesActual();

  // ----- administración (solo con tu ADMIN_KEY) -----
  if (["admin-list", "admin-create", "admin-update", "admin-edit", "admin-delete", "admin-bulk"].includes(act)) {
    if (!adminOk(b.key)) { await fallo(); return J({ error: "clave" }, 401); }
    if (act === "admin-create") {
      let code = "";
      for (let i = 0; i < 80 && !code; i++) {
        const c = String(randomInt(0, 100000)).padStart(5, "0");
        if (!(await users.get(c))) code = c;
      }
      if (!code) return J({ error: "lleno" }, 409);
      await users.setJSON(code, { label: String(b.label || "").slice(0, 40), created: now, validMonth: cm });
      return J({ code });
    }
    if (act === "admin-update") {
      const c = limpiar(b.code), u = await users.get(c, { type: "json" });
      if (u) { u.validMonth = b.enable ? cm : "0000-00"; await users.setJSON(c, u); }
      return J({ ok: true });
    }
    if (act === "admin-edit") {
      const c = limpiar(b.code), u = await users.get(c, { type: "json" });
      if (!u) return J({ error: "nada" }, 404);
      const n = b.newCode === undefined ? c : limpiar(b.newCode);
      if (n.length !== 5) return J({ error: "formato" }, 400);
      if (n !== c && (await users.get(n))) return J({ error: "existe" }, 409);
      u.label = String(b.label ?? u.label ?? "").slice(0, 40);
      await users.setJSON(n, u);
      if (n !== c) {
        const d = await datos.get(c, { type: "json" });
        if (d) { await datos.setJSON(n, d); await datos.delete(c); }
        await users.delete(c);
      }
      return J({ ok: true });
    }
    if (act === "admin-delete") {
      const c = limpiar(b.code);
      await users.delete(c);
      await datos.delete(c);
      return J({ ok: true });
    }
    const { blobs } = await users.list();
    if (act === "admin-bulk") {
      for (const x of blobs) {
        const u = await users.get(x.key, { type: "json" });
        if (u) { u.validMonth = b.enable ? cm : "0000-00"; await users.setJSON(x.key, u); }
      }
      return J({ ok: true });
    }
    const out = [];
    for (const x of blobs) out.push({ code: x.key, ...(await users.get(x.key, { type: "json" })) });
    return J({ month: cm, users: out });
  }

  // ----- personas con código -----
  const code = limpiar(b.code);
  const u = code.length === 5 ? await users.get(code, { type: "json" }) : null;
  if (!u) { await fallo(); return J({ error: "codigo" }, 401); }
  if (!(u.validMonth >= cm)) return J({ error: "bloqueado" }, 403);  // mes vencido: falta que lo habilites

  if (act === "login") {
    const d = await datos.get(code, { type: "json" });
    return J({ label: u.label, data: d ? d.data : null, updated: d ? d.updated : 0 });
  }
  if (act === "save") {
    if (JSON.stringify(b.data || {}).length > 900000) return J({ error: "grande" }, 413);
    await datos.setJSON(code, { data: b.data, updated: now });
    return J({ ok: true, updated: now });
  }
  return J({ error: "accion" }, 400);
};

export const config = { path: "/api" };
