const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "access-control-allow-origin": "*" }
});

const cors = () => new Response(null, { headers: {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
  "access-control-allow-headers": "content-type,authorization"
}});

const enc = new TextEncoder();
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));

async function sign(value, secret) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  return b64url(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}
async function makeToken(secret) {
  const payload = b64url(enc.encode(JSON.stringify({ role:"admin", exp: Date.now() + 8*60*60*1000 })));
  return payload + "." + await sign(payload, secret);
}
async function validToken(request, secret) {
  const token = request.headers.get("authorization")?.replace(/^Bearer\s+/i,"");
  if (!token || !token.includes(".")) return false;
  const [payload, signature] = token.split(".");
  if (await sign(payload, secret) !== signature) return false;
  try { const data = JSON.parse(new TextDecoder().decode(fromB64url(payload))); return data.role === "admin" && data.exp > Date.now(); }
  catch { return false; }
}
function makeKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  const raw = Array.from(bytes, b => "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[b % 32]).join("");
  return "CYBER-" + raw.match(/.{1,6}/g).join("-");
}
const adminOnly = async (request, env) => validToken(request, env.ADMIN_SECRET);

export default {
 async fetch(request, env) {
  if (request.method === "OPTIONS") return cors();
  const url = new URL(request.url);
  try {
   if (url.pathname === "/api/health") return json({ok:true, service:"Cyber - Sever"});
   if (url.pathname === "/api/admin/login" && request.method === "POST") {
    const body = await request.json();
    if (!env.ADMIN_PASSWORD || !env.ADMIN_SECRET) return json({error:"Server chưa cấu hình ADMIN_PASSWORD/ADMIN_SECRET"},500);
    if (typeof body.password !== "string" || body.password !== env.ADMIN_PASSWORD) return json({error:"Mật khẩu không chính xác"},401);
    return json({ok:true, token: await makeToken(env.ADMIN_SECRET), expires_in:28800});
   }
   if (url.pathname === "/api/verify" && request.method === "POST") {
    const body = await request.json();
    const key = String(body.key || "").trim().toUpperCase();
    if (!key) return json({ok:false, message:"Vui lòng nhập KEY"},400);
    const row = await env.DB.prepare("SELECT id, expires_at, revoked FROM keys WHERE key_value = ?").bind(key).first();
    if (!row) return json({ok:false, message:"KEY không tồn tại"});
    if (row.revoked) return json({ok:false, message:"KEY đã bị thu hồi"});
    if (row.expires_at !== 0 && row.expires_at <= Date.now()) return json({ok:false, message:"KEY đã hết hạn", expired:true});
    await env.DB.prepare("UPDATE keys SET last_verified_at = ? WHERE id = ?").bind(Date.now(),row.id).run();
    return json({ok:true, message:"Xác thực KEY thành công", expires_at:row.expires_at});
   }
   if (url.pathname.startsWith("/api/admin/")) {
    if (!await adminOnly(request,env)) return json({error:"Không có quyền truy cập"},401);
    if (url.pathname === "/api/admin/keys" && request.method === "GET") {
     const {results} = await env.DB.prepare("SELECT id,key_value,duration_label,created_at,expires_at,revoked,last_verified_at FROM keys ORDER BY created_at DESC LIMIT 500").all();
     return json({keys:results, stats:{
      total:results.length,
      active:results.filter(k=>!k.revoked && (k.expires_at===0 || k.expires_at>Date.now())).length,
      expired:results.filter(k=>!k.revoked && k.expires_at!==0 && k.expires_at<=Date.now()).length,
      revoked:results.filter(k=>k.revoked).length
     }});
    }
    if (url.pathname === "/api/admin/keys" && request.method === "POST") {
     const body = await request.json();
     const units = {minute:60000,hour:3600000,day:86400000,month:30*86400000};
     const amount = Number(body.amount);
     const permanent = body.unit === "permanent";
     if (!permanent && (!Number.isInteger(amount) || amount < 1 || amount > 525600 || !units[body.unit])) return json({error:"Thời hạn KEY không hợp lệ"},400);
     const key = makeKey(), now = Date.now(), expires = permanent ? 0 : now + amount*units[body.unit];
     const label = permanent ? "Vĩnh viễn" : amount + " " + ({minute:"phút",hour:"giờ",day:"ngày",month:"tháng"}[body.unit]);
     await env.DB.prepare("INSERT INTO keys (key_value,duration_label,created_at,expires_at,revoked) VALUES (?,?,?,?,0)").bind(key,label,now,expires).run();
     return json({ok:true,key,expires_at:expires,duration_label:label},201);
    }
    const revoke = url.pathname.match(/^\/api\/admin\/keys\/(\d+)$/);
    if (revoke && request.method === "DELETE") {
     await env.DB.prepare("UPDATE keys SET revoked=1 WHERE id=?").bind(Number(revoke[1])).run();
     return json({ok:true,message:"Đã thu hồi KEY"});
    }
   }
   if (url.pathname.startsWith("/api/")) return json({error:"Không tìm thấy API"},404);
   if (env.ASSETS) return env.ASSETS.fetch(request);
   return new Response("Cyber - Sever is running");
  } catch (error) { return json({error:"Lỗi máy chủ", detail: String(error?.message || error)},500); }
 }
};