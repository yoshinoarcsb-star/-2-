// 一問一答アプリ Edge Function(生徒アプリ・管理コンソール・授業用コンソール共通)
// Secrets: ADMIN_SECRET(管理者)/ TEACHER_SECRET(講師。授業用コンソール専用)
// (任意)PASSCODE_KEY: 合言葉表示用の暗号鍵。未設定ならSupabaseが自動で用意するサービスキーから鍵を作る
// デプロイ:ダッシュボードのEdge Functionsで関数名「swift-worker」として作成し、「Verify JWT」をオフにする
// 2026-10-23: 合言葉を暗号化して保存し、管理画面に表示できるようにした(students / addStudents / updateStudent / resetPasscode)
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

// ---------- 採点ロジック(旧 judge.ts。ダッシュボードで1ファイルにまとめて貼れるよう統合) ----------
// 採点ロジック(授業モードでサーバー側の採点に使用)。生徒用アプリの判定と同じ規則。
const SUB = "₀₁₂₃₄₅₆₇₈₉";
const norm = (s: string) => s
  .replace(/[₀-₉]/g, (c) => String(SUB.indexOf(c)))
  .replace(/[Ａ-Ｚａ-ｚ０-９]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xFEE0))
  .replace(/[\s　、,，。]/g, "")
  .replace(/->|=>|＝>|＞|>|⟶/g, "→")
  .replace(/：/g, ":");
const normEq = (s: string) =>
  norm(s).split("→").map((x) => x.split("+").sort().join("+")).join("→");

type Q = { id: string; f: string; q: string; a: string; w: string[]; s: string; b: string[][]; d: string[]; alt: string };
const CLASS_FORMATS = ["入力", "反応式", "ボタン", "複数選択", "穴埋め"];

const strs = (v: unknown) => (Array.isArray(v) ? v.map(String) : []);
function judge(q: Q, input: unknown): boolean {
  switch (q.f) {
    case "ボタン": return String(input) === q.a;
    case "複数選択": {
      const c = q.a.split("／"), s = strs(input);
      return s.length === c.length && c.every((x) => s.includes(x));
    }
    case "穴埋め": {
      const s = strs(input);
      return s.length === q.b.length && q.b.every((alts, k) => alts.includes(s[k]));
    }
    case "反応式": return normEq(String(input)) === normEq(q.a);
    case "入力": {
      const g = (q.alt || q.a).split("/").map((x) => x.split("|")), n = norm(String(input));
      return g.length > 1 ? g.every((a) => a.some((w) => n.includes(norm(w)))) : g[0].some((w) => norm(w) === n);
    }
    default: return false;
  }
}
const shuffle = <T,>(a: T[]) => {
  const r = a.slice();
  for (let i = r.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [r[i], r[j]] = [r[j], r[i]]; }
  return r;
};
// 生徒に見せる版(正解を含まない)
function publicView(q: Q) {
  const v: Record<string, unknown> = { f: q.f, q: q.q };
  if (q.f === "ボタン") v.opts = shuffle([q.a, ...q.w]);
  else if (q.f === "複数選択") v.opts = shuffle([...q.a.split("／"), ...q.w]);
  else if (q.f === "穴埋め") { v.s = q.s; v.n = q.b.length; v.opts = shuffle([...new Set([...q.b.flat(), ...q.d])]); }
  return v;
}

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const ADMIN = Deno.env.get("ADMIN_SECRET") ?? "", TEACHER = Deno.env.get("TEACHER_SECRET") ?? "";
// サービスキーを入れ替えると、それまでに保存した合言葉は読めなくなる(管理画面では「未保存」になり、再発行で戻る)
const PKEY = Deno.env.get("PASSCODE_KEY") || "passcode:" + (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "");
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { ...CORS, "Content-Type": "application/json" } });
const ok = (d: object = {}) => ({ result: "success", ...d });
const err = (m: string) => ({ result: "error", message: m });
const TTL = 12 * 3600e3;
const FORMATS = new Set(["入力", "反応式", "ボタン", "複数選択", "穴埋め", "自己採点"]);

// ---------- 共通部品 ----------
const str = (v: unknown, max: number) => (typeof v === "string" && v.length > 0 && v.length <= max ? v : null);
const arr = (v: unknown) => (Array.isArray(v) ? v.map((x) => String(x).slice(0, 200)).slice(0, 20) : []);
const iso = (v: unknown, d: string) => { const t = new Date(String(v ?? "")); return isNaN(+t) ? d : t.toISOString(); };
function safeEq(a: string, b: string) { // 定数時間比較
  if (!a || !b) return false;
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return d === 0;
}
async function sha(s: string) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
// 管理画面表示用の合言葉の暗号化(AES-GCM。鍵はDBの外(Secrets)にだけある)
let keyP: Promise<CryptoKey> | null = null;
const encKey = () => keyP ??= crypto.subtle.digest("SHA-256", new TextEncoder().encode(PKEY))
  .then((h) => crypto.subtle.importKey("raw", h, "AES-GCM", false, ["encrypt", "decrypt"]));
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function encPass(p: string) {
  if (!PKEY) return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await encKey(), new TextEncoder().encode(p)));
  return b64(iv) + "." + b64(c);
}
async function decPass(s: string | null) {
  if (!s || !PKEY) return null;
  try {
    const [iv, c] = s.split(".").map(unb64);
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, await encKey(), c));
  } catch { return null; }
}
// 合言葉を変える(ログイン用のハッシュ・表示用の暗号文を更新し、ログイン中の端末を外す)
async function setPass(n: string, p: string) {
  const { data } = await db.rpc("app_set_passcode", { p_number: n, p_pass: p });
  if (!data) return false;
  await db.from("students").update({ passcode_enc: await encPass(p) }).eq("number", n);
  await db.from("student_sessions").delete().eq("student_number", n);
  return true;
}
// 1000件の取得上限を超えて全件取る
async function all<T>(q: (f: number, t: number) => any, max = 20000): Promise<T[]> {
  const out: T[] = [];
  for (let i = 0; i < max; i += 1000) {
    const { data, error } = await q(i, i + 999);
    if (error) throw error;
    out.push(...(data ?? []));
    if ((data?.length ?? 0) < 1000) break;
  }
  return out;
}
// 失敗回数の制限(DBで数える)
async function isLocked(key: string) {
  const { data } = await db.from("login_attempts").select("locked_until").eq("key", key).maybeSingle();
  return !!data?.locked_until && new Date(data.locked_until) > new Date();
}
async function addFail(key: string, max = 5) {
  const { data } = await db.from("login_attempts").select("fail_count").eq("key", key).maybeSingle();
  const n = (data?.fail_count ?? 0) + 1;
  await db.from("login_attempts").upsert({ key, fail_count: n >= max ? 0 : n, locked_until: n >= max ? new Date(Date.now() + 300e3).toISOString() : null });
}
const clearFail = (key: string) => db.from("login_attempts").delete().eq("key", key);

async function resolveToken(token: unknown): Promise<string | null> {
  if (typeof token !== "string" || token.length < 32 || token.length > 100) return null;
  const h = await sha(token);
  const { data } = await db.from("student_sessions").select("student_number, expires_at").eq("token_hash", h).maybeSingle();
  if (!data) return null;
  const left = new Date(data.expires_at).getTime() - Date.now();
  if (left <= 0) return null;
  if (left < TTL / 2) await db.from("student_sessions").update({ expires_at: new Date(Date.now() + TTL).toISOString() }).eq("token_hash", h);
  return data.student_number;
}
async function roleOf(b: any, ip: string): Promise<"admin" | "teacher" | null> {
  const k = `sec:${ip}`;
  if (await isLocked(k)) return null;
  const s = String(b?.adminSecret ?? "");
  const r = safeEq(s, ADMIN) ? "admin" : safeEq(s, TEACHER) ? "teacher" : null;
  if (r) { await clearFail(k); } else { await addFail(k, 30); } // 共有IPでの妨害を考慮して緩め。合言葉は16文字以上を推奨
  return r;
}

// ---------- 生徒 ----------
async function login(b: any, ip: string) {
  const n = str(b.number, 20), p = str(b.passcode, 64);
  if (!n || !p) return err("missing_params");
  const k1 = `stu:${n}`, k2 = `ip:${ip}`;
  if ((await isLocked(k1)) || (await isLocked(k2))) return err("too_many_attempts");
  const { data: okp } = await db.rpc("app_check_passcode", { p_number: n, p_pass: p });
  if (!okp) { await addFail(k1); await addFail(k2, 40); return { result: "error" }; } // 教室の共有IPを考慮して緩め
  await clearFail(k1);
  const { data: st } = await db.from("students").select("number, name, school, grade").eq("number", n).single();
  const token = crypto.randomUUID() + crypto.randomUUID();
  await db.from("student_sessions").insert({ token_hash: await sha(token), student_number: n, expires_at: new Date(Date.now() + TTL).toISOString() });
  return ok({ token, student: st });
}

const S: Record<string, (b: any, num: string) => Promise<object>> = {
  async loadProgress(_b, num) {
    const rows = await all<any>((f, t) => db.from("progress").select("question_id, mastered, wrong_count").eq("student_number", num).order("question_id").range(f, t));
    return ok({ progress: rows.map((r) => ({ q: r.question_id, m: r.mastered, w: r.wrong_count })) });
  },
  async submitAnswers(b, num) {
    const list = Array.isArray(b.answers) ? b.answers : [];
    if (!list.length || list.length > 200) return err("bad_size");
    const clean = [];
    for (const x of list) {
      if (!str(x?.q, 40) || !str(x?.u, 40) || !FORMATS.has(x.f) || typeof x.ok !== "boolean") return err("bad_answer");
      clean.push({ q: x.q, u: x.u, f: x.f, ok: x.ok, c: typeof x.c === "string" ? x.c.slice(0, 100) : "" });
    }
    const { error } = await db.rpc("app_submit_answers", { p_number: num, p_unit: str(b.unit, 60), p_answers: clean });
    return error ? err("save_failed") : ok();
  },
  async records(_b, num) {
    const { data, error } = await db.from("study_sessions").select("started_at, unit_id, question_count, correct_count").eq("student_number", num).order("started_at", { ascending: false }).limit(10);
    if (error) return err("failed");
    return ok({ sessions: (data ?? []).map((s) => ({ studiedAt: s.started_at, unit: s.unit_id, questionCount: s.question_count, correctCount: s.correct_count })) });
  },
  async pickups(_b, num) {
    const { data: st } = await db.from("students").select("school, grade").eq("number", num).single();
    const { data, error } = await db.from("pickups").select("school, grade, unit_id");
    if (error) return err("failed");
    const list = (data ?? []).filter((p) => (!p.school || p.school === st?.school) && (!p.grade || p.grade === st?.grade));
    return ok({ pickups: list.map((p) => p.unit_id) });
  },
  async classJoin(b, num) {
    const k = `join:${num}`;
    if (await isLocked(k)) return err("too_many_attempts");
    const code = str(b.code, 10);
    const { data: priv } = code ? await db.from("class_room_private").select("room_id, class_rooms!inner(id, title, status, current_index, question_count, time_limit)").eq("code", code).neq("class_rooms.status", "closed").maybeSingle() : { data: null };
    if (!priv) { await addFail(k); return err("not_found"); }
    await clearFail(k);
    const room: any = priv.class_rooms;
    const { data: st } = await db.from("students").select("name").eq("number", num).single();
    await db.from("class_participants").upsert({ room_id: room.id, student_number: num, name: st?.name ?? "", last_ping: new Date().toISOString() });
    const { data: done } = await db.from("class_answers").select("q_index").eq("room_id", room.id).eq("student_number", num);
    return ok({ room, answered: (done ?? []).map((d) => d.q_index) });
  },
  async classPoll(b, num) {
    const id = str(b.roomId, 50);
    const [{ data: room }, { data: priv }] = await Promise.all([
      db.from("class_rooms").select("id, title, status, current_index, question_count, time_limit, question_started_at").eq("id", id ?? "").maybeSingle(),
      db.from("class_room_private").select("views, questions").eq("room_id", id ?? "").maybeSingle(),
    ]);
    if (!room || !priv) return err("no_room");
    const i = room.current_index, inQ = ["question", "reveal", "paused"].includes(room.status);
    const out: Record<string, unknown> = { room, q: inQ ? (priv.views as any[])[i] : null };
    if (room.status === "reveal" || room.status === "finished") {
      const { data: mine } = await db.from("class_answers").select("is_correct, chosen").eq("room_id", room.id).eq("student_number", num).eq("q_index", i).maybeSingle();
      out.reveal = { answer: (priv.questions as Q[])[i]?.a ?? "", mine };
    }
    return ok(out);
  },
  async classAnswer(b, num) {
    const id = str(b.roomId, 50), qi = Number(b.qIndex);
    const [{ data: room }, { data: priv }, { data: part }] = await Promise.all([
      db.from("class_rooms").select("status, current_index, question_started_at, time_limit").eq("id", id ?? "").maybeSingle(),
      db.from("class_room_private").select("questions").eq("room_id", id ?? "").maybeSingle(),
      db.from("class_participants").select("student_number").eq("room_id", id ?? "").eq("student_number", num).maybeSingle(),
    ]);
    if (!room || !priv || !part) return err("not_joined");
    if (room.status !== "question" || qi !== room.current_index) return err("not_open");
    const ms = Date.now() - new Date(room.question_started_at).getTime();
    if (room.time_limit > 0 && ms > (room.time_limit + 3) * 1000) return err("time_over");
    const q = (priv.questions as Q[])[qi];
    const input = Array.isArray(b.input) ? b.input.map((x: unknown) => String(x).slice(0, 100)).slice(0, 20) : String(b.input ?? "").slice(0, 100);
    const { error } = await db.from("class_answers").upsert({
      room_id: id, student_number: num, q_index: qi, question_id: q.id, question_text: q.q.slice(0, 200), correct_text: q.a.slice(0, 200),
      is_correct: judge(q, input), chosen: Array.isArray(input) ? input.join("/") : input, time_ms: ms,
    }, { onConflict: "room_id,student_number,q_index", ignoreDuplicates: true });
    return error ? err("save_failed") : ok(); // 正誤は答え合わせまで伏せる
  },
  async classMyMistakes(_b, num) {
    const since = new Date(Date.now() - 30 * 86400e3).toISOString();
    const { data, error } = await db.from("class_answers").select("question_id, question_text, correct_text, chosen, created_at").eq("student_number", num).eq("is_correct", false).gte("created_at", since).order("created_at", { ascending: false }).limit(200);
    return error ? err("failed") : ok({ mistakes: data ?? [] });
  },
};

// ---------- 管理者・講師 ----------
const A: Record<string, (b: any) => Promise<object>> = {
  async students() { // passcode: 管理画面での表示用(暗号化して保存したものを戻す。未保存はnull)
    const rows = await all<any>((f, t) => db.from("students").select("number, name, school, grade, created_at, passcode_enc").order("number").range(f, t));
    const out = await Promise.all(rows.map(async ({ passcode_enc, ...s }) => ({ ...s, passcode: await decPass(passcode_enc) })));
    return ok({ students: out, passcodeKey: !!PKEY });
  },
  async addStudents(b) {
    const list = Array.isArray(b.students) ? b.students : [];
    if (!list.length || list.length > 500) return err("bad_size");
    const clean = [];
    for (const r of list) {
      if (!/^[0-9A-Za-z_-]{1,20}$/.test(String(r?.number)) || !str(r?.name, 40) || !str(r?.passcode, 64) || String(r.passcode).length < 4) return err("bad_student");
      clean.push({ number: String(r.number), name: r.name, school: String(r.school ?? "").slice(0, 40), grade: String(r.grade ?? "").slice(0, 20), passcode: String(r.passcode) });
    }
    let added: string[] = [], skipped: string[] = [];
    for (let i = 0; i < clean.length; i += 100) {
      const { data, error } = await db.rpc("app_create_students", { p: clean.slice(i, i + 100) });
      if (error) return err("save_failed");
      added = added.concat(data.added); skipped = skipped.concat(data.skipped);
    }
    if (PKEY) { // 追加できた生徒だけ、表示用の合言葉を保存
      const pass = new Map(clean.map((r) => [r.number, r.passcode]));
      for (let i = 0; i < added.length; i += 20) {
        await Promise.all(added.slice(i, i + 20).map(async (n) =>
          db.from("students").update({ passcode_enc: await encPass(pass.get(n)!) }).eq("number", n)));
      }
    }
    return ok({ added, skipped });
  },
  async updateStudent(b) { // passcode を送ると合言葉も変える(4文字以上)
    const n = str(b.number, 20); if (!n) return err("missing_params");
    const u: Record<string, string> = {};
    for (const k of ["name", "school", "grade"]) if (typeof b[k] === "string") u[k] = b[k].slice(0, 40);
    const p = typeof b.passcode === "string" && b.passcode !== "" ? b.passcode : null;
    if (p && (p.length < 4 || p.length > 64)) return err("bad_student");
    if (!Object.keys(u).length && !p) return err("missing_params");
    if (u.name === "") return err("bad_student");
    if (Object.keys(u).length) {
      const { error } = await db.from("students").update(u).eq("number", n);
      if (error) return err("save_failed");
    }
    if (p && !(await setPass(n, p))) return err("not_found");
    return ok({ passcodeSet: !!p });
  },
  async resetPasscode(b) { // 新しい合言葉を返す
    const n = str(b.number, 20); if (!n) return err("missing_params");
    const p = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
    if (!(await setPass(n, p))) return err("not_found");
    return ok({ passcode: p });
  },
  async deleteStudent(b) { // 関連データは外部キーのcascadeで一括削除
    const n = str(b.number, 20); if (!n) return err("missing_params");
    const { error } = await db.from("students").delete().eq("number", n);
    return error ? err("save_failed") : ok();
  },
  async resetProgress(b) {
    const n = str(b.number, 20); if (!n) return err("missing_params");
    const { error } = await db.from("progress").delete().eq("student_number", n);
    return error ? err("save_failed") : ok();
  },
  async adminSummary(b) {
    const { data, error } = await db.rpc("admin_student_summary", { p_from: iso(b.from, "1970-01-01"), p_to: iso(b.to, "2100-01-01") });
    return error ? err("failed") : ok({ rows: data });
  },
  async adminWeak(b) {
    const { data, error } = await db.rpc("admin_weak_questions", { p_limit: Number(b.limit) || 30, p_school: str(b.school, 40) });
    return error ? err("failed") : ok({ rows: data });
  },
  async adminUnits(b) {
    const { data, error } = await db.rpc("admin_unit_stats", { p_from: iso(b.from, "1970-01-01"), p_to: iso(b.to, "2100-01-01") });
    return error ? err("failed") : ok({ rows: data });
  },
  async adminSessions(b) {
    const lim = Math.min(Math.max(Number(b.limit) || 100, 1), 200), off = Math.max(Number(b.offset) || 0, 0);
    const { data, error } = await db.from("study_sessions").select("started_at, student_number, unit_id, question_count, correct_count, students(name)").order("started_at", { ascending: false }).range(off, off + lim - 1);
    return error ? err("failed") : ok({ sessions: data });
  },
  async pickupsAdmin() {
    const { data, error } = await db.from("pickups").select("id, school, grade, unit_id, created_at").order("id");
    return error ? err("failed") : ok({ pickups: data });
  },
  async addPickup(b) {
    const u = str(b.unitId, 40); if (!u) return err("missing_params");
    const { error } = await db.from("pickups").insert({ school: str(b.school, 40), grade: str(b.grade, 20), unit_id: u });
    return error ? err("duplicate") : ok();
  },
  async deletePickup(b) {
    const { error } = await db.from("pickups").delete().eq("id", Number(b.id));
    return error ? err("failed") : ok();
  },
  // ----- 授業(講師) -----
  async classOpen(b) {
    const qs: Q[] = [];
    for (const x of Array.isArray(b.questions) ? b.questions : []) {
      if (!str(x?.id, 40) || !CLASS_FORMATS.includes(x.f) || !str(x.q, 300) || !str(x.a, 300)) return err("bad_questions");
      qs.push({ id: x.id, f: x.f, q: x.q, a: x.a, w: arr(x.w), s: String(x.s ?? "").slice(0, 300), b: Array.isArray(x.b) ? x.b.map(arr) : [], d: arr(x.d), alt: String(x.alt ?? "").slice(0, 300) });
    }
    if (!qs.length || qs.length > 50) return err("bad_questions");
    const tl = Number(b.timeLimit) === 0 ? 0 : Math.min(Math.max(Number(b.timeLimit) || 30, 5), 300);
    const { data: room, error } = await db.from("class_rooms").insert({ school: str(b.school, 40), title: String(b.title ?? "").slice(0, 60), question_count: qs.length, time_limit: tl }).select("id").single();
    if (error || !room) return err("failed");
    const views = qs.map(publicView); // 生徒に見せる版。講師の投影画面にも同じものを返す(選択肢の並びを揃えるため)
    for (let i = 0; i < 10; i++) {
      const code = String(100000 + Math.floor(Math.random() * 900000));
      const { error: e2 } = await db.from("class_room_private").insert({ room_id: room.id, code, questions: qs, views });
      if (!e2) return ok({ roomId: room.id, code, views });
    }
    await db.from("class_rooms").delete().eq("id", room.id);
    return err("code_failed");
  },
  async classHeartbeat(b) {
    const { error } = await db.from("class_rooms").update({ last_heartbeat: new Date().toISOString() }).eq("id", String(b.roomId)).neq("status", "closed");
    return error ? err("failed") : ok();
  },
  async classControl(b) {
    const id = String(b.roomId), op = String(b.op);
    const { data: room } = await db.from("class_rooms").select("status, current_index, question_count").eq("id", id).maybeSingle();
    if (!room || room.status === "closed") return err("no_room");
    const now = new Date().toISOString();
    let u: Record<string, unknown> | null = null;
    const st = room.status;
    if (op === "start" && st === "lobby") u = { status: "question", current_index: 0, question_started_at: now };
    else if (op === "next" && (st === "question" || st === "reveal")) {
      const n = room.current_index + 1;
      u = n >= room.question_count ? { status: "finished" } : { status: "question", current_index: n, question_started_at: now };
    } else if (op === "reveal" && (st === "question" || st === "paused")) u = { status: "reveal" };
    else if (op === "pause" && st === "question") u = { status: "paused" };
    else if (op === "resume" && st === "paused") u = { status: "question", question_started_at: now };
    else if (op === "finish" && st !== "lobby" && st !== "finished") u = { status: "finished" };
    if (!u) return err("bad_op");
    const { error } = await db.from("class_rooms").update({ ...u, last_heartbeat: now }).eq("id", id);
    return error ? err("failed") : ok(u);
  },
  async classClose(b) {
    const { error } = await db.from("class_rooms").update({ status: "closed" }).eq("id", String(b.roomId));
    return error ? err("failed") : ok();
  },
  async classProgress(b) {
    const id = String(b.roomId), partial = typeof b.qIndex === "number";
    let q = db.from("class_answers").select("student_number, q_index, question_id, chosen, is_correct, time_ms").eq("room_id", id);
    if (partial) q = q.eq("q_index", b.qIndex);
    const [p, a, r] = await Promise.all([
      db.from("class_participants").select("student_number, name, last_ping").eq("room_id", id),
      q,
      db.from("class_rooms").select("status, current_index, question_started_at, question_count").eq("id", id).maybeSingle(),
    ]);
    if (p.error || a.error) return err("failed");
    return ok({ room: r.data, participants: p.data ?? [], answers: a.data ?? [], full: !partial });
  },
  async classLog(b) {
    const since = new Date(Date.now() - Math.min(Math.max(Number(b.days) || 30, 1), 90) * 86400e3).toISOString();
    const [rooms, answers, parts] = await Promise.all([
      db.from("class_rooms").select("id, title, school, created_at, question_count").gte("created_at", since).order("created_at", { ascending: false }),
      all<any>((f, t) => db.from("class_answers").select("room_id, student_number, q_index, question_text, correct_text, chosen, is_correct, time_ms, created_at").gte("created_at", since).order("created_at", { ascending: false }).range(f, t)),
      db.from("class_participants").select("room_id, student_number, name").gte("joined_at", since),
    ]);
    if (rooms.error || parts.error) return err("failed");
    return ok({ rooms: rooms.data ?? [], answers, participants: parts.data ?? [] });
  },
};
const TEACHER_OK = new Set(["classOpen", "classHeartbeat", "classControl", "classClose", "classProgress", "classLog"]);

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  let b: any;
  try { b = await req.json(); } catch { return json(err("invalid_json"), 400); }
  const a = String(b?.action ?? "");
  const ip = (req.headers.get("x-forwarded-for") ?? "unknown").split(",")[0].trim();
  try {
    if (a === "login") return json(await login(b, ip));
    if (S[a]) {
      const num = await resolveToken(b.token);
      return json(num ? await S[a](b, num) : err("invalid_token"));
    }
    if (A[a]) {
      const r = await roleOf(b, ip);
      if (!r || (r === "teacher" && !TEACHER_OK.has(a))) return json(err("forbidden"), 403);
      return json(await A[a](b));
    }
    return json(err("unknown_action"), 400);
  } catch (e) {
    console.error(e);
    return json(err("server_error"), 500); // 詳細はログにのみ残す
  }
});
