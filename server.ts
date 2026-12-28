import express, { Request, Response, NextFunction } from "express";
import { Pool } from "pg";
import { randomBytes, scryptSync, timingSafeEqual } from "crypto";

const DATABASE_URL = "postgresql://postgres:QDTTLvzExlydOeQictQBTkmJpCLWZTSB@postgres.railway.internal:5432/railway";
const ADMIN_KEY = "kelvin##??256";
const PORT = process.env.PORT || "3000";
if (!DATABASE_URL || !ADMIN_KEY) throw new Error("Set DATABASE_URL and ADMIN_KEY");
const db = new Pool({ connectionString: DATABASE_URL });
const app = express();
app.use(express.json());

const hash = (p: string, salt = randomBytes(16).toString("hex")) =>
  `${salt}:${scryptSync(p, salt, 32).toString("hex")}`;
const check = (p: string, stored: string) =>
  timingSafeEqual(Buffer.from(hash(p, stored.split(":")[0])), Buffer.from(stored));
const fail = (res: Response, code: number, error: string) => { res.status(code).json({ error }); };
const USED = "Account is used in another device";

// Slow down password guessing: 10 tries per minute per IP
const tries = new Map<string, number>();
setInterval(() => tries.clear(), 60_000);

app.post("/api/login", async (req, res) => {
  const ip = req.ip ?? "";
  tries.set(ip, (tries.get(ip) ?? 0) + 1);
  if (tries.get(ip)! > 10) return fail(res, 429, "Too many tries. Wait a minute.");
  const { username, password, deviceId } = req.body ?? {};
  if (![username, password, deviceId].every(v => typeof v === "string" && v))
    return fail(res, 400, "Enter username and password");
  const u = (await db.query("SELECT * FROM accounts WHERE username=$1", [username])).rows[0];
  if (!u || !check(password, u.pass)) return fail(res, 401, "Wrong username or password");
  if (u.expires_at < new Date()) return fail(res, 403, "Account expired");
  const token = randomBytes(32).toString("hex");
  // Atomic: the first device claims the account
  const r = await db.query(
    `UPDATE accounts SET device_id=$2, token=$3
     WHERE id=$1 AND (device_id IS NULL OR device_id=$2)`, [u.id, deviceId, token]);
  if (!r.rowCount) return fail(res, 409, USED);
  res.json({ token, expiresAt: u.expires_at });
});

async function auth(req: Request, res: Response, next: NextFunction) {
  const u = (await db.query("SELECT * FROM accounts WHERE token=$1",
    [req.get("authorization")?.replace("Bearer ", "") ?? ""])).rows[0];
  if (!u) return fail(res, 401, "Please log in again");
  if (u.device_id !== req.get("x-device-id")) return fail(res, 409, USED);
  if (u.expires_at < new Date()) return fail(res, 403, "Account expired");
  res.locals.user = u;
  next();
}
app.get("/api/status", auth, (_q, res) => { res.json({ expiresAt: res.locals.user.expires_at }); });
app.get("/api/servers", auth, async (_q, res) => {
  res.json((await db.query("SELECT name, link FROM servers ORDER BY id")).rows);
});

const admin = express.Router();
admin.use((req, res, next) =>
  req.get("x-admin-key") === ADMIN_KEY ? next() : fail(res, 401, "Wrong admin key"));
admin.post("/accounts", async (req, res) => {
  const { username, password, hours } = req.body;
  if (!username || !password || !(Number(hours) > 0)) return fail(res, 400, "Fill all fields");
  const r = await db.query(
    `INSERT INTO accounts(username, pass, expires_at)
     VALUES($1,$2, now() + $3 * interval '1 hour') ON CONFLICT DO NOTHING RETURNING expires_at`,
    [username, hash(password), Number(hours)]);
  r.rowCount ? res.json({ ok: true, expiresAt: r.rows[0].expires_at }) : fail(res, 409, "Username taken");
});
admin.post("/reset-device", async (req, res) => {
  const r = await db.query("UPDATE accounts SET device_id=NULL, token=NULL WHERE username=$1",
    [req.body.username]);
  r.rowCount ? res.json({ ok: true }) : fail(res, 404, "No such account");
});
admin.post("/servers", async (req, res) => {
  const { name, link } = req.body;
  if (!name || !link) return fail(res, 400, "Fill name and link");
  await db.query("INSERT INTO servers(name, link) VALUES($1,$2)", [name, link]);
  res.json({ ok: true });
});
app.use("/api/admin", admin);
app.get("/admin", (_q, res) => { res.sendFile("admin.html", { root: __dirname }); });

db.query(`
CREATE TABLE IF NOT EXISTS accounts(id serial PRIMARY KEY, username text UNIQUE NOT NULL,
  pass text NOT NULL, expires_at timestamptz NOT NULL, device_id text, token text);
CREATE TABLE IF NOT EXISTS servers(id serial PRIMARY KEY, name text NOT NULL, link text NOT NULL);
`).then(() => app.listen(Number(PORT), () => console.log("Running on " + PORT)));
