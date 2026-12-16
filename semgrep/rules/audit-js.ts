// semgrep 测试夹具（配对 audit-js.yml）。
//
// 标注约定：`ruleid:` / `ok:` 写在**被测行的上一行**（与 audit-java.java 一致）。
// 这个文件不参与 web/ 的构建，tsconfig 也不会检查它。
import { exec, execSync } from "child_process";
import * as fs from "fs";
import * as path from "path";
import axios from "axios";
import _ from "lodash";
import ejs from "ejs";

export function commandTainted(req: any) {
  const cmd = req.query.c;
  // ruleid: audit.js.command-taint
  exec(cmd);

  // ruleid: audit.js.command-taint
  execSync(`tar -czf /tmp/${req.body.name}.tgz uploads`);

  const n = parseInt(req.query.n, 10);
  // ok: audit.js.command-taint
  exec(`ping -c 1 10.0.0.${n}`);
}

export function sqlTainted(req: any, db: any) {
  const id = req.query.id;
  // ruleid: audit.js.sql-taint
  db.query(`select * from t where id = '${id}'`);

  // ok: audit.js.sql-taint
  db.query("select * from t where id = ?", [id]);
}

export function fileTainted(req: any) {
  const p = req.query.p;
  // ruleid: audit.js.path-traversal-taint
  fs.readFileSync(path.join("/srv/files", p));

  // ok: audit.js.path-traversal-taint
  fs.readFileSync("/srv/files/fixed.conf");
}

export function ssrfTainted(req: any) {
  // ruleid: audit.js.ssrf-taint
  axios.get(req.query.url);

  // ok: audit.js.ssrf-taint
  axios.get("https://api.internal/health");
}

export function xssTainted(req: any, res: any) {
  // ruleid: audit.js.xss-taint
  res.send("<h1>" + req.query.name + "</h1>");

  // ok: audit.js.xss-taint
  res.send({ ok: true, name: "fixed" });
}

export function redirectTainted(req: any, res: any) {
  // ruleid: audit.js.open-redirect-taint
  res.redirect(req.query.next);

  // ok: audit.js.open-redirect-taint
  res.redirect("/dashboard");
}

export function nosqlTainted(req: any, users: any) {
  // ruleid: audit.js.nosql-injection-taint
  users.findOne(req.query.filter);

  // ok: audit.js.nosql-injection-taint
  users.findOne({ name: "fixed" });
}

export function protoTainted(req: any) {
  const target: any = {};
  // ruleid: audit.js.prototype-pollution-taint
  _.merge(target, req.body);

  // ok: audit.js.prototype-pollution-taint
  _.merge(target, { safe: true });
}

export function sstiTainted(req: any) {
  // ruleid: audit.js.template-injection-taint
  ejs.render(req.query.t, {});

  // ok: audit.js.template-injection-taint
  ejs.render("<h1>hi</h1>", {});
}

export function destructuredSql(req: any, db: any) {
  const { id } = req.query;
  // ruleid: audit.js.sql-taint
  db.query(`select * from t where id = '${id}'`);
}

export function destructuredCommand(req: any) {
  const { cmd } = req.body;
  // ruleid: audit.js.command-taint
  exec(cmd);
}

export function destructuredPath(req: any) {
  const { file } = req.params;
  // ruleid: audit.js.path-traversal-taint
  fs.readFileSync(path.join("/srv/files", file));
}

export function destructuredXss(req: any, res: any) {
  const { name } = req.query;
  // ruleid: audit.js.xss-taint
  res.send("<h1>" + name + "</h1>");
}

export function axiosObjectConfig(req: any) {
  // ruleid: audit.js.ssrf-taint
  axios({ url: req.query.url });
}
