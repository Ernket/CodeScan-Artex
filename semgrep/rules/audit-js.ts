// semgrep 测试夹具（配对 audit-js.yml）。
//
// 标注约定：`ruleid:` / `ok:` 写在**被测行的上一行**（与 audit-java.java 一致）。
// 这个文件不参与 web/ 的构建，tsconfig 也不会检查它。
import { exec, execSync, execFile, execFileSync, spawn, spawnSync } from "child_process";
import * as http from "http";
import * as https from "https";
import * as fs from "fs";
import * as path from "path";
import axios from "axios";
import _ from "lodash";
import ejs from "ejs";
import * as cp from "child_process";
import * as nextHeaders from "next/headers";
import yaml from "js-yaml";
import serialize from "node-serialize";
import * as v8 from "v8";
import objectPath from "object-path";
import dotProp from "dot-prop";
import ky from "ky";
import needle from "needle";
import request from "request";
import * as undici from "undici";
import * as vm from "vm";
import * as mustache from "mustache";
import execa from "execa";
import shell from "shelljs";
import crossSpawn from "cross-spawn";
import deepmerge from "deepmerge";
import lodash from "lodash";
import underscore from "underscore";
import { Worker } from "worker_threads";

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

export function commandListTainted(req: any) {
  // ruleid: audit.js.command-taint
  spawn("sh", ["-c", req.query.c]);

  // ruleid: audit.js.command-taint
  execFile("sh", ["-c", req.query.c]);

  // ruleid: audit.js.command-taint
  spawnSync("sh", ["-c", req.query.c]);

  // ruleid: audit.js.command-taint
  spawn("ls " + req.query.x, { shell: true });

  // ok: audit.js.command-taint
  spawn("ls", ["-l"], { shell: true });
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

export function nosqlTainted(req: any, usersCollection: any) {
  // ruleid: audit.js.nosql-injection-taint
  usersCollection.findOne(req.query.filter);

  // ok: audit.js.nosql-injection-taint
  usersCollection.findOne({ name: "fixed" });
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

export function nonHttpReceiverNotSsrf(req: any, map: any, cache: any) {
  // ok: audit.js.ssrf-taint
  map.get(req.query.k);
  // ok: audit.js.ssrf-taint
  cache.get(req.query.k);
}

export function clientVariableSsrf(req: any, client: any) {
  // ruleid: audit.js.ssrf-taint
  client.get(req.query.url);
}

export function httpRequestSsrf(req: any) {
  // ruleid: audit.js.ssrf-taint
  http.request(req.query.url);
  // ruleid: audit.js.ssrf-taint
  https.request(req.query.url);
}

export function streamNotXss(req: any, socket: any, stream: any) {
  // ok: audit.js.xss-taint
  socket.write(req.query.name);
  // ok: audit.js.xss-taint
  stream.end(req.query.name);
}

export function insertAdjacentHtmlXss(req: any, el: any) {
  // ruleid: audit.js.xss-taint
  el.insertAdjacentHTML("beforeend", req.query.name);
}

export function writeHeadRedirect(req: any, res: any) {
  // ruleid: audit.js.open-redirect-taint
  res.writeHead(302, { Location: req.query.next });
}

export function prismaUnsafeSql(req: any, prisma: any) {
  // ruleid: audit.js.sql-taint
  prisma.$queryRawUnsafe(`select * from t where id = ${req.query.id}`);
  // ruleid: audit.js.sql-taint
  prisma.$executeRawUnsafe("delete from t where id = " + req.query.id);
}

export function lodashTemplateSsti(req: any) {
  // ruleid: audit.js.template-injection-taint
  _.template(req.query.t);
}

export function doTTemplateSsti(req: any) {
  // ruleid: audit.js.template-injection-taint
  doT.template(req.query.t);
}

export function execFileDirectProgram(req: any) {
  // ruleid: audit.js.command-taint
  execFile(req.query.c);
  // ok: audit.js.command-taint
  execFile("/usr/bin/ls", [req.query.dir]);
}

export function documentBodyNotSource() {
  // ok: audit.js.command-taint
  eval(document.body);
  // ok: audit.js.command-taint
  eval(response.body);
}

export function nextRequestJson(req: any) {
  // ruleid: audit.js.command-taint
  eval(request.json());
  // ruleid: audit.js.command-taint
  eval(request.text());
  // ruleid: audit.js.command-taint
  eval(request.formData());
}

export function nextRequestSearchParams(req: any, db: any) {
  // ruleid: audit.js.sql-taint
  db.query("select * from t where q = '" + request.nextUrl.searchParams + "'");
  // ruleid: audit.js.sql-taint
  db.query("select * from t where q = '" + request.searchParams + "'");
}

export function nextCookiesHeaders(req: any) {
  // ruleid: audit.js.command-taint
  eval(nextHeaders.cookies());
  // ruleid: audit.js.command-taint
  eval(nextHeaders.headers());
}

export function localHeadersNotSource() {
  function headers() {
    return "x";
  }
  // ok: audit.js.command-taint
  eval(headers());
}

export function expressRequestSources(req: any, db: any) {
  // ruleid: audit.js.command-taint
  eval(req.get("x"));
  // ruleid: audit.js.command-taint
  eval(req.header("x"));
  // ruleid: audit.js.command-taint
  eval(req.param("x"));
  // ruleid: audit.js.command-taint
  eval(req.signedCookies.sid);
  // ruleid: audit.js.command-taint
  eval(req.file);
  // ruleid: audit.js.sql-taint
  db.query("select * from t where u = '" + req.url + "'");
  // ruleid: audit.js.path-traversal-taint
  fs.readFileSync(req.path);
  // ruleid: audit.js.sql-taint
  db.query("select * from t where u = '" + req.originalUrl + "'");
}

export function dangerouslySetInnerHtmlXss(req: any) {
  // ruleid: audit.js.xss-taint
  const props = { dangerouslySetInnerHTML: { __html: req.query.html } };
  return props;
}

export function ssrfNewClients(req: any) {
  // ruleid: audit.js.ssrf-taint
  request.get(req.query.url);
  // ruleid: audit.js.ssrf-taint
  ky.get(req.query.url);
  // ruleid: audit.js.ssrf-taint
  needle.get(req.query.url);
  // ruleid: audit.js.ssrf-taint
  undici.request(req.query.url);
  // ruleid: audit.js.ssrf-taint
  axios.patch(req.query.url);
  // ruleid: audit.js.ssrf-taint
  axios.head(req.query.url);
  // ruleid: audit.js.ssrf-taint
  axios.options(req.query.url);
}

export function ssrfBroadNamesNotHit(req: any, api: any, service: any, session: any) {
  // ok: audit.js.ssrf-taint
  api.get(req.query.url);
  // ok: audit.js.ssrf-taint
  service.get(req.query.url);
  // ok: audit.js.ssrf-taint
  session.get(req.query.url);
}

export function sstiNewEngines(req: any) {
  // ruleid: audit.js.template-injection-taint
  ejs.compile(req.query.t);
  // ruleid: audit.js.template-injection-taint
  pug.compile(req.query.t);
  // ruleid: audit.js.template-injection-taint
  handlebars.template(req.query.t);
  // ruleid: audit.js.template-injection-taint
  mustache.render(req.query.t);
}

export function nonTemplateRenderNotSsti(req: any, markdown: any, regex: any, template: any) {
  // ok: audit.js.template-injection-taint
  markdown.render(req.query.t);
  // ok: audit.js.template-injection-taint
  regex.compile(req.query.t);
  // ok: audit.js.template-injection-taint
  template.render(req.query.t);
}

export function nosqlReceiverGuard(req: any, array: any, knex: any, db: any) {
  // ok: audit.js.nosql-injection-taint
  array.find(req.query.x);
  // ok: audit.js.nosql-injection-taint
  knex("users").where(req.query.x);
  // ruleid: audit.js.nosql-injection-taint
  db.collection("users").findOne(req.query.filter);
}

export function resSendObjectNotXss(req: any, res: any) {
  // ok: audit.js.xss-taint
  res.send({ name: req.query.name });
}

export function jsonpXss(req: any, res: any) {
  // ruleid: audit.js.xss-taint
  res.jsonp(req.query.data);
}

export function redirectSetHeader(req: any, res: any) {
  // ruleid: audit.js.open-redirect-taint
  res.setHeader("Location", req.query.next);
}

export function koaQuerySql(ctx: any, db: any) {
  // ruleid: audit.js.sql-taint
  db.query(`select * from t where q = '${ctx.query.q}'`);
}

export function koaParamsPath(ctx: any) {
  // ruleid: audit.js.path-traversal-taint
  fs.readFileSync(ctx.params.file);
}

export function koaBodyCommand(ctx: any) {
  // ruleid: audit.js.command-taint
  exec(ctx.request.body.cmd);
}

export function koaHeaderSsrf(ctx: any) {
  // ruleid: audit.js.ssrf-taint
  axios.get(ctx.headers.target);
}

export function koaCookieNosql(ctx: any, usersCollection: any) {
  // ruleid: audit.js.nosql-injection-taint
  usersCollection.findOne(ctx.cookies.filter);
}

export function koaBodyXss(ctx: any) {
  // ruleid: audit.js.xss-taint
  ctx.body = ctx.query.name;
}

export function koaRedirect(ctx: any) {
  // ruleid: audit.js.open-redirect-taint
  ctx.redirect(ctx.query.next);
}

export function protoSetTainted(req: any, target: any) {
  // ruleid: audit.js.prototype-pollution-taint
  _.set(target, req.body.path, "x");
  // ruleid: audit.js.prototype-pollution-taint
  _.setWith(target, req.body.path, "x", Object);
  // ruleid: audit.js.prototype-pollution-taint
  objectPath.set(target, req.body.path, "x");
  // ruleid: audit.js.prototype-pollution-taint
  dotProp.set(target, req.body.path, "x");
  // ok: audit.js.prototype-pollution-taint
  _.set(target, "safe.key", req.body.value);
}

export function cpExecTainted(req: any) {
  // ruleid: audit.js.command-taint
  cp.exec(req.query.c);
  // ruleid: audit.js.command-taint
  cp.execSync(req.query.c);
}

export function vmScriptTainted(req: any, sandbox: any) {
  // ruleid: audit.js.command-taint
  new vm.Script(req.query.code);
  // ruleid: audit.js.command-taint
  vm.runInContext(req.query.code, sandbox);
}

export function requireAndTimeoutTainted(req: any) {
  // ruleid: audit.js.command-taint
  require(req.query.mod);
  // ruleid: audit.js.command-taint
  setTimeout(req.query.code, 100);
}

export function deserializeTainted(req: any) {
  // ruleid: audit.js.deserialization-taint
  yaml.load(req.body.data);
  // ruleid: audit.js.deserialization-taint
  yaml.unsafeLoad(req.body.data);
  // ruleid: audit.js.deserialization-taint
  serialize.unserialize(req.body.data);
  // ruleid: audit.js.deserialization-taint
  v8.deserialize(req.body.data);
}

export function deserializeSafe(req: any) {
  // ok: audit.js.deserialization-taint
  yaml.safeLoad(req.body.data);
  // ok: audit.js.deserialization-taint
  JSON.parse(req.body.data);
}

export function pathNewSinks(req: any) {
  // ruleid: audit.js.path-traversal-taint
  fs.copyFile(req.query.src, "/tmp/dst");
  // ruleid: audit.js.path-traversal-taint
  fs.copyFile("/tmp/src", req.query.dst);
  // ruleid: audit.js.path-traversal-taint
  fs.rename(req.query.src, "/tmp/dst");
  // ruleid: audit.js.path-traversal-taint
  fs.rename("/tmp/src", req.query.dst);
  // ruleid: audit.js.path-traversal-taint
  fs.mkdir(req.query.dir, { recursive: true });
  // ruleid: audit.js.path-traversal-taint
  fs.createWriteStream(req.query.p);
  // ruleid: audit.js.path-traversal-taint
  fs.open(req.query.p, "r");
  // ruleid: audit.js.path-traversal-taint
  fs.readdirSync(req.query.dir);
  // ruleid: audit.js.path-traversal-taint
  fs.lstat(req.query.p, () => {});
  // ruleid: audit.js.path-traversal-taint
  fs.realpath(req.query.p, () => {});
}

export async function fsPromisesPath(req: any) {
  // ruleid: audit.js.path-traversal-taint
  await fs.promises.readFile(req.query.p);
  // ruleid: audit.js.path-traversal-taint
  await fs.promises.writeFile(req.query.p, "x");
  // ruleid: audit.js.path-traversal-taint
  await fs.promises.unlink(req.query.p);
}

export function domXss(req: any, el: any) {
  // ruleid: audit.js.xss-taint
  location.href = req.query.url;
  // ruleid: audit.js.xss-taint
  el.setAttribute("href", req.query.url);
  // ruleid: audit.js.xss-taint
  $(".box").append(req.query.html);
  // ok: audit.js.xss-taint
  el.setAttribute("data-id", req.query.id);
}

export function domHashXss() {
  // ruleid: audit.js.xss-taint
  document.write(location.hash);
}

export function commandMoreSinks(req: any) {
  // ruleid: audit.js.command-taint
  execa(req.query.cmd);
  // ruleid: audit.js.command-taint
  execa.command(req.query.cmd);
  // ruleid: audit.js.command-taint
  shell.exec(req.query.cmd);
  // ruleid: audit.js.command-taint
  crossSpawn(req.query.cmd, []);
  // ruleid: audit.js.command-taint
  Function(req.query.code);
  // ruleid: audit.js.command-taint
  import(req.query.mod);
  // ruleid: audit.js.command-taint
  require("child_process").exec(req.query.cmd);
  // ruleid: audit.js.command-taint
  fork(req.query.mod, []);
  // ruleid: audit.js.command-taint
  new Worker(req.query.mod);
  // ruleid: audit.js.command-taint
  spawn("cmd.exe", ["/c", req.query.cmd]);
  // ruleid: audit.js.command-taint
  spawn("pwsh", ["-c", req.query.cmd]);
  // ruleid: audit.js.command-taint
  spawn("bash", ["-lc", req.query.cmd]);
  // ruleid: audit.js.command-taint
  spawn("ls", ["-l"], { shell: req.query.shell });
  // ruleid: audit.js.command-taint
  spawn(req.query.cmd, { shell: req.query.shell });
}

export function commandMoreSafe(req: any) {
  // ok: audit.js.command-taint
  spawn("ls", ["-l"], { shell: false });
  // ok: audit.js.command-taint
  vm.Script(req.query.code);
}

export function sqlMoreSinks(req: any, sqliteDb: any, knex: any, Sequelize: any, map: any) {
  // ruleid: audit.js.sql-taint
  sqliteDb.all("select * from t where id = " + req.query.id, []);
  // ruleid: audit.js.sql-taint
  sqliteDb.get("select * from t where id = " + req.query.id, []);
  // ruleid: audit.js.sql-taint
  sqliteDb.run("delete from t where id = " + req.query.id);
  // ruleid: audit.js.sql-taint
  sqliteDb.each("select * from t where id = " + req.query.id, () => {});
  // ruleid: audit.js.sql-taint
  sqliteDb.prepare("select * from t where id = " + req.query.id);
  // ruleid: audit.js.sql-taint
  knex.orderBy(req.query.sort);
  // ruleid: audit.js.sql-taint
  knex.select(req.query.col);
  // ruleid: audit.js.sql-taint
  knex.from(req.query.table);
  // ruleid: audit.js.sql-taint
  Sequelize.literal(req.query.sql);
  // ok: audit.js.sql-taint
  sqliteDb.get("select * from t where id = ?", [req.query.id]);
  // ok: audit.js.sql-taint
  map.get(req.query.k);
}

export function pathMoreSinks(req: any, res: any, someObj: any) {
  // ruleid: audit.js.path-traversal-taint
  fs.cp(req.query.src, "/tmp/dst");
  // ruleid: audit.js.path-traversal-taint
  fs.cp("/tmp/src", req.query.dst);
  // ruleid: audit.js.path-traversal-taint
  fs.rmdirSync(req.query.dir);
  // ruleid: audit.js.path-traversal-taint
  fs.symlink(req.query.src, "/tmp/dst");
  // ruleid: audit.js.path-traversal-taint
  fs.link("/tmp/src", req.query.dst);
  // ruleid: audit.js.path-traversal-taint
  fs.access(req.query.p, () => {});
  // ruleid: audit.js.path-traversal-taint
  fs.chmodSync(req.query.p, 0o644);
  // ruleid: audit.js.path-traversal-taint
  fs.truncate(req.query.p, 0, () => {});
  // ruleid: audit.js.path-traversal-taint
  fs.watch(req.query.p, () => {});
  // ruleid: audit.js.path-traversal-taint
  fs.stat(req.query.p, () => {});
  // ruleid: audit.js.path-traversal-taint
  fs.appendFileSync(req.query.p, "x");
  // ruleid: audit.js.path-traversal-taint
  fs.readlink(req.query.p, () => {});
  // ruleid: audit.js.path-traversal-taint
  fs.promises.cp(req.query.src, "/tmp/dst");
  // ruleid: audit.js.path-traversal-taint
  fs.promises.rmdir(req.query.dir);
  // ruleid: audit.js.path-traversal-taint
  fs.promises.chmod(req.query.p, 0o644);
  // ruleid: audit.js.path-traversal-taint
  res.sendfile(req.query.f);
  // ruleid: audit.js.path-traversal-taint
  res.sendFile(req.query.f);
  // ruleid: audit.js.path-traversal-taint
  res.download(req.query.f);
  // ok: audit.js.path-traversal-taint
  res.sendFile("/tmp/fixed");
  // ok: audit.js.path-traversal-taint
  someObj.sendFile(req.query.f);
}

export function ssrfRequestHeaderGetSafe(request: any) {
  // ok: audit.js.ssrf-taint
  request.get("Host");
}

export function xssChained(req: any, res: any, ctx: any, el: any) {
  // ruleid: audit.js.xss-taint
  res.status(200).send(req.query.name);
  // ruleid: audit.js.xss-taint
  res.type("html").send(req.query.name);
  // ruleid: audit.js.xss-taint
  res.set("X-Foo", "bar").send(req.query.name);
  // ruleid: audit.js.xss-taint
  res.status(200).json(req.query.name);
  // ruleid: audit.js.xss-taint
  res.status(200).jsonp(req.query.name);
  // ruleid: audit.js.xss-taint
  res.status(200).write(req.query.name);
  // ruleid: audit.js.xss-taint
  res.status(200).end(req.query.name);
  // ok: audit.js.xss-taint
  res.status(200).json({ ok: true });
  // ruleid: audit.js.xss-taint
  ctx.response.body = ctx.query.name;
  // ruleid: audit.js.xss-taint
  el.innerHTML += req.query.name;
  // ruleid: audit.js.xss-taint
  $(".box").prepend(req.query.html);
  // ruleid: audit.js.xss-taint
  $(".box").after(req.query.html);
  // ruleid: audit.js.xss-taint
  $(".box").before(req.query.html);
  // ruleid: audit.js.xss-taint
  document.writeln(req.query.html);
  // ruleid: audit.js.xss-taint
  window.location = location.hash;
  // ruleid: audit.js.xss-taint
  el.src = req.query.url;
  // ruleid: audit.js.xss-taint
  el.href = req.query.url;
}

export function redirectMoreTainted(req: any, res: any, someObj: any) {
  // ruleid: audit.js.open-redirect-taint
  res.set("location", req.query.next);
  // ruleid: audit.js.open-redirect-taint
  res.append("Location", req.query.next);
  // ruleid: audit.js.open-redirect-taint
  res.set({ Location: req.query.next });
  // ruleid: audit.js.open-redirect-taint
  res.writeHead(302, { location: req.query.next });
  // ruleid: audit.js.open-redirect-taint, audit.js.xss-taint
  window.location = req.query.next;
  // ok: audit.js.open-redirect-taint
  someObj.redirect(req.query.next);
  // ok: audit.js.open-redirect-taint
  res.set("X-Frame-Options", req.query.next);
}

export function nosqlMoreTainted(req: any, collection: any, users: any, client: any) {
  // ruleid: audit.js.nosql-injection-taint
  collection.findOneAndUpdate(req.query.filter, {});
  // ruleid: audit.js.nosql-injection-taint
  collection.findOneAndDelete(req.query.filter);
  // ruleid: audit.js.nosql-injection-taint
  collection.findOneAndReplace(req.query.filter, {});
  // ruleid: audit.js.nosql-injection-taint
  collection.replaceOne(req.query.filter, {});
  // ruleid: audit.js.nosql-injection-taint
  collection.aggregate(req.query.pipeline);
  // ruleid: audit.js.nosql-injection-taint
  collection.distinct(req.query.field);
  // ruleid: audit.js.nosql-injection-taint
  collection.exists(req.query.filter);
  // ruleid: audit.js.nosql-injection-taint
  collection.bulkWrite(req.query.ops);
  // ruleid: audit.js.nosql-injection-taint
  collection.mapReduce(req.query.map);
  // ruleid: audit.js.nosql-injection-taint
  collection.find(req.query.filter).count();
  // ok: audit.js.nosql-injection-taint
  users.find(req.query.filter);
  // ok: audit.js.nosql-injection-taint
  client.find(req.query.filter);
}

export function protoMoreTainted(req: any, someLib: any) {
  const target: any = {};
  // ruleid: audit.js.prototype-pollution-taint
  lodash.merge(target, req.body);
  // ruleid: audit.js.prototype-pollution-taint
  _.defaultsDeep(target, req.body);
  // ruleid: audit.js.prototype-pollution-taint
  $.extend(true, target, req.body);
  // ruleid: audit.js.prototype-pollution-taint
  $.extend(target, req.body);
  // ruleid: audit.js.prototype-pollution-taint
  Object.assign(target, {}, req.body);
  // ruleid: audit.js.prototype-pollution-taint
  deepmerge(target, req.body);
  // ok: audit.js.prototype-pollution-taint
  someLib.merge(target, req.body);
  // ok: audit.js.prototype-pollution-taint
  Object.assign(target, { safe: true });
}

export function sstiMoreEngines(req: any, liquid: any, underscore: any) {
  // ruleid: audit.js.template-injection-taint
  lodash.template(req.query.t);
  // ruleid: audit.js.template-injection-taint
  underscore.template(req.query.t);
  // ruleid: audit.js.template-injection-taint
  doT.compile(req.query.t);
  // ruleid: audit.js.template-injection-taint
  liquid.parse(req.query.t);
  // ruleid: audit.js.template-injection-taint
  liquid.parseAndRender(req.query.t, {});
}

export function sourceMoreTainted(req: any, ctx: any) {
  // ruleid: audit.js.command-taint
  eval(req.hostname);
  // ruleid: audit.js.command-taint
  eval(req.baseUrl);
  // ruleid: audit.js.command-taint
  eval(req.rawBody);
  // ruleid: audit.js.command-taint
  eval(req.rawHeaders);
  // ruleid: audit.js.command-taint
  eval(req.subdomains);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.pathname);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.href);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.host);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.hostname);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.origin);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.query);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.hash);
  // ruleid: audit.js.command-taint
  eval(req.nextUrl.search);
  // ruleid: audit.js.command-taint
  eval(ctx.url);
  // ruleid: audit.js.command-taint
  eval(ctx.path);
  // ruleid: audit.js.command-taint
  eval(ctx.originalUrl);
  // ruleid: audit.js.command-taint
  eval(ctx.querystring);
  // ruleid: audit.js.command-taint
  eval(ctx.host);
  // ruleid: audit.js.command-taint
  eval(ctx.hostname);
  // ruleid: audit.js.command-taint
  eval(ctx.request.header["x"]);
  // ruleid: audit.js.command-taint
  eval(ctx.request.files["f"]);
  // ruleid: audit.js.command-taint
  eval(ctx.rawBody);
  // ruleid: audit.js.command-taint
  eval(ctx.request.get("x"));
  // ruleid: audit.js.command-taint
  eval(ctx.request.url);
  // ruleid: audit.js.command-taint
  eval(ctx.request.origin);
}
