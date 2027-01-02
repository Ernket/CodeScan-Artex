//go:build ignore

// semgrep 测试夹具（配对 audit-go.yml）。
//
// 上面的 build tag 让 Go 工具链忽略本文件：这里的片段是给 tree-sitter 看的，
// 不是可编译的完整程序，所以不要对它跑 gofmt / go vet。
//
// 标注约定：`ruleid:` / `ok:` 写在**被测行的上一行**（与 audit-java.java 一致）。
package fixture

import (
	"archive/tar"
	"archive/zip"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"html/template"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	texttemplate "text/template"
)

func commandTainted(r *http.Request) {
	cmd := r.URL.Query().Get("c")
	// ruleid: audit.go.command-taint
	exec.Command(cmd)

	name := r.FormValue("name")
	// ruleid: audit.go.command-taint
	exec.Command("sh", "-c", "echo "+name)
}

func commandSafe(r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	// ok: audit.go.command-taint
	exec.Command("ping", "-c", "1", strconv.Itoa(n))

	// ok: audit.go.command-taint
	exec.Command("uptime")
}

func sqlTainted(r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get("id")
	// ruleid: audit.go.sql-taint
	db.Query("select * from t where id = '" + id + "'")
}

func sqlSafe(r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get("id")
	// ok: audit.go.sql-taint
	db.Query("select * from t where id = ?", id)
}

func fileTainted(r *http.Request) {
	p := r.URL.Query().Get("p")
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(p)
}

func fileSafe() {
	// ok: audit.go.path-traversal-taint
	os.ReadFile("/etc/fixed.conf")
}

func ssrfTainted(r *http.Request) {
	u := r.URL.Query().Get("u")
	// ruleid: audit.go.ssrf-taint
	http.Get(u)
}

func ssrfSafe() {
	// ok: audit.go.ssrf-taint
	http.Get("https://api.internal/health")
}

func zipSlipTainted(zr *zip.Reader, dir string) {
	for _, f := range zr.File {
		// ruleid: audit.go.zip-slip
		target := filepath.Join(dir, f.Name)
		_ = target
	}
}

func zipSlipSafe(zr *zip.Reader, dir string) {
	for _, f := range zr.File {
		// ok: audit.go.zip-slip
		target := filepath.Join(dir, filepath.Base(f.Name))
		_ = target
	}
}

func xssTainted(r *http.Request) {
	// ruleid: audit.go.html-template-taint
	_ = template.HTML(r.URL.Query().Get("html"))
}

func xssSafe(r *http.Request) {
	// ok: audit.go.html-template-taint
	_ = template.HTMLEscapeString(r.URL.Query().Get("html"))
}

func redirectTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.open-redirect-taint
	http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
}

func redirectSafe(w http.ResponseWriter, r *http.Request) {
	// ok: audit.go.open-redirect-taint
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func ginQueryTainted(c *gin.Context) {
	q := c.Query("q")
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(q)
}

func ginQuerySQL(c *gin.Context, db *sql.DB) {
	// ruleid: audit.go.sql-taint
	db.Query("select * from t where name = '" + c.Query("q") + "'")
}

func ginQuerySQLSafe(c *gin.Context, db *sql.DB) {
	// ok: audit.go.sql-taint
	_, _ = db.Query("select * from t where name = ?", c.Query("q"))
}

func ginQueryCommand(c *gin.Context) {
	// ruleid: audit.go.command-taint
	exec.Command("sh", "-c", c.Query("c"))
}

type handler struct{}

func (h *handler) ginMethodQuery(c *gin.Context) {
	// ruleid: audit.go.ssrf-taint
	http.Get(c.Query("u"))
}

func pathValueTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.PathValue("p"))
}

func muxVarsTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(mux.Vars(r)["p"])
}

func headerIndexTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.Header["X-Path"])
}

func formGetTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.Form.Get("p"))
}

func postFormGetTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.PostForm.Get("p"))
}

func cookiesTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.Cookies()[0].Value)
}

func ginAnonymousHandler(r *gin.Engine) {
	r.GET("/x", func(c *gin.Context) {
		// ruleid: audit.go.path-traversal-taint
		os.ReadFile(c.Query("p"))
	})
}

func ssrfClientTainted(r *http.Request, client *http.Client) {
	// ruleid: audit.go.ssrf-taint
	client.Get(r.URL.Query().Get("u"))
}

func ssrfClientDoNotSink(r *http.Request, client *http.Client) {
	req, _ := http.NewRequest("GET", "https://api.internal/health", nil)
	// ok: audit.go.ssrf-taint
	client.Do(req)
}

func redirectHeaderTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.open-redirect-taint
	w.Header().Set("Location", r.URL.Query().Get("next"))
}

func ginRedirectTainted(c *gin.Context) {
	// ruleid: audit.go.open-redirect-taint
	c.Redirect(http.StatusFound, c.Query("next"))
}

func ginFileTainted(c *gin.Context) {
	// ruleid: audit.go.path-traversal-taint
	c.File(c.Query("f"))
}

func ginFormFileNotPathSink(c *gin.Context) {
	// FormFile 的参数是表单字段名，不是文件路径，不作为路径穿越 sink。
	// ok: audit.go.path-traversal-taint
	c.FormFile(c.Query("field"))
}

func ginUploadTainted(c *gin.Context) {
	// ok: audit.go.path-traversal-taint
	f, _ := c.FormFile("f")
	// ruleid: audit.go.path-traversal-taint
	c.SaveUploadedFile(f, c.Query("dst"))
}

func renameTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.Rename(r.URL.Query().Get("src"), "/tmp/fixed")
	// ruleid: audit.go.path-traversal-taint
	os.Rename("/tmp/fixed", r.URL.Query().Get("dst"))
	// ruleid: audit.go.path-traversal-taint
	os.Truncate(r.URL.Query().Get("p"), 0)
}

func tarSlipTainted(tr *tar.Reader, dir string) {
	hdr, _ := tr.Next()
	// ruleid: audit.go.zip-slip
	target := filepath.Join(dir, hdr.Name)
	_ = target
	// ruleid: audit.go.zip-slip
	f, _ := os.Create(hdr.Name)
	_ = f
}

func sqlPrepareTainted(r *http.Request, db *sql.DB) {
	// ruleid: audit.go.sql-taint
	db.Prepare("select * from t where id = '" + r.URL.Query().Get("id") + "'")
}

func sqlNamedExecTainted(r *http.Request, db *sqlx.DB) {
	// ruleid: audit.go.sql-taint
	db.NamedExec("select * from t where id = '" + r.URL.Query().Get("id") + "'", map[string]any{})
}

func gormTableTainted(r *http.Request, db *gorm.DB) {
	// ruleid: audit.go.sql-taint
	db.Table(r.URL.Query().Get("t"))
}

func gormOrderTainted(r *http.Request, db *gorm.DB) {
	// ruleid: audit.go.sql-taint
	db.Order(r.URL.Query().Get("sort"))
}

func commandFixedProgram(r *http.Request) {
	// ok: audit.go.command-taint
	exec.Command("ls", r.URL.Query().Get("dir"))
}

func bodyReadAllTainted(r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	// ruleid: audit.go.path-traversal-taint
	os.WriteFile(data, []byte("x"), 0o644)
}

func jsonDecoderTainted(r *http.Request, db *sql.DB) {
	var in struct{ Name string }
	_ = json.NewDecoder(r.Body).Decode(&in)
	// ruleid: audit.go.sql-taint
	db.Query("select * from t where name = '" + in.Name + "'")
}

func ginShouldBindTainted(c *gin.Context, db *sql.DB) {
	var in struct{ Name string }
	_ = c.ShouldBindJSON(&in)
	// ruleid: audit.go.sql-taint
	db.Query("select * from t where name = '" + in.Name + "'")
}

func ginShouldBindSafe(c *gin.Context, db *sql.DB) {
	var in struct{ Name string }
	_ = c.ShouldBindJSON(&in)
	// ok: audit.go.sql-taint
	db.Query("select * from t where name = ?", in.Name)
}

func sprintfSqlTainted(r *http.Request, db *sql.DB) {
	// ruleid: audit.go.sql-taint
	db.Query(fmt.Sprintf("select * from t where id = '%s'", r.URL.Query().Get("id")))
}

func ssrfNewRequestTainted(r *http.Request) {
	// ruleid: audit.go.ssrf-taint
	http.NewRequest("GET", r.URL.Query().Get("u"), nil)
}

func serveFileTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	http.ServeFile(w, r, r.URL.Query().Get("f"))
}

func ginQueryParamTainted(c *gin.Context) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.QueryParam("p"))
}

func fiberQueryTainted(c *fiber.Ctx) error {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.Query("p"))
	return nil
}

func fiberParamsTainted(c *fiber.Ctx, db *sql.DB) error {
	// ruleid: audit.go.sql-taint
	db.Query("select * from t where name = '" + c.Params("name") + "'")
	return nil
}

func fiberSendFileTainted(c *fiber.Ctx) error {
	// ruleid: audit.go.path-traversal-taint
	c.SendFile(c.Query("f"))
	return nil
}

func fiberRedirectTainted(c *fiber.Ctx) error {
	// ruleid: audit.go.open-redirect-taint
	c.Redirect(c.Query("next"))
	return nil
}

func fiberSafe(c *fiber.Ctx) error {
	// ok: audit.go.path-traversal-taint
	c.SendFile("/tmp/fixed")
	// ok: audit.go.open-redirect-taint
	c.Redirect("/dashboard")
	return nil
}

func zipSlipLogSafe(zr *zip.Reader, dir string) {
	for _, f := range zr.File {
		// ok: audit.go.zip-slip
		url := "https://example.com/" + f.Name
		_ = url
	}
}

func zipSlipConcatTainted(zr *zip.Reader, dir string) {
	for _, f := range zr.File {
		// ruleid: audit.go.zip-slip
		out, _ := os.Create(dir + f.Name)
		_ = out
	}
}

func tarSlipVariableTainted(tr *tar.Reader, dir string) {
	f, _ := tr.Next()
	// ruleid: audit.go.zip-slip
	target := filepath.Join(dir, f.Name)
	_ = target
}

func xssTextTemplateParseTainted(r *http.Request) {
	// ruleid: audit.go.html-template-taint
	texttemplate.New("x").Parse(r.URL.Query().Get("t"))
}

func xssTemplateNewParseTainted(r *http.Request) {
	// ruleid: audit.go.html-template-taint
	template.New("x").Parse(r.URL.Query().Get("t"))
}

func xssFprintfTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.html-template-taint
	fmt.Fprintf(w, r.URL.Query().Get("html"))
}

func xssWriteTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.html-template-taint
	w.Write([]byte(r.URL.Query().Get("html")))
}

func xssTemplateVariableParseTainted(r *http.Request) {
	t := template.New("x")
	// ruleid: audit.go.html-template-taint
	t.Parse(r.URL.Query().Get("t"))
}

func xssFprintfSafe(w http.ResponseWriter, r *http.Request) {
	// ok: audit.go.html-template-taint
	fmt.Fprintf(w, "<p>fixed</p>")
}

func ssrfClientPostHeadTainted(r *http.Request, client *http.Client) {
	// ruleid: audit.go.ssrf-taint
	client.Post(r.URL.Query().Get("u"), "application/json", nil)
	// ruleid: audit.go.ssrf-taint
	client.Head(r.URL.Query().Get("u"))
}

func sqlContextTainted(r *http.Request, db *sql.DB) {
	// ruleid: audit.go.sql-taint
	db.PrepareContext(r.Context(), "select * from t where id = '"+r.URL.Query().Get("id")+"'")
	// ruleid: audit.go.sql-taint
	db.ExecContext(r.Context(), "delete from t where id = "+r.URL.Query().Get("id"))
}

func gormMoreTainted(r *http.Request, db *gorm.DB) {
	// ruleid: audit.go.sql-taint
	db.Select(r.URL.Query().Get("cols"))
	// ruleid: audit.go.sql-taint
	db.Joins(r.URL.Query().Get("j"))
	// ruleid: audit.go.sql-taint
	db.Group(r.URL.Query().Get("g"))
	// ruleid: audit.go.sql-taint
	db.Having(r.URL.Query().Get("h"))
}

func commandSanitizedBaseStillTainted(r *http.Request) {
	// ruleid: audit.go.command-taint
	exec.Command("sh", "-c", "cat "+filepath.Base(r.URL.Query().Get("f")))
}

func commandStartProcessTainted(r *http.Request) {
	// ruleid: audit.go.command-taint
	os.StartProcess(r.URL.Query().Get("prog"), nil, nil)
	// ruleid: audit.go.command-taint
	syscall.Exec(r.URL.Query().Get("prog"), nil, nil)
}

func commandInterpreterMoreTainted(r *http.Request) {
	// ruleid: audit.go.command-taint
	exec.Command("bash", "-lc", r.URL.Query().Get("c"))
	// ruleid: audit.go.command-taint
	exec.Command("pwsh", "-c", r.URL.Query().Get("c"))
}

func redisGetNotSql(r *http.Request, rdb *redis.Client) {
	// ok: audit.go.sql-taint
	rdb.Get(r.Context(), r.URL.Query().Get("k"))
	// ok: audit.go.sql-taint
	cache.Get(r.Context(), r.URL.Query().Get("k"))
}

func sqlMustExecTainted(r *http.Request, db *sql.DB) {
	// ruleid: audit.go.sql-taint
	db.MustExec("delete from t where id = " + r.URL.Query().Get("id"))
}

func sqlxNamedQueryTainted(r *http.Request, db *sqlx.DB) {
	// ruleid: audit.go.sql-taint
	db.NamedQuery("select * from t where id = :id and x = '"+r.URL.Query().Get("x")+"'", map[string]any{})
}

func sqlxGetSelectTainted(r *http.Request, db *sqlx.DB) {
	var dst any
	// ruleid: audit.go.sql-taint
	db.Get(&dst, "select * from t where id = "+r.URL.Query().Get("id"))
	// ruleid: audit.go.sql-taint
	db.Select(&dst, "select * from t where id = "+r.URL.Query().Get("id"))
}

func ginQueryNestedSqlSafe(c *gin.Context, db *sql.DB) {
	// ok: audit.go.sql-taint
	_, _ = db.Query("select * from t where name = ?", c.Query("q"))
}

func ginFileMoreTainted(c *gin.Context) {
	// ruleid: audit.go.path-traversal-taint
	c.FileAttachment(c.Query("f"), "x")
	// ruleid: audit.go.path-traversal-taint
	c.FileFromFS(c.Query("f"), http.Dir("/"))
}

func fiberDownloadTainted(c *fiber.Ctx) error {
	// ruleid: audit.go.path-traversal-taint
	c.Download(c.Query("f"))
	// ruleid: audit.go.path-traversal-taint
	c.Attachment(c.Query("f"))
	return nil
}

func osPathMoreTainted(r *http.Request) {
	// ruleid: audit.go.path-traversal-taint
	os.Mkdir(r.URL.Query().Get("d"), 0o755)
	// ruleid: audit.go.path-traversal-taint
	os.ReadDir(r.URL.Query().Get("d"))
	// ruleid: audit.go.path-traversal-taint
	os.Link(r.URL.Query().Get("src"), "/tmp/fixed")
	// ruleid: audit.go.path-traversal-taint
	os.Link("/tmp/fixed", r.URL.Query().Get("dst"))
	// ruleid: audit.go.path-traversal-taint
	os.Lstat(r.URL.Query().Get("p"))
	// ruleid: audit.go.path-traversal-taint
	os.Readlink(r.URL.Query().Get("p"))
}

func ssrfMoreTainted(r *http.Request, client *http.Client) {
	// ruleid: audit.go.ssrf-taint
	http.PostForm(r.URL.Query().Get("u"), nil)
	// ruleid: audit.go.ssrf-taint
	client.R().Get(r.URL.Query().Get("u"))
}

func zipSlipIndexTainted(zr *zip.Reader, dir string) {
	for i := range zr.File {
		// ruleid: audit.go.zip-slip
		target := filepath.Join(dir, zr.File[i].Name)
		_ = target
	}
}

func zipSlipSliceAliasTainted(zr *zip.Reader, dir string) {
	files := zr.File
	for i := range files {
		// ruleid: audit.go.zip-slip
		target := filepath.Join(dir, files[i].Name)
		_ = target
	}
}

func zipSlipEntryAliasTainted(zr *zip.Reader, dir string) {
	for _, f := range zr.File {
		entry := f
		// ruleid: audit.go.zip-slip
		target := filepath.Join(dir, entry.Name)
		_ = target
	}
}

func rangeFilesNotZipSlip(files []os.FileInfo, dir string) {
	for _, file := range files {
		// ok: audit.go.zip-slip
		target := filepath.Join(dir, file.Name)
		_ = target
	}
}

func xssTextTemplateExecuteTainted(r *http.Request, w http.ResponseWriter) {
	t := texttemplate.New("x")
	// ruleid: audit.go.html-template-taint
	t.Execute(w, r.URL.Query().Get("html"))
	// ruleid: audit.go.html-template-taint
	t.ExecuteTemplate(w, "x", r.URL.Query().Get("html"))
}

func xssFprintfMultiArgTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.html-template-taint
	fmt.Fprintf(w, "%s", r.URL.Query().Get("html"))
	// ruleid: audit.go.html-template-taint
	fmt.Fprintf(w, "%s %s", "x", r.URL.Query().Get("html"))
}

func xssFprintfNonResponseSafe(w http.ResponseWriter, r *http.Request) {
	// ok: audit.go.html-template-taint
	fmt.Fprintf(os.Stderr, "%s", r.URL.Query().Get("html"))
}

func redirectHeaderAddTainted(w http.ResponseWriter, r *http.Request) {
	// ruleid: audit.go.open-redirect-taint
	w.Header().Add("location", r.URL.Query().Get("next"))
}

func redirectHeaderOtherSafe(w http.ResponseWriter, r *http.Request) {
	// ok: audit.go.open-redirect-taint
	w.Header().Set("X-Other", r.URL.Query().Get("next"))
}

func goExtraSourcesTainted(r *http.Request, c *gin.Context) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.Host)
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.RequestURI)
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(r.Header.Values("X-Path")[0])
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.GetPostForm("p"))
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.ClientIP())
}

func fiberExtraSourcesTainted(c *fiber.Ctx) error {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.GetReqHeaders()["X-Path"][0])
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.ParamsInt("id"))
	return nil
}

func echoExtraSourcesTainted(c echo.Context) error {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.QueryParam("p"))
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(c.QueryString())
	return nil
}

func fasthttpExtraSourcesTainted(ctx *fasthttp.RequestCtx) {
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(ctx.QueryArgs().Peek("p"))
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(ctx.PostBody())
	// ruleid: audit.go.path-traversal-taint
	os.ReadFile(ctx.Path())
}
