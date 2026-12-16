//go:build ignore

// semgrep 测试夹具（配对 audit-go.yml）。
//
// 上面的 build tag 让 Go 工具链忽略本文件：这里的片段是给 tree-sitter 看的，
// 不是可编译的完整程序，所以不要对它跑 gofmt / go vet。
//
// 标注约定：`ruleid:` / `ok:` 写在**被测行的上一行**（与 audit-java.java 一致）。
package fixture

import (
	"archive/zip"
	"database/sql"
	"github.com/gin-gonic/gin"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
