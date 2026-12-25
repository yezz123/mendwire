package shop

import (
	"context"
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var db *sql.DB

func find(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM products WHERE name = '" + name + "'")
	query := fmt.Sprintf("SELECT * FROM products WHERE name = '%s'", r.FormValue("name"))
	// ruleid: go-sql-injection
	db.QueryRowContext(r.Context(), query)
	// ok: go-sql-injection
	db.Query("SELECT * FROM products WHERE name = $1", name)
	id, _ := strconv.Atoi(r.URL.Query().Get("id"))
	// ok: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM products WHERE id = %d", id))
	byName(r.Context(), name)
}

func byName(ctx context.Context, name string) {
	// ruleid: go-sql-injection
	db.ExecContext(ctx, "DELETE FROM products WHERE name = '"+name+"'")
}

func filtered(w http.ResponseWriter, r *http.Request) {
	where, args := []string{"1 = 1"}, []any{}
	if name := r.FormValue("name"); name != "" {
		// ok: go-sql-injection
		where, args = append(where, "name = ?"), append(args, name)
	}
	query := "SELECT * FROM products WHERE " + strings.Join(where, " AND ")
	// ok: go-sql-injection
	db.Query(query, args...)
	// ruleid: go-sql-injection
	where = append(where, "kind = '"+r.FormValue("kind")+"'")
}

func fromGin(c *gin.Context) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM products WHERE name = '" + c.Query("name") + "'")
	// ruleid: go-open-redirect
	c.Redirect(302, c.Query("next"))
	// ok: go-open-redirect
	c.Redirect(302, "/products/"+c.Param("id"))
}

func run(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-command-injection
	exec.Command("sh", "-c", "convert "+r.FormValue("file")).Run()
	// ruleid: go-command-injection
	exec.CommandContext(r.Context(), r.FormValue("tool")).Run()
	// ok: go-command-injection
	exec.Command("convert", r.FormValue("file")).Run()
}

func file(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-path-traversal
	os.ReadFile(filepath.Join("/data", r.URL.Query().Get("file")))
	// ok: go-path-traversal
	os.ReadFile(filepath.Join("/data", filepath.Base(r.URL.Query().Get("file"))))
	// ok: go-path-traversal
	os.ReadFile("/data/prices.csv")
}

func fetch(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-server-side-request
	http.Get(r.FormValue("address"))
	// ok: go-server-side-request
	http.Get("https://api.example.com/products/" + r.FormValue("id"))
}

func page(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	// ruleid: go-cross-site-scripting
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name)
	// ok: go-cross-site-scripting
	fmt.Fprintf(w, "<h1>Hello %s</h1>", html.EscapeString(name))
	// ok: go-cross-site-scripting
	fmt.Fprintf(w, "hello %s", name)
	// ruleid: go-cross-site-scripting
	_ = template.HTML(name)
	// ruleid: go-template-injection
	template.New("page").Parse(name)
	// ok: go-template-injection
	template.New("page").Parse("<h1>Hello {{.}}</h1>")
	// ruleid: go-open-redirect
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
	// ok: go-open-redirect
	http.Redirect(w, r, "/login", http.StatusFound)
}

func settings(password string, token string) {
	// ruleid: go-tls-not-checked
	_ = &tls.Config{InsecureSkipVerify: true}
	// ok: go-tls-not-checked
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
	// ruleid: go-weak-password-hash
	md5.Sum([]byte(password))
	// ok: go-weak-password-hash
	md5.Sum([]byte(token))
	// ruleid: go-token-not-checked
	jwt.NewParser().ParseUnverified(token, jwt.MapClaims{})
}

var namePattern = regexp.MustCompile(`^[a-z]+$`)

func checked(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if !namePattern.MatchString(name) {
		return
	}
	// ok: go-path-traversal
	file, _ := os.Open("pictures/" + name)
	_ = file
}

func conditions(w http.ResponseWriter, r *http.Request) {
	name := "%" + r.FormValue("name") + "%"
	// ok: go-sql-injection
	engine.Where(builder.Like{"name", name}).Find(&products)
	// ok: go-sql-injection
	engine.Where(builder.In("name", name)).Find(&products)
	// ruleid: go-sql-injection
	engine.Where("name LIKE '" + name + "'").Find(&products)
	file := filepath.Join(folder, r.FormValue("file"))
	if file == "" || !strings.HasPrefix(file, folder) {
		return
	}
	// ok: go-path-traversal
	os.Remove(file)
}
