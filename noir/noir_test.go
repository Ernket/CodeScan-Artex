package noir

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestNormalizePathUnifiesParameterSpellings(t *testing.T) {
	cases := map[string]string{
		"/users/:id":                 "/users/{id}",
		"/users/{id}":                "/users/{id}",
		"/users/<int:pk>":            "/users/{pk}",
		"/users/<pk>/":               "/users/{pk}",
		"/users/{id:[0-9]+}":         "/users/{id}",
		"users":                      "/users",
		"https://app.example.com/x/": "/x",
		"/v1:batchGet":               "/v1:batchGet",
		"/a//b":                      "/a/b",
		"/":                          "/",
	}
	for in, want := range cases {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRecordsDedupesAndTagsSource(t *testing.T) {
	var res Result
	res.Endpoints = []Endpoint{
		{URL: "/users/:id", Method: "GET", Details: Details{CodePaths: []CodePath{{Path: "routes.go", Line: 12}}}},
		{URL: "/users/{id}", Method: "get", Details: Details{CodePaths: []CodePath{{Path: "other.go", Line: 99}}}},
		{URL: "/health", Method: ""},
		{URL: "", Method: "GET"},
	}
	got := Records(res, "/src")
	want := []string{
		"ANY\t/health\tnoir\tnoir",
		"GET\t/users/{id}\troutes.go:12\tnoir",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Records() = %#v, want %#v", got, want)
	}
}

func TestLocationRelativizesAbsolutePath(t *testing.T) {
	root := t.TempDir()
	var e Endpoint
	e.Details.CodePaths = []CodePath{{Path: filepath.Join(root, "app", "api.py"), Line: 7}}
	if got := location(e, root); got != "app/api.py:7" {
		t.Fatalf("location() = %q, want app/api.py:7", got)
	}
}

func TestIsolatedEnvDropsGlobalNoirSettings(t *testing.T) {
	t.Setenv("NOIR_HOME", `C:\Users\someone\AppData\Roaming\noir`)
	t.Setenv("NOIR_AI_KEY", "secret")
	env := isolatedEnv(`C:\tmp\isolated`)
	var homes, keys int
	for _, kv := range env {
		switch {
		case len(kv) >= len("NOIR_HOME=") && kv[:len("NOIR_HOME=")] == "NOIR_HOME=":
			homes++
			if kv != `NOIR_HOME=C:\tmp\isolated` {
				t.Fatalf("NOIR_HOME = %q, want the isolated dir", kv)
			}
		case len(kv) >= len("NOIR_AI_KEY=") && kv[:len("NOIR_AI_KEY=")] == "NOIR_AI_KEY=":
			keys++
			if kv != "NOIR_AI_KEY=" {
				t.Fatalf("NOIR_AI_KEY = %q, want it cleared", kv)
			}
		}
	}
	if homes != 1 || keys != 1 {
		t.Fatalf("homes=%d keys=%d, want exactly one of each", homes, keys)
	}
}

// TestScanLive exercises the real binary and JSON contract. It is opt-in so the default
// test run stays hermetic: NOIR_BIN=/path/to/noir go test ./noir -run TestScanLive
func TestScanLive(t *testing.T) {
	bin := os.Getenv("NOIR_BIN")
	if bin == "" {
		t.Skip("set NOIR_BIN to run against a real noir binary")
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "package.json"), []byte(`{"name":"smoke","dependencies":{"express":"^4.18.0"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	app := "const express = require('express');\nconst app = express();\n" +
		"app.get('/users/:id', (req, res) => res.json({}));\n" +
		"app.post('/users', (req, res) => res.json({}));\napp.listen(3000);\n"
	if err := os.WriteFile(filepath.Join(src, "app.js"), []byte(app), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rows, err := Scan(ctx, bin, src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"GET\t/users/{id}\tapp.js:3\tnoir": true,
		"POST\t/users\tapp.js:4\tnoir":     true,
	}
	for _, row := range rows {
		delete(want, row)
	}
	if len(want) != 0 {
		t.Fatalf("missing expected rows %v in %v", want, rows)
	}
}
