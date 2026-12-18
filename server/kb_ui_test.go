package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestKBUIHandlersDegradeWhenDisabled: KB 未配置时，/system/kb 页必须拿到
// 「可解释的未启用态」（status 200 + enabled=false + 启用指引），其余接口
// 明确 503 —— 不能 500，更不能 panic（页面会白屏）。
func TestKBUIHandlersDegradeWhenDisabled(t *testing.T) {
	s := &Server{} // kb == nil

	w := httptest.NewRecorder()
	s.kbStatus(w, httptest.NewRequest("GET", "/api/kb/status", nil))
	if w.Code != 200 {
		t.Fatalf("status=%d, want 200（未启用是可预期状态，不是错误）; body=%s", w.Code, w.Body.String())
	}
	var st struct {
		Enabled bool   `json:"enabled"`
		Hint    string `json:"hint"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Enabled {
		t.Fatal("kb 为 nil 时 enabled 必须为 false")
	}
	if !strings.Contains(st.Hint, "knowledge_dir") {
		t.Fatalf("启用指引必须说明 knowledge_dir，得到 %q", st.Hint)
	}

	for _, tc := range []struct {
		name string
		h    func(http.ResponseWriter, *http.Request)
	}{
		{"search", s.kbSearch},
		{"entry", s.kbEntry},
	} {
		w = httptest.NewRecorder()
		tc.h(w, httptest.NewRequest("GET", "/api/kb/x", nil))
		if w.Code != 503 {
			t.Fatalf("%s status=%d, want 503; body=%s", tc.name, w.Code, w.Body.String())
		}
	}

}

// TestKBCSVFilterParsing: 逗号分隔的筛选值（归类/分档）要容忍空格与空项。
func TestKBCSVFilterParsing(t *testing.T) {
	got := kbCSV(" sqli, rce ,, file-upload ")
	want := []string{"sqli", "rce", "file-upload"}
	if len(got) != len(want) {
		t.Fatalf("kbCSV=%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("kbCSV=%v, want %v", got, want)
		}
	}
	if out := kbCSV("   "); len(out) != 0 {
		t.Fatalf("空白输入应得到空切片，得到 %v", out)
	}
}
