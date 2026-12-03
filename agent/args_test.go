package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

type argsFixture struct {
	GoalID   json.RawMessage   `json:"goal_id"`
	Evidence json.RawMessage   `json:"evidence_id"`
	Summary  string            `json:"summary"`
	IDs      []json.RawMessage `json:"ids"`
}

// TestDecodeArgsAcceptsNormalInputs keeps the migration honest: every shape the
// tools actually receive today (object, empty object, nil) must still decode.
func TestDecodeArgsAcceptsNormalInputs(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"完整对象", `{"goal_id":7,"evidence_id":9,"summary":"x","ids":[1,2]}`},
		{"空对象", `{}`},
		{"null", `null`},
		{"空入参", ``},
		{"数字以字符串给（pid 兼容）", `{"goal_id":"7"}`},
	}
	for _, c := range cases {
		var a argsFixture
		if err := decodeArgs("prove_goal", json.RawMessage(c.in), &a); err != nil {
			t.Fatalf("%s: 不应报错，得到 %v", c.name, err)
		}
	}
}

// TestDecodeArgsClassifiesTruncatedJSON is the reason this file exists: a cut-off
// argument list must be reported as truncation with a length and a digest, and the
// message must tell the model what to do (split the call), instead of surfacing a
// generic schema complaint or silently decoding to zero values.
func TestDecodeArgsClassifiesTruncatedJSON(t *testing.T) {
	// 典型形态：写到一半被 max_tokens 截断。
	truncated := json.RawMessage(`{"goal_id":7,"evidence_id":9,"summary":"这是一个被截断的描`)
	var a argsFixture
	err := decodeArgs("prove_goal", truncated, &a)
	if err == nil {
		t.Fatal("截断的 JSON 必须报错")
	}
	var ae *ArgsError
	if !asArgsError(err, &ae) {
		t.Fatalf("错误类型不对: %T %v", err, err)
	}
	if ae.Kind != ArgsInvalidJSON {
		t.Fatalf("kind=%q want %q", ae.Kind, ArgsInvalidJSON)
	}
	if ae.Tool != "prove_goal" {
		t.Fatalf("tool=%q", ae.Tool)
	}
	if ae.Len != len(truncated) {
		t.Fatalf("len=%d want %d", ae.Len, len(truncated))
	}
	if len(ae.Digest) != 12 {
		t.Fatalf("digest=%q 应为 12 位", ae.Digest)
	}
	msg := err.Error()
	for _, want := range []string{"参数无法解析", "prove_goal", "截断", "拆小", "摘要"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("错误信息缺少 %q:\n%s", want, msg)
		}
	}
	// 不得把正文原样带出（源码/凭据会进上下文与日志）。
	if strings.Contains(msg, "这是一个被截断") {
		t.Fatalf("错误信息泄露了正文:\n%s", msg)
	}
}

// TestDecodeArgsReportsWrongType: a type mismatch must name the field, so the model
// can fix it in one shot instead of re-sending the whole payload blindly.
func TestDecodeArgsReportsWrongType(t *testing.T) {
	var a argsFixture
	err := decodeArgs("list_facts", json.RawMessage(`{"summary":123}`), &a)
	if err == nil {
		t.Fatal("类型不符必须报错")
	}
	var ae *ArgsError
	if !asArgsError(err, &ae) {
		t.Fatalf("错误类型不对: %T %v", err, err)
	}
	if ae.Kind != ArgsWrongType {
		t.Fatalf("kind=%q want %q", ae.Kind, ArgsWrongType)
	}
	if !strings.Contains(err.Error(), "summary") {
		t.Fatalf("错误信息应指出字段名:\n%s", err.Error())
	}
}

// TestArgDigestIsStableAndContentFree: the digest is what lets a repeated failure be
// recognized later (same bytes ⇒ same value) without storing the arguments.
func TestArgDigestIsStableAndContentFree(t *testing.T) {
	a := argDigest(json.RawMessage(`{"summary":"同一份内容"}`))
	b := argDigest(json.RawMessage(`{"summary":"同一份内容"}`))
	c := argDigest(json.RawMessage(`{"summary":"另一份内容"}`))
	if a != b {
		t.Fatalf("相同输入摘要应相同: %s vs %s", a, b)
	}
	if a == c {
		t.Fatal("不同输入摘要不应相同")
	}
	if len(a) != 12 || strings.Contains(a, "summary") {
		t.Fatalf("摘要形态不对: %q", a)
	}
}

// asArgsError is errors.As without importing errors in every test.
func asArgsError(err error, target **ArgsError) bool {
	for err != nil {
		if ae, ok := err.(*ArgsError); ok {
			*target = ae
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
