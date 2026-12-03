package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// =====================================================================
// 工具入参解析：把"解析失败"变成模型能照着改的错误
//
// 背景（已核实）：SDK 的流式组装在参数 JSON 非法时会把它替换成 "{}"
// （norma/llm/accumulate.go:96-101），紧接着 harness 用 schema 校验拦下，模型收到
// 的是 "invalid tool input: missing required property ..." —— 这句话既可能是模型
// 真的发了空对象，也可能是**输出被 max_tokens 截断**。两者需要不同的动作（换写法 /
// 拆小重发），但错误信息一模一样，于是模型只能盲目重试同一份长参数。
//
// 本文件做的事：统一 25 处工具入参解码，按故障类型给出可执行的提示，并带上
// **长度与摘要**（不打印正文，避免把源码/凭据写进上下文与日志）：
//   - invalid_json：参数不是完整 JSON（最常见就是被截断）→ 明确提示"拆成多次提交"
//   - wrong_type：类型不符 → 指出字段名与期望类型
//
// 注意：本函数**不改变 schema 校验**。schema 仍是第一道门，这里只处理"已经进到
// handler 却解不开"的那部分（上一轮已让 RawInput 的转发生效，未来开启 RawInput 的
// 工具会完全依赖这条路径，所以错误必须可诊断而不是零值静默执行）。
// =====================================================================

// ArgsErrorKind 是入参解析故障的分类，便于日志聚合与测试断言。
type ArgsErrorKind string

const (
	// ArgsInvalidJSON：入参不是合法 JSON（典型：流被截断，只剩前半段）。
	ArgsInvalidJSON ArgsErrorKind = "invalid_json"
	// ArgsWrongType：JSON 合法但字段类型与 Go 结构不符。
	ArgsWrongType ArgsErrorKind = "wrong_type"
)

// 机器可读前缀：写在错误正文最前面，模型照常能读，平台侧（tool_usage 记账 / 后续熔断）
// 不必去猜中文措辞。改文案时这两个常量必须一起改，args_test.go 钉住了它们。
const (
	ArgsErrorMarkerJSON = "[args_unparsable:invalid_json] "
	ArgsErrorMarkerType = "[args_unparsable:wrong_type] "
	// PanicErrorMarker 由 guardPanic 写进"工具内部错误"正文，用来把 panic 与普通
	// 业务错误区分开（记账与告警需要）。
	PanicErrorMarker = "[tool_panic] "
)

// ParseArgsErrorText reports which class of argument failure a tool-error text
// carries. ok=false means "not an argument-parsing failure".
func ParseArgsErrorText(text string) (ArgsErrorKind, bool) {
	switch {
	case strings.HasPrefix(text, strings.TrimSpace(ArgsErrorMarkerJSON)):
		return ArgsInvalidJSON, true
	case strings.HasPrefix(text, strings.TrimSpace(ArgsErrorMarkerType)):
		return ArgsWrongType, true
	}
	return "", false
}

// IsPanicErrorText reports whether a tool-error text came from guardPanic.
func IsPanicErrorText(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), strings.TrimSpace(PanicErrorMarker))
}

// ArgsError 描述一次入参解析失败。Len/Digest 只描述形态，不含正文。
type ArgsError struct {
	Kind   ArgsErrorKind
	Tool   string
	Len    int
	Digest string // sha256 前 12 位十六进制
	Detail string // 面向模型的简短说明（已去除底层错误里的噪声）
}

func (e *ArgsError) Error() string {
	var b strings.Builder
	switch e.Kind {
	case ArgsWrongType:
		b.WriteString(ArgsErrorMarkerType)
	default:
		b.WriteString(ArgsErrorMarkerJSON)
	}
	b.WriteString("参数无法解析")
	if e.Tool != "" {
		b.WriteString("（工具 " + e.Tool + "）")
	}
	b.WriteString("：")
	if e.Detail != "" {
		b.WriteString(e.Detail)
	} else {
		b.WriteString(string(e.Kind))
	}
	b.WriteString(fmt.Sprintf("；收到 %d 字节，摘要 %s。", e.Len, e.Digest))
	if e.Kind == ArgsInvalidJSON {
		b.WriteString("这一般意味着上一次的工具参数在生成时被截断或损坏：不要原样重试，" +
			"把内容拆小分多次调用提交（例如先报主结论，再单独补细节），或缩短单个字段的正文。")
	}
	return b.String()
}

// decodeArgs decodes a tool's JSON input into dst, classifying the failure.
//
// 空入参按空对象处理（无参工具就是这样调用的），不算错误——这保持了改造前的行为；
// 缺哪个必填字段由各工具自己的校验去报（不同工具要求不同）。
func decodeArgs(tool string, in json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(in))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		payload := []byte("{}")
		if trimmed == "{}" {
			payload = in
		}
		if err := json.Unmarshal(payload, dst); err != nil {
			return &ArgsError{Kind: ArgsInvalidJSON, Tool: tool, Len: len(in), Digest: argDigest(in),
				Detail: "空参数无法解码"}
		}
		return nil
	}
	if !json.Valid(in) {
		return &ArgsError{Kind: ArgsInvalidJSON, Tool: tool, Len: len(in), Digest: argDigest(in),
			Detail: "不是完整的 JSON（很可能被截断）"}
	}
	if err := json.Unmarshal(in, dst); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) {
			where := te.Field
			if where == "" {
				where = te.Value
			}
			return &ArgsError{Kind: ArgsWrongType, Tool: tool, Len: len(in), Digest: argDigest(in),
				Detail: fmt.Sprintf("字段 %q 类型不符（期望 %s）", where, te.Type.String())}
		}
		return &ArgsError{Kind: ArgsInvalidJSON, Tool: tool, Len: len(in), Digest: argDigest(in),
			Detail: "不是完整的 JSON（很可能被截断）"}
	}
	return nil
}

// decodeToolArgs decodes and, on failure, returns a ready-to-return tool result.
// ok=false 时调用方必须 `return res, nil`。
//
// 用法（全部 25 处工具 handler 统一成这一行）：
//
//	if res, ok := decodeToolArgs("report_finding", in, &a); !ok {
//		return res, nil
//	}
func decodeToolArgs(tool string, in json.RawMessage, dst any) (actool.Result, bool) {
	if err := decodeArgs(tool, in, dst); err != nil {
		return actool.Errorf(err.Error()), false
	}
	return actool.Result{}, true
}

// DecodeToolArgs gives platform-hosted tools the same diagnostics as agent tools.
func DecodeToolArgs(tool string, in json.RawMessage, dst any) (actool.Result, bool) {
	return decodeToolArgs(tool, in, dst)
}

func trimmedOrEmptyObject(trimmed string) string {
	if trimmed == "" || trimmed == "null" {
		return "{}"
	}
	return trimmed
}

// argDigest returns a short, non-reversible fingerprint of the arguments so a
// repeated failure can be recognized (same digest ⇒ same bytes) without logging
// the content (audit prompts and evidence contain source code and secrets).
func argDigest(in json.RawMessage) string { return shortDigest(in) }

// shortDigest is the single implementation behind argDigest (this package) and the
// breaker's key, matching server/tool_usage.go's argsDigest: sha256, first 12 hex
// chars, empty for empty input.
func shortDigest(in json.RawMessage) string {
	if len(in) == 0 {
		return ""
	}
	sum := sha256.Sum256(in)
	return hex.EncodeToString(sum[:])[:12]
}
