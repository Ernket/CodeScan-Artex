package agent

import (
	actool "github.com/Autumn-27/norma/tool"
)

// rawInputTool is the optional interface norma's harness probes for with a type
// assertion (norma/harness/tools.go: acceptsRawInput). A tool that implements it
// parses its own arguments and skips the generic schema gate — the only way a
// malformed or truncated argument can turn into a diagnosable error instead of
// "invalid tool input: missing required property ...".
type rawInputTool interface{ AcceptsRawInput() bool }

// AcceptsRawInput reports whether t — possibly already wrapped by one of this
// platform's decorators — opted out of schema validation.
//
// 为什么需要这一层：SDK 用【类型断言】发现这个可选能力，而本平台的每个装饰器都只
// 内嵌 actool.CoreTool（接口）。Go 不会把不在接口里的方法提升上来，所以【包装即
// 丢失】：某个工具即使在自己的 Spec 里写了 RawInput:true，一旦经过
// overriddenTool（agent/toolcatalog.go）、meteredTool（server/tool_usage.go）、
// meteredSkill（server/skill_usage.go）或 guardedTool（agent/assembly.go）中的任何
// 一层，断言就失败，schema 校验照旧先跑。
//
// 这正是"改了却看不到效果"的典型来源：单测直接调工具（不经过装饰器）会通过，
// 生产路径静默无效。四个装饰器都必须实现一个转发方法；agent/toolflags_test.go
// 与 server/tool_usage_test.go 把这条链路钉住，谁再包一层就红。
func AcceptsRawInput(t actool.CoreTool) bool {
	r, ok := t.(rawInputTool)
	return ok && r.AcceptsRawInput()
}
