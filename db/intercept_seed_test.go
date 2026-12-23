package db

import "testing"

// 代码审计平台不发送 HTTP 请求，原先按 URL 路径拦截 DELETE/remove 等操作的正则
// 已经随 v4 规则迁移退役。旧测试仍直接引用已删除的 deleteEndpointPathPattern，
// 导致整个 db 测试包无法编译。这里改为锁定当前设计：规则名必须留在退役清单里，
// 启动时由 migrateInterceptRulesV4 统一禁用；默认播种不再包含它。
func TestDeleteEndpointPathRuleIsRetired(t *testing.T) {
	const retiredName = "[内置] 删除类接口路径"
	found := false
	for _, name := range interceptRulesRetiredV4 {
		if name == retiredName {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("退役规则清单缺少 %q；老库中该规则将不会被 v4 迁移禁用", retiredName)
	}
}
