package agent

import "testing"

// TestWrapupTurnDefaults pins the per-agent turn budget (round 8: worker 10 → 4).
// worker's wrap-up hides every exploration tool, so its turns are pure write-back and
// 4 is enough; planner/mainagent keep 10 because they land a batch of intents / a
// user-facing summary rather than a single write.
func TestWrapupTurnDefaults(t *testing.T) {
	cases := []struct {
		agent string
		want  int
	}{
		{"worker", 4},
		{"planner", 10},
		{"mainagent", 10},
		{"chat", genericWrapupTurns},
		{"some_custom_agent", genericWrapupTurns},
	}
	for _, c := range cases {
		if got := WrapupTurnsDefault(c.agent); got != c.want {
			t.Errorf("%s 收尾轮数默认=%d want %d", c.agent, got, c.want)
		}
	}
}

// TestResolveWrapupTurnsPrefersAdminOverride: 管理员在后台填的正数必须优先于代码默认
// （文章 12 篇的硬约束："明确管理员正数配置继续尊重，不悄悄覆盖"）。
func TestResolveWrapupTurnsPrefersAdminOverride(t *testing.T) {
	prev := WrapupMaxTurnsOverride
	t.Cleanup(func() { WrapupMaxTurnsOverride = prev })

	WrapupMaxTurnsOverride = func(agentKey string) (int, bool) {
		if agentKey == "worker" {
			return 7, true
		}
		return 0, false
	}
	if got := resolveWrapupTurns("worker"); got != 7 {
		t.Fatalf("管理员配置应优先：got %d want 7", got)
	}
	// 0 / 负数 / 未配置都回落默认，而不是把收尾轮数设成 0（那等于不让写回）。
	WrapupMaxTurnsOverride = func(string) (int, bool) { return 0, true }
	if got := resolveWrapupTurns("worker"); got != 4 {
		t.Fatalf("0 应回落默认：got %d want 4", got)
	}
	WrapupMaxTurnsOverride = func(string) (int, bool) { return -3, false }
	if got := resolveWrapupTurns("worker"); got != 4 {
		t.Fatalf("负数/无效应回落默认：got %d want 4", got)
	}
}

// TestWrapupSettlementUsesPolicy: 组装出来的 Settlement 必须同时带上策略里禁用的工具
// 与新的轮数预算——两者分属不同的表/代码路径，容易只改一处。
func TestWrapupSettlementUsesPolicy(t *testing.T) {
	s := wrapupSettlement("worker")
	if s == nil || s.MaxTurns != 4 {
		t.Fatalf("settlement 轮数=%v want 4", s)
	}
	if len(s.DisabledTools) == 0 {
		t.Fatal("收尾应隐藏探索类工具")
	}
}

// TestWrapupSettlementForTaskKeepsPolicy 钉住 worker.go/planner.go 的 deadline 分支：
// 任务设了 TimeoutSeconds 时走的是 wrapupSettlementForTask，它曾经硬编码
// []string{"Bash"}（本平台没有 Bash），让收尾期的读类工具全部回到工具面——正是第 1
// 轮修掉的那个"空操作的收尾禁用"在超时分支复活。clamped 两种取值都必须带禁用表。
func TestWrapupSettlementForTaskKeepsPolicy(t *testing.T) {
	for _, clamped := range []bool{true, false} {
		for _, agentKey := range []string{"worker", "planner"} {
			s := wrapupSettlementForTask(agentKey, clamped)
			need := WrapupDisabledTools(agentKey)
			have := map[string]bool{}
			for _, n := range s.DisabledTools {
				have[n] = true
			}
			for _, n := range need {
				if !have[n] {
					t.Fatalf("%s(clamped=%v): 收尾禁用表缺少 %s（实际 %v）",
						agentKey, clamped, n, s.DisabledTools)
				}
			}
			if agentKey == "worker" {
				for _, n := range []string{"Read", "Grep", "Glob", "LS", "TodoWrite"} {
					if !have[n] {
						t.Fatalf("worker(clamped=%v): 任务设了超时也必须收起读类工具 %s，实际 %v",
							clamped, n, s.DisabledTools)
					}
				}
			}
		}
	}
	// 老 bug 的形态是"整张禁用表只剩 Bash"（Bash 在本平台并不存在 → 等于没禁）。
	// 策略里保留 Bash 这一项本身无妨，这里钉的是"不能只有它"。
	if got := wrapupSettlementForTask("worker", true).DisabledTools; len(got) < 2 {
		t.Fatalf("收尾禁用表退化成了 %v（老 bug：只有一个不存在的 Bash）", got)
	}
}
