package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestSchedulerHoldsWatermarkWhenLLMNotReady 钉住“LLM 未就绪时不推进事件水位线”。
//
// 回归背景：reporter 触发器在 chatAgent == nil（没有任何激活的 LLM 配置）时由
// StartTriggeredRun 静默丢弃，而 step() 里的各个 fire* 照常把 last_toolcall_id
// 推到最新的 activity id。事件就此被“消费”掉，即使之后激活了 LLM 也补不回来，
// 真实表现就是——任务跑完、漏洞入库，但每条 findings.report 全空，报告撰写
// agent 一次都没跑过。
//
// 因此 step() 必须在扫描前停下：不推进水位线，让事件积压，等 LLM 就绪后补触发。
func TestSchedulerHoldsWatermarkWhenLLMNotReady(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 只需一个可用的 Server 壳，调度器由测试手动驱动
	s := &Server{ctx: ctx, m: m}
	if s.chatAgentRef() != nil {
		t.Skip("测试环境已激活 LLM，此用例需要一个未就绪的实例")
	}

	task, err := m.CreateTask("scheduler llm guard", "llm not ready", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		if err := m.pg.DeleteTask(tid); err != nil {
			t.Logf("cleanup task: %v", err)
		}
	})

	// step() 只有拿到 enabled 的触发器才会进入事件扫描分支。
	tr, err := m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: "guard fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// 别把夹具触发器留给同库的其他用例。
		if _, err := m.pg.Exec(`DELETE FROM agent_triggers WHERE id=$1`, tr.ID); err != nil {
			t.Logf("cleanup trigger: %v", err)
		}
	})

	if _, err := m.pg.Exploration(task.ExpID).AppendActivity(db.Activity{
		Kind:      "tool_result",
		Tool:      "report_finding",
		ToolUseID: "llm-guard-fixture",
		Detail:    "finding recorded: 1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSchedState(schedKeyLastToolCall, "0"); err != nil {
		t.Fatal(err)
	}

	sc := newScheduler(s)
	sc.step()

	if got := sc.mustState(schedKeyLastToolCall); got != "0" {
		t.Fatalf("LLM 未就绪时不得推进水位线（否则事件被消费后再也补不回来），实际 = %q", got)
	}
}
