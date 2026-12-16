package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sourcehistory"
	actool "github.com/Autumn-27/norma/tool"
)

// rangeWorkerTools 是区间模式给执行者的最小集合：只保留写回与读图工具。
var rangeWorkerTools = map[string]struct{}{
	"graph_overview": {}, "list_findings": {}, "list_facts": {}, "node_detail": {},
	"list_goals": {}, "set_goals": {}, "add_intent": {}, "prove_goal": {}, "goal_met": {},
	"record_fact": {}, "add_hint": {},
}

// rangePlannerTools 在 worker 集合之外补回规划者调度/查看 worker 的工具。
// 规划者的提示词明确要求用 list_assets、get_worker_output、steer_work 等，
// 如果按 worker 的白名单裁剪，规划者会反复调用不存在的工具并失去纠偏能力。
var rangePlannerTools = map[string]struct{}{
	"graph_overview": {}, "list_findings": {}, "list_facts": {}, "node_detail": {},
	"list_goals": {}, "set_goals": {}, "add_intent": {}, "prove_goal": {}, "goal_met": {},
	"record_fact": {}, "add_hint": {},
	"list_assets": {}, "list_companies": {}, "list_untested_assets": {},
	"add_company_scope": {}, "add_task_scope": {}, "expand_digest": {},
	"get_worker_output": {}, "get_worker_trace": {}, "search_all_worker_traces": {},
	"steer_work": {}, "kill_work": {},
}

// rangeInterrogatorTools 是区间模式给拷打者的白名单：它不需要调度/写回工具，但必须
// 能提交结论并回到补丁原文核对（record_interrogation_result + 只读文件工具）。
// 少了结论工具，拷打每轮都会以「没有调用 record_interrogation_result」收场——目标永远
// 标成未经复核，还白烧一次会话。覆盖度相关的读工具由 InterrogatorTools 内部按开关裁剪。
var rangeInterrogatorTools = map[string]struct{}{}

func init() {
	for name := range rangePlannerTools {
		rangeInterrogatorTools[name] = struct{}{}
	}
	for _, name := range []string{"record_interrogation_result", "Read", "LS", "Glob", "Grep"} {
		rangeInterrogatorTools[name] = struct{}{}
	}
}

func rangeToolWhitelist(agentKey string) map[string]struct{} {
	switch agentKey {
	case "worker":
		return rangeWorkerTools
	case db.InterrogatorAgentKey:
		return rangeInterrogatorTools
	default:
		return rangePlannerTools
	}
}

func rangeWorkflowTools(agentKey string, base []actool.CoreTool) []actool.CoreTool {
	allowed := rangeToolWhitelist(agentKey)
	tools := make([]actool.CoreTool, 0, len(base))
	for _, tool := range base {
		if tool.Name() == "report_finding" {
			packets := RetestPacketSchema()
			relaxHistoryRetestPackets(map[string]any{"retest_packets": packets})
			tool = DecorateTool(tool, "登记区间变更引入的静态发现。平台只接受实际改动证据并生成证据文本；可按源码推演最小复测报文写入 retest_packets（非证据，asset_id 可留空）。", obj(map[string]any{
				"name": str("发现标题"), "vulnclass": str("类别"), "severity": str("严重度"),
				"summary": str("说明完整因果链与期末核对结果"), "intent_id": map[string]any{"type": "integer"},
				"history_impact": rangeImpactSchema(), "retest_packets": packets,
			}, "vulnclass", "summary", "history_impact"))
			tools = append(tools, tool)
			continue
		}
		if _, ok := allowed[tool.Name()]; !ok {
			continue
		}
		tools = append(tools, tool)
	}
	return tools
}

func rangeImpactSchema() map[string]any {
	location := obj(map[string]any{"sha": str("提交完整 SHA"), "path": str("仓库相对路径"), "line": rangeInt(1),
		"side": map[string]any{"type": "string", "enum": []string{"before", "after"}}}, "sha", "path", "line")
	return obj(map[string]any{
		"introduced": location, "fixed": location, "affected": location, "at_end": location, "symbol": str("共享符号"),
		"period_status": map[string]any{"type": "string", "enum": []string{"open", "fixed", "unknown"}},
	}, "introduced")
}

func rangeInt(minimum int) map[string]any {
	return map[string]any{"type": "integer", "minimum": minimum}
}

func (t *ToolSet) loadRange() (*sourcehistory.Manifest, *sourcehistory.RangeBundle, error) {
	manifest, err := sourcehistory.Load(t.historyTaskDir)
	if err != nil || manifest.Mode != sourcehistory.RangeMode || manifest.RangeCoverage == nil {
		return nil, nil, errors.New("区间审计清单不可用")
	}
	bundle, err := sourcehistory.LoadRange(t.historyTaskDir)
	if err != nil {
		return nil, nil, errors.New("区间审计变更材料不可用")
	}
	return manifest, bundle, nil
}

func (t *ToolSet) verifyRangeFinding(input *sourcehistory.Impact) (*sourcehistory.Impact, string, error) {
	if input == nil {
		return nil, "", errors.New("区间发现必须提供 history_impact.introduced")
	}
	manifest, bundle, err := t.loadRange()
	if err != nil {
		return nil, "", err
	}
	return manifest.VerifyRangeImpact(bundle, *input)
}

func (t *ToolSet) rangeTools() []actool.CoreTool {
	return []actool.CoreTool{
		readTool("history_range_scope", "查看 UTC 区间、完整性、提交顺序、变更组编号和每个组的可用共享符号。offset 为组偏移量，默认 0。", obj(map[string]any{"offset": rangeInt(0)}),
			func(_ context.Context, input json.RawMessage) (actool.Result, error) {
				var args struct{ Offset int }
				if result, ok := decodeToolArgs("history_range_scope", input, &args); !ok {
					return result, nil
				}
				manifest, bundle, err := t.loadRange()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if args.Offset < 0 || args.Offset > len(bundle.Groups) {
					return actool.Errorf("变更组偏移超出范围"), nil
				}
				type groupRow struct {
					Group    int      `json:"group"`
					Path     string   `json:"path"`
					Steps    int      `json:"steps"`
					HasPatch bool     `json:"has_patch"`
					Symbols  []string `json:"symbols"`
				}
				end := min(args.Offset+12, len(bundle.Groups))
				groups := make([]groupRow, 0, end-args.Offset)
				for index := args.Offset; index < end; index++ {
					group := bundle.Groups[index]
					groups = append(groups, groupRow{Group: index + 1, Path: group.Path, Steps: len(group.Changes), HasPatch: group.HasPatch(), Symbols: group.Symbols()})
				}
				response := map[string]any{"groups": groups, "group_count": len(bundle.Groups)}
				if args.Offset == 0 {
					response["scope"] = manifest
				}
				if end < len(bundle.Groups) {
					response["next_offset"] = end
				}
				raw, _ := json.Marshal(response)
				return actool.Text(string(raw)), nil
			}),
		readTool("history_range_changes", "读取一个变更组按提交顺序的补丁。使用 scope 返回的组编号和输出中的 next_offset。", obj(map[string]any{"group": rangeInt(1), "offset": rangeInt(0)}, "group"),
			func(_ context.Context, input json.RawMessage) (actool.Result, error) {
				var args struct{ Group, Offset int }
				if result, ok := decodeToolArgs("history_range_changes", input, &args); !ok {
					return result, nil
				}
				_, bundle, err := t.loadRange()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if args.Group <= 0 || args.Group > len(bundle.Groups) || args.Offset < 0 {
					return actool.Errorf("变更组或偏移超出范围"), nil
				}
				text, err := renderRangeChanges(bundle.Groups[args.Group-1], args.Offset)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(text), nil
			}),
		readTool("history_range_context", "按补丁中的确切符号关联变更组并读取少量期末引用；先用 scope 返回的 symbols 确认合法符号。不是全文搜索；无匹配不是不存在。", obj(map[string]any{"symbol": str("补丁中的调用符号")}, "symbol"),
			func(_ context.Context, input json.RawMessage) (actool.Result, error) {
				var args struct{ Symbol string }
				if result, ok := decodeToolArgs("history_range_context", input, &args); !ok {
					return result, nil
				}
				_, bundle, err := t.loadRange()
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				groups := bundle.SymbolGroups(args.Symbol)
				if len(groups) == 0 {
					return actool.Errorf("该符号不在区间补丁中"), nil
				}
				raw, _ := json.Marshal(map[string]any{"groups": groups, "end_reference_samples": bundle.References[args.Symbol]})
				return actool.Text(string(raw)), nil
			}),
	}
}

func renderRangeChanges(group sourcehistory.RangeGroup, offset int) (string, error) {
	var out strings.Builder
	index := 0
	last := -1
	for changeIndex, change := range group.Changes {
		header, _ := json.Marshal(struct{ SHA, Path, Previous, Status string }{change.SHA, change.Path, change.Previous, change.Status})
		emit := func(line string) bool {
			if index < offset {
				index++
				return true
			}
			if out.Len() != 0 && out.Len()+len(line)+len(header)+2 > 10<<10 {
				return false
			}
			if last != changeIndex {
				out.Write(header)
				out.WriteByte('\n')
				last = changeIndex
			}
			out.WriteString(line)
			out.WriteByte('\n')
			index++
			return true
		}
		if len(change.Hunks) == 0 {
			message := "无可核对文本增删"
			if change.EmptyFile {
				message = "已核实为空文件，仅有路径变更，无文本增删"
			}
			if !emit(message) {
				return fmt.Sprintf("%snext_offset=%d", out.String(), index), nil
			}
		}
		for _, hunk := range change.Hunks {
			if hunk.Heading != "" && !emit(fmt.Sprintf("@@ %q", hunk.Heading)) {
				return fmt.Sprintf("%snext_offset=%d", out.String(), index), nil
			}
			for _, line := range hunk.Lines {
				if !emit(fmt.Sprintf("%d:%d %q", line.Before, line.After, line.Text)) {
					return fmt.Sprintf("%snext_offset=%d", out.String(), index), nil
				}
			}
		}
	}
	if offset >= index {
		return "", fmt.Errorf("补丁偏移超出范围：本组共 %d 行，有效 offset 为 0-%d；从上一页返回的 next_offset 继续读取", index, max(index-1, 0))
	}
	return "每行是旧行号:新行号；0 表示该侧没有对应行。\n" + out.String(), nil
}
