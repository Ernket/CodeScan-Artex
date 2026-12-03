package server

import (
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// =====================================================================
// 工具参数 schema 的保存闸门
//
// 为什么需要：tools 表里的 schema 不是"展示用副本"，它就是运行时真正用于校验的
// 那一份 —— agent.DecorateTool 把它挂成 overriddenTool.InputSchema()，而 norma 的
// execOne 在每次调用前用 tool.ValidateInput(t.InputSchema(), input) 校验。于是页面
// 上删掉一个 required、或把 integer 改成 string，就等于【静默放宽模型调用的契约】：
// 原本会被拒绝并回喂给模型的参数，变成带零值直接执行，产出的数据更难查。
//
// 设计取向（与"后台可编辑提示词/描述/默认值"一致）：
//   - 允许：改参数说明(description)、改默认值(default)、新增参数（含新增 required，
//     那是收紧而不是放宽）；
//   - 拒绝：删参数、改参数类型、删必填项、改枚举取值集合、把 schema 清空。
//
// 只对代码里有种子定义的【内置工具】生效：自定义工具/MCP 工具的 schema 由用户自定义，
// 没有"代码真值"可比。
//
// 种子的来源有两条，缺一不可：
//  1. agent.BuiltinToolSeeds()：三个执行 agent 的内置工具（report_finding / insert_assets …）；
//  2. registerHostToolSchemas() 登记的编排/平台/复测工具（spawn_task / pause_task /
//     update_finding_report …）。它们由 Server 在装配期用代码构造、同样 seed 进 tools
//     表、同样能被 PUT /api/tools/{key} 修改，但不在 (1) 里。改造初期只接了 (1)，
//     结果这一整类工具可以删必填/删参数——闸门对它们静默放行。
// =====================================================================

var (
	toolSeedSchemasOnce sync.Once
	toolSeedSchemas     map[string]map[string]any

	// runtimeSeedSchemas 是第二条种子来源（编排/平台/复测工具），由 Server 启动装配时
	// 登记一次。分开存是因为它只能靠 *Server 构造，static 的 sync.Once 表拿不到。
	runtimeSeedSchemasMu sync.RWMutex
	runtimeSeedSchemas   = map[string]map[string]any{}
)

// registerHostToolSchemas 登记由 Server 构造的宿主工具的代码真值 schema，供保存闸门比对。
// 幂等：重复登记同一 key 会覆盖成最新的代码定义。
func registerHostToolSchemas(seeds []agent.ToolSeed) {
	runtimeSeedSchemasMu.Lock()
	defer runtimeSeedSchemasMu.Unlock()
	for _, seed := range seeds {
		if len(seed.Schema) == 0 {
			continue // 无参数工具没有可比对的契约
		}
		runtimeSeedSchemas[seed.Key] = seed.Schema
	}
}

// hostToolSchemaCount 供测试断言"登记确实发生了"。
func hostToolSchemaCount() int {
	runtimeSeedSchemasMu.RLock()
	defer runtimeSeedSchemasMu.RUnlock()
	return len(runtimeSeedSchemas)
}

// builtinSeedSchema returns the code-defined schema for a built-in tool key.
func builtinSeedSchema(key string) (map[string]any, bool) {
	toolSeedSchemasOnce.Do(func() {
		toolSeedSchemas = map[string]map[string]any{}
		for _, sd := range agent.BuiltinToolSeeds() {
			toolSeedSchemas[sd.Key] = sd.Schema
		}
	})
	if s, ok := toolSeedSchemas[key]; ok {
		return s, true
	}
	runtimeSeedSchemasMu.RLock()
	defer runtimeSeedSchemasMu.RUnlock()
	s, ok := runtimeSeedSchemas[key]
	return s, ok
}

// guardToolSchema reports the first place where an edited schema weakens the
// code-defined one. nil = the edit only touches description/default (or adds).
func guardToolSchema(code, edited map[string]any) error {
	if len(code) == 0 {
		return nil // no code reference (custom/MCP tool)
	}
	if len(edited) == 0 {
		return fmt.Errorf("参数 schema 不能为空：清空等于关闭该工具的参数校验")
	}
	return guardSchemaNode(code, edited, "")
}

func guardSchemaNode(code, edited map[string]any, path string) error {
	if code == nil {
		return nil
	}
	// 类型：code 声明了就必须原样保留（string/integer/array/object…）。
	if want := schemaTypeOf(code); want != "" {
		if got := schemaTypeOf(edited); got != want {
			return fmt.Errorf("参数 %s 的类型不能从 %s 改成 %s", schemaLabel(path), want, emptyAs(got, "（未声明）"))
		}
	}
	// 枚举：取值集合必须一致（加值=放宽，删值=收紧，两者都改变契约）。
	if wantEnum := schemaStringList(code["enum"]); len(wantEnum) > 0 {
		gotEnum := schemaStringList(edited["enum"])
		if !sameStringSet(wantEnum, gotEnum) {
			return fmt.Errorf("参数 %s 的枚举取值不能修改（当前：%s）", schemaLabel(path), strings.Join(wantEnum, "/"))
		}
	}
	// 必填项：code 里的每一条都必须在（删必填=放宽）。
	wantReq := schemaStringList(code["required"])
	if _, scalar := edited["required"].(string); scalar && len(wantReq) > 0 {
		return fmt.Errorf("参数 %s 的必填项须用数组声明", schemaLabel(path))
	}
	gotReq := map[string]bool{}
	for _, r := range schemaStringList(edited["required"]) {
		gotReq[r] = true
	}
	for _, r := range wantReq {
		if !gotReq[r] {
			// schemaLabel 已经带引号，这里用 %s（用 %q 会变成 ""description""）。
			return fmt.Errorf("必填参数 %s 不能移除（移除会让该字段缺失时直接执行）", schemaLabel(joinPath(path, r)))
		}
	}
	// 子属性：code 里的每个参数都必须在，且递归校验（删参数=放宽）。
	wantProps, _ := code["properties"].(map[string]any)
	gotProps, _ := edited["properties"].(map[string]any)
	for name, rawWant := range wantProps {
		want, ok := rawWant.(map[string]any)
		if !ok {
			continue
		}
		rawGot, exists := gotProps[name]
		if !exists {
			return fmt.Errorf("参数 %s 不能删除", schemaLabel(joinPath(path, name)))
		}
		got, ok := rawGot.(map[string]any)
		if !ok {
			return fmt.Errorf("参数 %s 的结构不合法（应为对象）", schemaLabel(joinPath(path, name)))
		}
		if err := guardSchemaNode(want, got, joinPath(path, name)); err != nil {
			return err
		}
	}
	// items：数组元素的契约同样不能放宽。
	wantItems, ok := code["items"].(map[string]any)
	if !ok {
		return nil
	}
	gotItems, ok := edited["items"].(map[string]any)
	if !ok {
		return fmt.Errorf("参数 %s 的元素定义(items)不能删除", schemaLabel(path))
	}
	return guardSchemaNode(wantItems, gotItems, path+"[]")
}

func schemaTypeOf(node map[string]any) string {
	s, _ := node["type"].(string)
	return s
}

// repairStoredToolSchemas restores the code contract in older catalog rows.
func (s *Server) repairStoredToolSchemas() {
	pg := s.m.PG()
	rows, err := pg.ListTools()
	if err != nil {
		log.Printf("[tools] read stored schemas: %v", err)
		return
	}
	for _, row := range rows {
		code, ok := builtinSeedSchema(row.Key)
		if !row.System || !ok || len(code) == 0 {
			continue
		}
		var stored map[string]any
		if err := json.Unmarshal(row.Schema, &stored); err != nil || stored == nil {
			stored = make(map[string]any)
		}
		changed := row.Key == "report_finding" && agent.RelaxInlinePacketRequirements(stored)
		if guardToolSchema(code, stored) != nil {
			restoreSchemaNode(code, stored)
			changed = true
		}
		if !changed {
			continue
		}
		repaired, err := json.Marshal(stored)
		if err == nil {
			err = pg.RepairToolSchema(row.Key, row.Schema, repaired)
		}
		if err != nil {
			log.Printf("[tools] repair %s schema: %v", row.Key, err)
		}
	}
}

func restoreSchemaNode(code, stored map[string]any) {
	previousType := schemaTypeOf(stored)
	if want := schemaTypeOf(code); want != "" {
		stored["type"] = want
		if previousType != want {
			if value, ok := stored["default"]; ok {
				raw, err := json.Marshal(value)
				if err != nil || actool.ValidateInput(code, raw) != nil {
					delete(stored, "default")
					if base, ok := code["default"]; ok {
						stored["default"] = base
					}
				}
			}
		}
	}
	if len(schemaStringList(code["enum"])) > 0 {
		stored["enum"] = code["enum"]
	}
	if want := schemaStringList(code["required"]); len(want) > 0 {
		required := append([]string(nil), schemaStringList(stored["required"])...)
		for _, name := range want {
			if !slices.Contains(required, name) {
				required = append(required, name)
			}
		}
		stored["required"] = required
	}
	if want, ok := code["properties"].(map[string]any); ok {
		got, ok := stored["properties"].(map[string]any)
		if !ok {
			got = make(map[string]any)
			stored["properties"] = got
		}
		for name, spec := range want {
			base, ok := spec.(map[string]any)
			if !ok {
				continue
			}
			current, ok := got[name].(map[string]any)
			if !ok {
				got[name] = base
				continue
			}
			restoreSchemaNode(base, current)
		}
	}
	if want, ok := code["items"].(map[string]any); ok {
		if got, ok := stored["items"].(map[string]any); ok {
			restoreSchemaNode(want, got)
		} else {
			stored["items"] = want
		}
	}
}

// schemaStringList normalizes a schema field that may arrive as []string (code
// seeds, built with Go literals) or []any (anything that round-tripped through
// JSON, i.e. every row read back from the tools table).
func schemaStringList(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case []string:
		return t
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func joinPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}

func schemaLabel(path string) string {
	if path == "" {
		return "（根）"
	}
	return fmt.Sprintf("%q", path)
}

func emptyAs(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// decodeToolSchema decodes a tools-table schema JSON blob for comparison. An empty
// blob decodes to nil, which guardToolSchema treats as "nothing to check".
func decodeToolSchema(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}
