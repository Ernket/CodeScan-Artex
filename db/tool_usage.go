package db

// ToolUsage is one catalog tool invocation. It stores attribution dimensions plus
// the outcome of the call (status / latency / argument fingerprint / error class).
//
// 为什么不存参数与结果正文：工具入参里常年带源码片段、证据文本与凭据占位符，
// 落库等于把审计材料复制进统计表。`ArgsDigest` 只用来回答"这是不是同一份入参"
// （后续按「同工具 + 同参数 + 同错误」熔断就靠它），不承担完整性证明。
type ToolUsage struct {
	ToolKey       string `json:"tool_key"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
	// Status is "ok" or "error". Rows written before this column existed have ''.
	Status     string `json:"status"`
	LatencyMs  int    `json:"latency_ms"`
	ArgsDigest string `json:"args_digest"`
	// ErrorKind classifies a failed call: args_invalid_json / args_wrong_type /
	// tool_error / transport / panic.
	ErrorKind string `json:"error_kind"`
}

// InsertToolUsage appends one ledger row. Runtime callers treat metering as
// best-effort so a statistics failure never interrupts the tool itself.
func (d *DB) InsertToolUsage(u *ToolUsage) error {
	_, err := d.Exec(`
INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id,
                       status, latency_ms, args_digest, error_kind)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''), $7, $8, NULLIF($9,''), NULLIF($10,''))`,
		u.ToolKey, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID, u.Status, u.LatencyMs, u.ArgsDigest, u.ErrorKind)
	return err
}

// ToolUsageCounts returns invocation totals keyed by catalog tool key. Entries
// without calls are absent; API callers merge the result into the tools catalog.
func (d *DB) ToolUsageCounts() (map[string]int, error) {
	rows, err := d.Query(`
SELECT tool_key, COUNT(*)
FROM tool_usage
GROUP BY tool_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var key string
		var calls int
		if err := rows.Scan(&key, &calls); err != nil {
			return nil, err
		}
		out[key] = calls
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			out[key] += calls
		}
	}
	return out, nil
}

// ToolUsageStat is the per-tool outcome summary shown next to the catalog entry.
type ToolUsageStat struct {
	Calls        int  `json:"calls"`
	OutcomeCalls int  `json:"outcome_calls"`
	Errors       int  `json:"errors"`
	AvgLatencyMs *int `json:"avg_latency_ms,omitempty"`
	// Outcomes 表示 Errors 有真实数据（该 key 在实时账本里有行）。
	// 仅靠归档聚合出来的 key 只有 Calls，没有失败数与耗时 —— 调用方必须区别对待，
	// 否则会把"没有数据"显示成"0 次失败"。
	Outcomes bool `json:"-"`
}

// ToolUsageStats aggregates outcomes per tool key. Errors and latency come from the
// live ledger only (archived task aggregates store call counts, not outcomes), and
// rows written before the status column existed count as calls with unknown status —
// they are never back-filled as successes.
func (d *DB) ToolUsageStats() (map[string]*ToolUsageStat, error) {
	rows, err := d.Query(`
SELECT tool_key,
       COUNT(*) AS calls,
       COUNT(*) FILTER (WHERE status IN ('ok', 'error')) AS outcome_calls,
       COUNT(*) FILTER (WHERE status = 'error') AS errors,
       ROUND(AVG(latency_ms) FILTER (WHERE status = 'ok')) AS avg_ms
FROM tool_usage
GROUP BY tool_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*ToolUsageStat{}
	for rows.Next() {
		var key string
		var st ToolUsageStat
		if err := rows.Scan(&key, &st.Calls, &st.OutcomeCalls, &st.Errors, &st.AvgLatencyMs); err != nil {
			return nil, err
		}
		st.Outcomes = st.OutcomeCalls > 0
		out[key] = &st
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	for _, aggregate := range archived {
		for key, calls := range aggregate.Tools {
			if cur, ok := out[key]; ok {
				cur.Calls += calls
				continue
			}
			out[key] = &ToolUsageStat{Calls: calls}
		}
	}
	return out, nil
}
