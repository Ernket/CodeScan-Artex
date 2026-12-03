package db

import (
	"sync"
	"testing"
)

// TestAddFactDedupedSameKey is the round-5 contract: the same dedupe key never
// creates a second node, and the caller learns it was deduplicated (so a repeated
// submission is not counted as progress).
func TestAddFactDedupedSameKey(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("fact dedupe", "去重用例", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	// 锚点必须是真实资产（exploration_anchors.asset_id 有外键）。
	assetA, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "/dedupe/a", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	assetB, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "/dedupe/b", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}

	payload := map[string]any{"summary": "该接口无鉴权", "evidence": "A.java:12"}
	first, deduped, err := store.AddFactDeduped(payload, 5, "confirmed", "worker", []int64{assetA}, "key-1")
	if err != nil {
		t.Fatal(err)
	}
	if deduped || first == 0 {
		t.Fatalf("首次写入应新建节点: id=%d deduped=%v", first, deduped)
	}

	second, deduped, err := store.AddFactDeduped(map[string]any{"summary": "该接口无鉴权", "evidence": "A.java:12", "confidence": "observed"},
		5, "confirmed", "worker", []int64{assetA, assetB}, "key-1")
	if err != nil {
		t.Fatal(err)
	}
	if !deduped {
		t.Fatal("同一键第二次应判定为重复")
	}
	if second != first {
		t.Fatalf("重复提交应返回已有节点 id: %d vs %d", second, first)
	}

	nodes, err := store.ListByKind(KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	facts := 0
	for _, n := range nodes {
		if n.ID == first {
			facts++
		}
	}
	if facts != 1 {
		t.Fatalf("同一键应只有 1 行，实际 %d", facts)
	}
	// 第二次带来的新锚点应被补并（覆盖率不因去重变差）。
	var anchorCount int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, first).Scan(&anchorCount); err != nil {
		t.Fatal(err)
	}
	if anchorCount != 2 {
		t.Fatalf("锚点应补并为 2 个，实际 %d", anchorCount)
	}
}

// TestAddFactDedupedDifferentKeys: different content is different material and must
// still create its own node; an empty key keeps the old (non-deduplicating) behaviour.
func TestAddFactDedupedDifferentKeys(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("fact dedupe 2", "不同内容", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	a, _, err := store.AddFactDeduped(map[string]any{"summary": "A"}, 5, "confirmed", "worker", nil, "k-a")
	if err != nil {
		t.Fatal(err)
	}
	b, dupB, err := store.AddFactDeduped(map[string]any{"summary": "B"}, 5, "confirmed", "worker", nil, "k-b")
	if err != nil {
		t.Fatal(err)
	}
	if dupB || a == b {
		t.Fatalf("不同键应各自建节点: a=%d b=%d dup=%v", a, b, dupB)
	}

	// 空键 = 不去重：两行。
	n1, dup1, err := store.AddFactDeduped(map[string]any{"summary": "C"}, 5, "confirmed", "worker", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	n2, dup2, err := store.AddFactDeduped(map[string]any{"summary": "C"}, 5, "confirmed", "worker", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if dup1 || dup2 || n1 == n2 {
		t.Fatalf("空键不应去重: n1=%d n2=%d dup=%v/%v", n1, n2, dup1, dup2)
	}
}

// TestAddFactDedupedConcurrent proves the partial unique index (not just the
// read-then-write logic) is what keeps concurrent workers from duplicating a fact.
func TestAddFactDedupedConcurrent(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("fact dedupe 3", "并发", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)

	const n = 8
	ids := make([]int64, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ids[i], _, errs[i] = store.AddFactDeduped(map[string]any{"summary": "并发同一结论"}, 5, "confirmed", "worker", nil, "same-key")
		}(i)
	}
	wg.Wait()

	distinct := map[int64]bool{}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("并发写入出错: %v", errs[i])
		}
		if ids[i] == 0 {
			t.Fatalf("第 %d 个返回 0", i)
		}
		distinct[ids[i]] = true
	}
	if len(distinct) != 1 {
		t.Fatalf("同一键并发应只留 1 个节点，实际 %d 个: %v", len(distinct), ids)
	}
	var rows int
	// 只数本次去重键的行：CreateTask 会种一个 state='origin' 的根 fact。
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND dedupe_key=$3`,
		task.ExplorationID, KindFact, "same-key").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("库中该键的 fact 行数=%d want 1", rows)
	}
}
