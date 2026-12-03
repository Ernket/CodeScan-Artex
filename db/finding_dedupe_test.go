package db

import (
	"context"
	"sync"
	"testing"
)

// TestRecordFindingDedupedSameKey: 同一任务 + 同一去重键只落一条漏洞，第二次返回已有
// 记录（Deduped=true），并把这次带来的新资产锚点补并进去。
func TestRecordFindingDedupedSameKey(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("finding dedupe", "去重", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ep1, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "https://d.example.com/a", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	ep2, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{URL: "https://d.example.com/b", Method: "GET", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, ep1, ep2) }()

	store := d.Exploration(task.ExplorationID)
	in := RecordFindingInput{
		TaskID: task.ID, VulnClass: "越权", Severity: "high",
		Summary: "接口未校验对象归属", Evidence: "src/UserController.java:88",
		Worker: "worker-1", AssetIDs: []int64{ep1}, DedupeKey: "k-same",
	}
	first, err := store.RecordFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if first.Deduped || first.FindingID == 0 {
		t.Fatalf("首次应新建: %+v", first)
	}

	// 同一键、多带一个接口：应返回同一条漏洞，并把 ep2 并进去。
	in2 := in
	in2.AssetIDs = []int64{ep1, ep2}
	second, err := store.RecordFinding(context.Background(), in2)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Deduped {
		t.Fatalf("同键第二次应判定为重复: %+v", second)
	}
	if second.FindingID != first.FindingID || second.NodeID != first.NodeID {
		t.Fatalf("应返回已有记录: first=%+v second=%+v", first, second)
	}

	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND dedupe_key=$2`, task.ID, "k-same").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("同键应只有 1 条漏洞，实际 %d", rows)
	}
	var assetCount int
	if err := d.QueryRow(`SELECT jsonb_array_length(asset_ids) FROM findings WHERE id=$1`, first.FindingID).Scan(&assetCount); err != nil {
		t.Fatal(err)
	}
	if assetCount != 2 {
		t.Fatalf("重复上报应把新接口并进 asset_ids，实际 %d 个", assetCount)
	}
	var anchorCount int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1`, first.NodeID).Scan(&anchorCount); err != nil {
		t.Fatal(err)
	}
	if anchorCount != 2 {
		t.Fatalf("节点锚点也应补并到 2 个，实际 %d", anchorCount)
	}

	// 空键 = 不去重（老调用方行为不变）。
	in3 := in
	in3.DedupeKey = ""
	third, err := store.RecordFinding(context.Background(), in3)
	if err != nil {
		t.Fatal(err)
	}
	if third.Deduped || third.FindingID == first.FindingID {
		t.Fatalf("空键不应去重: %+v", third)
	}
}

// TestRecordFindingDedupedConcurrent: 并发重试/回放（模型同一次上报被重发、或工具被
// 并行调用）必须收敛到恰好一条漏洞记录。这在真实运行里是常态：第 3 轮看到的
// "同一条缺陷出现两次、覆盖度虚高"就是从并发/重试里来的。靠的是 findings 上的部分唯一
// 索引 + ON CONFLICT ... WHERE，而不是应用层的"先查后插"（那本身就有竞态）。
func TestRecordFindingDedupedConcurrent(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("finding dedupe concurrent", "并发去重", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	in := RecordFindingInput{
		TaskID: task.ID, VulnClass: "越权", Severity: "high",
		Summary: "并发同一份上报", Evidence: "src/Api.java:42",
		Worker: "worker-1", DedupeKey: "k-concurrent",
	}

	const n = 8
	type result struct {
		r   *RecordedFinding
		err error
	}
	ch := make(chan result, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// 每个 goroutine 自己开一个 store：真实链路里也是每个 run 一份。
			r, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), in)
			ch <- result{r, err}
		}()
	}
	wg.Wait()
	close(ch)

	created, deduped := 0, 0
	var findingID int64
	for res := range ch {
		if res.err != nil {
			t.Fatalf("并发上报不应报错: %v", res.err)
		}
		if res.r.Deduped {
			deduped++
		} else {
			created++
		}
		if findingID == 0 {
			findingID = res.r.FindingID
		} else if res.r.FindingID != findingID {
			t.Fatalf("并发上报产生了多条漏洞记录: %d vs %d", findingID, res.r.FindingID)
		}
	}
	if created != 1 {
		t.Fatalf("应恰好 1 次新建，实际 %d 次（deduped=%d）", created, deduped)
	}
	if deduped != n-1 {
		t.Fatalf("其余 %d 次都应判定为重复，实际 %d 次", n-1, deduped)
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND dedupe_key=$2`, task.ID, "k-concurrent").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("库里应只有 1 条漏洞，实际 %d", rows)
	}
}
func TestRecordFindingDedupeKeyIsPerTask(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	t1, err := d.CreateTask("finding dedupe A", "A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(t1.ID) })
	t2, err := d.CreateTask("finding dedupe B", "B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(t2.ID) })

	base := RecordFindingInput{VulnClass: "SQL注入", Severity: "high", Summary: "拼接 SQL", Evidence: "src/Dao.java:12", Worker: "w", DedupeKey: "same-key"}
	in1 := base
	in1.TaskID = t1.ID
	in2 := base
	in2.TaskID = t2.ID

	r1, err := d.Exploration(t1.ExplorationID).RecordFinding(context.Background(), in1)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := d.Exploration(t2.ExplorationID).RecordFinding(context.Background(), in2)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Deduped || r2.Deduped || r1.FindingID == r2.FindingID {
		t.Fatalf("不同任务同键应各自建记录: %+v %+v", r1, r2)
	}
}
