package db

import "testing"

// TestUpsertEndpointReconcilesLegacyAbsoluteURL is the regression test for the duplicate
// that the normalization change would otherwise create on every existing installation.
//
// Before normalization, endpoints were stored as absolute URLs. Re-registering the same
// interface now normalizes to a path-only key which cannot collide with the legacy row, so
// a plain INSERT adds a SECOND row and splits permission/params/source across two ids — the
// exact fragmentation the change was meant to remove. UpsertEndpoint therefore rewrites the
// legacy row's url to the normalized form first, and this test pins that.
func TestUpsertEndpointReconcilesLegacyAbsoluteURL(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	const domain = "legacy-reconcile.example"
	const legacyURL = "https://" + domain + "/api/orders"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1`, domain)
	}
	cleanup()
	defer cleanup()

	// 老行：规范化之前写入的形态（绝对 URL），带一个已判定的权限。
	if _, err := d.Exec(`INSERT INTO assets(type,url,method,domain,root_domain,company_source,task_ids,permission,source_file,source_line,extra)
		VALUES ('endpoint',$1,'GET',$2,$2,'explicit','{}','管理员权限','','0','{}')`, legacyURL, domain); err != nil {
		t.Fatal(err)
	}

	// 同一接口，按新契约（归一化形态）再登记一次。
	id, err := d.Assets().UpsertEndpoint(UpsertEndpointReq{
		URL:        legacyURL, // 调用方仍可能给绝对地址
		Method:     "GET",
		Permission: "",
		SourceFile: "src/main/java/OrderController.java",
		SourceLine: 42,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint: %v", err)
	}

	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint' AND domain=$1`, domain).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("同一接口被登记成 %d 行，应为 1 行（存量绝对 URL 未被合并）", rows)
	}

	var url, permission, file string
	var line int
	if err := d.QueryRow(`SELECT url, COALESCE(permission,''), COALESCE(source_file,''), COALESCE(source_line,0)
		FROM assets WHERE id=$1`, id).Scan(&url, &permission, &file, &line); err != nil {
		t.Fatal(err)
	}
	if url != "/api/orders" {
		t.Errorf("url=%q, want the normalized path /api/orders", url)
	}
	if permission != "管理员权限" {
		t.Errorf("permission=%q, 已有判定不该被空值覆盖", permission)
	}
	if file != "src/main/java/OrderController.java" || line != 42 {
		t.Errorf("source=%s:%d, 新坐标没有落到已有行上", file, line)
	}
}
