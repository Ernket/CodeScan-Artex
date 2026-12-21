package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrMCPProjectNotFound is returned for both nonexistent and invisible projects.
// The server must not distinguish the two cases to an MCP client.
var ErrMCPProjectNotFound = errors.New("project not found")

// MCPProject is the deliberately small project representation exposed to MCP.
type MCPProject struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Status      string     `json:"status"`
	Archived    bool       `json:"archived"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

func mcpProjectWhere(admin bool, userID int64, deptIDs, allowed []int64) (string, []any) {
	args := []any{admin, userID, deptIDs}
	conds := []string{`t.deleted_at IS NULL`, `($1::boolean OR t.created_by=$2 OR t.department_id = ANY($3::bigint[]))`}
	if len(allowed) > 0 {
		args = append(args, allowed)
		conds = append(conds, `t.id = ANY($4::bigint[])`)
	}
	return strings.Join(conds, " AND "), args
}

// MCPListProjects returns only non-deleted projects visible to the current user,
// intersected with the token's optional allowlist. Scope is always recomputed from
// the current account memberships rather than cached in the token.
func (d *DB) MCPListProjects(u *User, allowed []int64, query string, limit, offset int) ([]*MCPProject, int, error) {
	if u == nil {
		return []*MCPProject{}, 0, nil
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	depts := make([]int64, 0, len(u.Departments))
	for _, m := range u.Departments {
		depts = append(depts, m.DepartmentID)
	}
	where, args := mcpProjectWhere(u.IsAdmin, u.ID, depts, allowed)
	if q := strings.TrimSpace(query); q != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q)
		args = append(args, "%"+escaped+"%")
		n := len(args)
		where += ` AND (COALESCE(t.name,'') ILIKE $` + strconv.Itoa(n) + ` ESCAPE '\' OR COALESCE(t.description,'') ILIKE $` + strconv.Itoa(n) + ` ESCAPE '\' OR t.id::text = $` + strconv.Itoa(n+1) + `)`
		args = append(args, strings.TrimSpace(q))
	}
	var total int
	if err := d.QueryRow(`SELECT count(*) FROM tasks t WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.Query(`
SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''),
       CASE WHEN t.archived_at IS NOT NULL THEN 'archived'
            WHEN t.paused THEN 'paused'
            WHEN t.queued THEN 'queued'
            ELSE COALESCE(t.status,'created') END,
       t.archived_at IS NOT NULL, t.created_at, t.updated_at, t.completed_at
FROM tasks t WHERE `+where+`
ORDER BY t.created_at DESC, t.id DESC LIMIT $`+strconv.Itoa(len(args)+1)+` OFFSET $`+strconv.Itoa(len(args)+2), append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*MCPProject{}
	for rows.Next() {
		var p MCPProject
		var completed *time.Time
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Status, &p.Archived, &p.CreatedAt, &p.UpdatedAt, &completed); err != nil {
			return nil, 0, err
		}
		p.CompletedAt = completed
		out = append(out, &p)
	}
	return out, total, rows.Err()
}

// MCPGetProjectVisible resolves one project with the same account+token scope.
// Archived projects are returned with Archived=true so the service can give an
// explicit unavailable answer instead of silently restoring cold data.
func (d *DB) MCPGetProjectVisible(u *User, allowed []int64, id int64) (*MCPProject, error) {
	if u == nil || id <= 0 {
		return nil, ErrMCPProjectNotFound
	}
	depts := make([]int64, 0, len(u.Departments))
	for _, m := range u.Departments {
		depts = append(depts, m.DepartmentID)
	}
	where, args := mcpProjectWhere(u.IsAdmin, u.ID, depts, allowed)
	args = append(args, id)
	var p MCPProject
	var completed *time.Time
	err := d.QueryRow(`
SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''),
       CASE WHEN t.archived_at IS NOT NULL THEN 'archived'
            WHEN t.paused THEN 'paused'
            WHEN t.queued THEN 'queued'
            ELSE COALESCE(t.status,'created') END,
       t.archived_at IS NOT NULL, t.created_at, t.updated_at, t.completed_at
FROM tasks t WHERE `+where+` AND t.id=$`+strconv.Itoa(len(args)), args...).
		Scan(&p.ID, &p.Name, &p.Description, &p.Status, &p.Archived, &p.CreatedAt, &p.UpdatedAt, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMCPProjectNotFound
	}
	if err != nil {
		return nil, err
	}
	p.CompletedAt = completed
	return &p, nil
}

// MCPFinding is the allowlisted read model for MCP. It intentionally excludes
// worker identity, prompts, raw traffic, reports until detail is requested.
type MCPFinding struct {
	ID               int64
	TaskID           int64
	VulnClass        string
	Name             string
	Severity         string
	Summary          string
	Evidence         string
	Report           string
	Status           string
	IssueTypes       []string
	IssueTypesOrigin string
	AssetIDs         []int64
	CreatedAt        time.Time
}

// MCPTaskFindings returns all recorded findings owned directly by a project.
func (d *DB) MCPTaskFindings(taskID int64) ([]*MCPFinding, error) {
	rows, err := d.Query(`
SELECT id,task_id,COALESCE(vulnclass,''),COALESCE(name,''),COALESCE(severity,''),COALESCE(summary,''),
       COALESCE(evidence,''),COALESCE(report,''),COALESCE(status,'pending'),
       COALESCE(array_to_json(issue_types)::text,'[]'),COALESCE(issue_types_origin,''),
       COALESCE(asset_ids::text,'[]'),created_at
FROM findings WHERE task_id=$1 ORDER BY created_at DESC,id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MCPFinding{}
	for rows.Next() {
		var f MCPFinding
		var issueJSON, assetJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.VulnClass, &f.Name, &f.Severity, &f.Summary,
			&f.Evidence, &f.Report, &f.Status, &issueJSON, &f.IssueTypesOrigin, &assetJSON, &f.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(issueJSON), &f.IssueTypes)
		_ = json.Unmarshal([]byte(assetJSON), &f.AssetIDs)
		if f.IssueTypes == nil {
			f.IssueTypes = []string{}
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

// MCPTaskFinding returns one finding only if it belongs to taskID.
func (d *DB) MCPTaskFinding(taskID, findingID int64) (*MCPFinding, error) {
	all, err := d.MCPTaskFindings(taskID)
	if err != nil {
		return nil, err
	}
	for _, f := range all {
		if f.ID == findingID {
			return f, nil
		}
	}
	return nil, ErrMCPProjectNotFound
}

// MCPFindingPacketCounts returns how many AI-inferred retest packets are attached
// to each finding owned by taskID. Search stays lightweight: it exposes only the
// count so a caller knows to fetch get_finding, not packet bodies. The join on
// findings enforces project ownership even though finding_packets has no task_id.
func (d *DB) MCPFindingPacketCounts(taskID int64) (map[int64]int, error) {
	counts := map[int64]int{}
	rows, err := d.Query(`
SELECT p.finding_id, count(*)
FROM finding_packets p
JOIN findings f ON f.id = p.finding_id
WHERE f.task_id=$1
GROUP BY p.finding_id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID int64
		var count int
		if err := rows.Scan(&findingID, &count); err != nil {
			return nil, err
		}
		counts[findingID] = count
	}
	return counts, rows.Err()
}

// MCPEndpoint is an endpoint associated with a project plus its latest
// project-scoped access assessment, if one exists.
type MCPEndpoint struct {
	ID               int64
	URL              string
	Method           string
	GlobalPermission string
	GlobalTaskCount  int
	RelatedFindings  int
	Assessment       *EndpointAccessAssessment
}

func (d *DB) mcpTaskEndpoints(taskID int64, endpointID int64) ([]*MCPEndpoint, error) {
	rows, err := d.Query(`
SELECT a.id,COALESCE(a.url,''),COALESCE(a.method,''),COALESCE(a.permission,''),cardinality(a.task_ids),
       (SELECT count(*) FROM findings f WHERE f.task_id=$1 AND f.asset_ids @> to_jsonb(a.id)),
       ea.id,COALESCE(ea.required_access,''),COALESCE(ea.raw_label,''),COALESCE(ea.origin,''),COALESCE(ea.state,''),
       COALESCE(ea.basis,''),COALESCE(ea.source_file,''),COALESCE(ea.source_line,0),ea.created_at
FROM assets a
LEFT JOIN LATERAL (
    SELECT id,required_access,raw_label,origin,state,basis,source_file,source_line,created_at
    FROM endpoint_access_assessments
    WHERE task_id=$1 AND asset_id=a.id
    ORDER BY id DESC LIMIT 1
) ea ON true
WHERE a.type='endpoint'
  AND ($1=ANY(a.task_ids) OR EXISTS(SELECT 1 FROM task_asset_links l WHERE l.task_id=$1 AND l.asset_id=a.id))
  AND ($2::bigint=0 OR a.id=$2)
ORDER BY a.id`, taskID, endpointID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MCPEndpoint{}
	for rows.Next() {
		var e MCPEndpoint
		var eaID *int64
		var code, raw, origin, state, basis, file string
		var line int
		var recorded *time.Time
		if err := rows.Scan(&e.ID, &e.URL, &e.Method, &e.GlobalPermission, &e.GlobalTaskCount,
			&e.RelatedFindings,
			&eaID, &code, &raw, &origin, &state, &basis, &file, &line, &recorded); err != nil {
			return nil, err
		}
		if eaID != nil {
			a := &EndpointAccessAssessment{Code: code, Label: AccessLabel(code), RawLabel: raw, Origin: origin, State: state, Basis: basis}
			if recorded != nil {
				a.RecordedAt = recorded.UTC().Format(time.RFC3339)
			}
			if file != "" || line > 0 {
				a.Evidence = []AccessEvidence{{SourceFile: file, SourceLine: line, Origin: origin}}
			}
			e.Assessment = a
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// MCPTaskEndpoints lists all endpoints associated with a project and their latest
// project-scoped access assessment. The global assets.permission value is never
// used as a project answer.
func (d *DB) MCPTaskEndpoints(taskID int64) ([]*MCPEndpoint, error) {
	return d.mcpTaskEndpoints(taskID, 0)
}

// MCPTaskEndpoint returns one endpoint only when it belongs to taskID.
func (d *DB) MCPTaskEndpoint(taskID, endpointID int64) (*MCPEndpoint, error) {
	items, err := d.mcpTaskEndpoints(taskID, endpointID)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, ErrMCPProjectNotFound
	}
	return items[0], nil
}
