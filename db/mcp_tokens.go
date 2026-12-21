package db

import (
	"database/sql"
	"errors"
	"time"
)

// ErrMCPTokenNotFound deliberately covers unknown, expired and revoked tokens so
// callers cannot use error differences as a token oracle.
var ErrMCPTokenNotFound = errors.New("mcp token not found")

// MCPToken is token metadata. TokenHash never leaves the database layer and the
// plaintext token is shown exactly once by the creation endpoint.
type MCPToken struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Owner      string     `json:"owner,omitempty"`
	OwnerName  string     `json:"owner_name,omitempty"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	ProjectIDs []int64    `json:"project_ids"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// MCPAuditLog is metadata about one tools/call. It never stores arguments that
// could contain report text or the bearer token.
type MCPAuditLog struct {
	ID          int64     `json:"id"`
	TokenID     *int64    `json:"token_id,omitempty"`
	UserID      *int64    `json:"user_id,omitempty"`
	Username    string    `json:"username,omitempty"`
	Tool        string    `json:"tool"`
	ProjectID   *int64    `json:"project_id,omitempty"`
	Success     bool      `json:"success"`
	ErrorCode   string    `json:"error_code,omitempty"`
	DurationMS  int       `json:"duration_ms"`
	ResultCount int       `json:"result_count"`
	CreatedAt   time.Time `json:"created_at"`
}

// CreateMCPToken stores a hash and optional project allowlist atomically.
func (d *DB) CreateMCPToken(userID int64, name, prefix, tokenHash string, expiresAt time.Time, projectIDs []int64) (*MCPToken, error) {
	tx, err := d.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	t := &MCPToken{UserID: userID, Name: name, Prefix: prefix, ProjectIDs: append([]int64{}, projectIDs...)}
	if err := tx.QueryRow(`
INSERT INTO mcp_tokens(user_id,name,token_prefix,token_hash,expires_at)
VALUES($1,$2,$3,$4,$5) RETURNING id,created_at,expires_at`,
		userID, name, prefix, tokenHash, expiresAt).Scan(&t.ID, &t.CreatedAt, &t.ExpiresAt); err != nil {
		return nil, err
	}
	for _, pid := range projectIDs {
		if _, err := tx.Exec(`INSERT INTO mcp_token_projects(token_id,task_id) VALUES($1,$2)`, t.ID, pid); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return t, nil
}

func scanMCPToken(sc interface{ Scan(...any) error }) (*MCPToken, error) {
	var t MCPToken
	var revoked, used sql.NullTime
	if err := sc.Scan(&t.ID, &t.UserID, &t.Owner, &t.OwnerName, &t.Name, &t.Prefix, &t.ExpiresAt, &revoked, &used, &t.CreatedAt); err != nil {
		return nil, err
	}
	if revoked.Valid {
		v := revoked.Time
		t.RevokedAt = &v
	}
	if used.Valid {
		v := used.Time
		t.LastUsedAt = &v
	}
	t.ProjectIDs = []int64{}
	return &t, nil
}

// ListMCPTokens returns token metadata. userID <= 0 lists all accounts and must
// only be used after an administrator check in the server layer.
func (d *DB) ListMCPTokens(userID int64) ([]*MCPToken, error) {
	rows, err := d.Query(`
SELECT t.id,t.user_id,COALESCE(u.username,''),COALESCE(NULLIF(u.display_name,''),u.username,''),t.name,t.token_prefix,t.expires_at,t.revoked_at,t.last_used_at,t.created_at
FROM mcp_tokens t LEFT JOIN users u ON u.id=t.user_id
WHERE ($1::bigint <= 0 OR t.user_id=$1)
ORDER BY t.created_at DESC,t.id DESC`, userID)
	if err != nil {
		return nil, err
	}
	out := []*MCPToken{}
	byID := map[int64]*MCPToken{}
	for rows.Next() {
		t, err := scanMCPToken(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, t)
		byID[t.ID] = t
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	if len(out) > 0 {
		prows, err := d.Query(`
SELECT p.token_id,p.task_id FROM mcp_token_projects p
JOIN mcp_tokens t ON t.id=p.token_id
WHERE ($1::bigint <= 0 OR t.user_id=$1)
ORDER BY p.task_id`, userID)
		if err != nil {
			return nil, err
		}
		for prows.Next() {
			var tid, pid int64
			if err := prows.Scan(&tid, &pid); err != nil {
				prows.Close()
				return nil, err
			}
			if t := byID[tid]; t != nil {
				t.ProjectIDs = append(t.ProjectIDs, pid)
			}
		}
		if err := prows.Err(); err != nil {
			prows.Close()
			return nil, err
		}
		prows.Close()
	}
	return out, nil
}

// RevokeMCPToken revokes one active token. ownOnly restricts the update to the
// requesting account; administrators pass false.
func (d *DB) RevokeMCPToken(id, userID int64, ownOnly bool) error {
	res, err := d.Exec(`UPDATE mcp_tokens SET revoked_at=now()
WHERE id=$1 AND revoked_at IS NULL AND ($2::bool=false OR user_id=$3)`, id, ownOnly, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrMCPTokenNotFound
	}
	return nil
}

// LookupMCPToken resolves an active token by its hex SHA-256 digest. Account
// enablement, memberships and project visibility are checked separately per call.
func (d *DB) LookupMCPToken(tokenHash string) (*MCPToken, error) {
	t, err := scanMCPToken(d.QueryRow(`
SELECT t.id,t.user_id,COALESCE(u.username,''),COALESCE(NULLIF(u.display_name,''),u.username,''),t.name,t.token_prefix,t.expires_at,t.revoked_at,t.last_used_at,t.created_at
FROM mcp_tokens t JOIN users u ON u.id=t.user_id
WHERE t.token_hash=$1 AND t.revoked_at IS NULL AND t.expires_at > now()`, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMCPTokenNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT task_id FROM mcp_token_projects WHERE token_id=$1 ORDER BY task_id`, t.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pid int64
		if err := rows.Scan(&pid); err != nil {
			return nil, err
		}
		t.ProjectIDs = append(t.ProjectIDs, pid)
	}
	return t, rows.Err()
}

// TouchMCPToken records last use. It is best-effort: a timestamp update failure
// must not turn an otherwise valid read into a failed request.
func (d *DB) TouchMCPToken(id int64) error {
	_, err := d.Exec(`UPDATE mcp_tokens SET last_used_at=now() WHERE id=$1`, id)
	return err
}

// AddMCPAuditLog inserts one already-redacted tool-call summary.
func (d *DB) AddMCPAuditLog(tokenID, userID, projectID int64, tool string, success bool, errorCode string, durationMS, resultCount int) error {
	var tid, uid, pid any
	if tokenID > 0 {
		tid = tokenID
	}
	if userID > 0 {
		uid = userID
	}
	if projectID > 0 {
		pid = projectID
	}
	_, err := d.Exec(`INSERT INTO mcp_audit_logs(token_id,user_id,tool,project_id,success,error_code,duration_ms,result_count)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, tid, uid, tool, pid, success, errorCode, durationMS, resultCount)
	return err
}

// ListMCPAuditLogs returns newest call metadata. userID <= 0 is the administrator
// view and must be authorized by the caller.
func (d *DB) ListMCPAuditLogs(userID int64, limit int) ([]*MCPAuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := d.Query(`
SELECT l.id,l.token_id,l.user_id,COALESCE(u.username,''),l.tool,l.project_id,l.success,l.error_code,l.duration_ms,l.result_count,l.created_at
FROM mcp_audit_logs l LEFT JOIN users u ON u.id=l.user_id
WHERE ($1::bigint <= 0 OR l.user_id=$1)
ORDER BY l.id DESC LIMIT $2`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MCPAuditLog{}
	for rows.Next() {
		var l MCPAuditLog
		var tid, uid, pid sql.NullInt64
		if err := rows.Scan(&l.ID, &tid, &uid, &l.Username, &l.Tool, &pid, &l.Success, &l.ErrorCode, &l.DurationMS, &l.ResultCount, &l.CreatedAt); err != nil {
			return nil, err
		}
		if tid.Valid {
			v := tid.Int64
			l.TokenID = &v
		}
		if uid.Valid {
			v := uid.Int64
			l.UserID = &v
		}
		if pid.Valid {
			v := pid.Int64
			l.ProjectID = &v
		}
		out = append(out, &l)
	}
	return out, rows.Err()
}
