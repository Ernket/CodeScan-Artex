package db

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Lead disposition states. A static-scan lead is a candidate, not a conclusion;
// the task's agents record either that it was verified into a finding (confirmed)
// or explicitly refuted with a fact (refuted). Anything else is still "unseen".
const (
	LeadDispositionConfirmed = "confirmed"
	LeadDispositionRefuted   = "refuted"
)

// LeadDisposition is one row of task_lead_dispositions. LeadKey is the canonical
// "rule_id@path:line" reference (or "path:line" when no rule id is available).
type LeadDisposition struct {
	TaskID    int64     `json:"task_id"`
	LeadKey   string    `json:"lead_key"`
	Status    string    `json:"status"`
	Detail    string    `json:"detail"`
	FindingID int64     `json:"finding_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SplitLeadRef splits a lead reference into its optional rule id and the
// remaining location text (normally "path:line"). The first '@' is treated as
// the rule separator only when:
//   - the prefix looks like a rule id: ASCII [A-Za-z0-9._-]+, containing '.'
//     or starting with a letter (no '/', '\', ':' or whitespace); and
//   - the remainder does not start with '@', so scoped paths such as
//     "src/@scope/a.js:10" stay a bare path:line reference instead of splitting
//     "src" off as a rule id.
//
// When ok is false the whole trimmed input is returned in rest so callers can
// still parse it as a rule-less "path:line" reference.
func SplitLeadRef(key string) (rule, rest string, ok bool) {
	key = strings.TrimSpace(key)
	at := strings.Index(key, "@")
	if at <= 0 || at >= len(key)-1 {
		return "", key, false
	}
	rule = strings.TrimSpace(key[:at])
	rest = strings.TrimSpace(key[at+1:])
	if rest == "" || strings.HasPrefix(rest, "@") {
		return "", key, false
	}
	if !validLeadRuleID(rule) {
		return "", key, false
	}
	return rule, rest, true
}

// validLeadRuleID reports whether s can be the rule-id part of a lead key. Rule
// ids in leads.txt look like "audit.java.sql-concat-taint"; a bare identifier
// such as "rule" is accepted too (starts with a letter), while numeric-only
// prefixes ("123") and anything containing path/whitespace punctuation are not.
func validLeadRuleID(s string) bool {
	if s == "" {
		return false
	}
	hasDot := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.':
			hasDot = true
		case c == '_' || c == '-':
		default:
			return false
		}
	}
	first := s[0]
	startsLetter := (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')
	return hasDot || startsLetter
}

// NormalizeLeadKey canonicalizes a lead reference for storage and comparison:
// forward slashes, no leading "./", no "source/" or "../source/" prefix, no
// duplicate slashes. The rule id (if present) is preserved verbatim. The line
// number after the last ':' must be a positive integer; otherwise the key is
// returned trimmed but unchanged.
func NormalizeLeadKey(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		return ""
	}
	rule, rest, hasRule := SplitLeadRef(key)
	if !hasRule {
		rest = key
	}
	if i := strings.LastIndex(rest, ":"); i > 0 {
		line, err := strconv.Atoi(strings.TrimSpace(rest[i+1:]))
		p := normalizeLeadPath(rest[:i])
		if err == nil && line > 0 && p != "" {
			loc := fmt.Sprintf("%s:%d", p, line)
			if hasRule {
				return rule + "@" + loc
			}
			return loc
		}
	}
	return key
}

func normalizeLeadPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	for _, prefix := range []string{"../source/", "source/"} {
		if strings.HasPrefix(p, prefix) {
			p = strings.TrimPrefix(p, prefix)
			break
		}
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

func sanitizeLeadText(s string, maxRunes int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\x00", "")
	if maxRunes > 0 && utf8.RuneCountInString(s) > maxRunes {
		s = string([]rune(s)[:maxRunes])
	}
	return s
}

// UpsertLeadDisposition records the latest disposition for one lead of a task.
// Empty task/key or an unknown status is a no-op/error respectively; callers that
// only have best-effort bookkeeping should log and continue.
func (d *DB) UpsertLeadDisposition(taskID int64, disp LeadDisposition) error {
	if d == nil || taskID <= 0 {
		return nil
	}
	key := NormalizeLeadKey(disp.LeadKey)
	if key == "" {
		return nil
	}
	status := strings.ToLower(strings.TrimSpace(disp.Status))
	if status != LeadDispositionConfirmed && status != LeadDispositionRefuted {
		return fmt.Errorf("invalid lead disposition status %q", disp.Status)
	}
	detail := sanitizeLeadText(strings.TrimSpace(disp.Detail), 8000)
	var findingID any
	if disp.FindingID > 0 {
		findingID = disp.FindingID
	}
	_, err := d.Exec(`
INSERT INTO task_lead_dispositions(task_id, lead_key, status, detail, finding_id, updated_at)
VALUES ($1, $2, $3, $4, $5, now())
ON CONFLICT (task_id, lead_key) DO UPDATE SET
    status = EXCLUDED.status,
    detail = EXCLUDED.detail,
    finding_id = COALESCE(NULLIF(EXCLUDED.finding_id, 0), task_lead_dispositions.finding_id),
    updated_at = now()`, taskID, key, status, detail, findingID)
	return err
}

// ClearLeadDispositionFinding detaches a disposition row from its finding
// (finding_id → NULL) without changing status or detail. UpsertLeadDisposition
// deliberately keeps the previous finding_id when a later update omits it
// (COALESCE(NULLIF(EXCLUDED.finding_id, 0), old)), so callers that must unlink
// a finding need this explicit operation instead of upserting FindingID=0.
func (d *DB) ClearLeadDispositionFinding(taskID int64, leadKey string) (int64, error) {
	if d == nil || taskID <= 0 {
		return 0, nil
	}
	key := NormalizeLeadKey(leadKey)
	if key == "" {
		return 0, nil
	}
	res, err := d.Exec(`UPDATE task_lead_dispositions SET finding_id=NULL WHERE task_id=$1 AND lead_key=$2`, taskID, key)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// detachLeadDispositionsForDeletedFindingTx cleans up the dispositions linked
// to a finding that is being deleted. Every linked row gets finding_id=NULL so
// the ledger never points at a vanished finding; confirmed rows are downgraded
// to refuted and detail records why.
//
// Chosen semantics: task_lead_dispositions.status only allows confirmed/refuted.
// Keeping confirmed without its finding would leave a dangling confirmation;
// deleting the row would make the lead look unseen again and re-block
// prove_goal for a lead someone already triaged. Downgrading to refuted with an
// explanatory detail keeps the audit trail and the disposition in place.
func detachLeadDispositionsForDeletedFindingTx(tx *sql.Tx, findingID int64) error {
	if tx == nil || findingID <= 0 {
		return nil
	}
	_, err := tx.Exec(`UPDATE task_lead_dispositions
SET finding_id = NULL,
    status = CASE WHEN status = 'confirmed' THEN 'refuted' ELSE status END,
    detail = CASE WHEN status = 'confirmed'
        THEN left(CASE WHEN detail = '' THEN '' ELSE detail || '；' END ||
            '关联漏洞 #' || $2 || ' 已删除，原 confirmed 处置同步改为 refuted', 8000)
        ELSE detail END
WHERE finding_id = $1`, findingID, strconv.FormatInt(findingID, 10))
	return err
}

// ListLeadDispositions returns all recorded dispositions for one task.
func (d *DB) ListLeadDispositions(taskID int64) ([]LeadDisposition, error) {
	out := []LeadDisposition{}
	if d == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT task_id, lead_key, status, detail, COALESCE(finding_id, 0), updated_at
FROM task_lead_dispositions WHERE task_id=$1 ORDER BY lead_key`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var item LeadDisposition
		if err := rows.Scan(&item.TaskID, &item.LeadKey, &item.Status, &item.Detail, &item.FindingID, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// LeadDispositionMap returns lead_key → disposition for one task.
func (d *DB) LeadDispositionMap(taskID int64) (map[string]LeadDisposition, error) {
	out := map[string]LeadDisposition{}
	items, err := d.ListLeadDispositions(taskID)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		out[NormalizeLeadKey(item.LeadKey)] = item
	}
	return out, nil
}

// CountLeadDispositions returns the number of recorded dispositions for a task.
func (d *DB) CountLeadDispositions(taskID int64) (int, error) {
	if d == nil || taskID <= 0 {
		return 0, nil
	}
	var n int
	err := d.QueryRow(`SELECT count(*) FROM task_lead_dispositions WHERE task_id=$1`, taskID).Scan(&n)
	return n, err
}

// DeleteLeadDispositionsByTask removes all dispositions owned by a task.
func (d *DB) DeleteLeadDispositionsByTask(taskID int64) (int64, error) {
	if d == nil || taskID <= 0 {
		return 0, nil
	}
	res, err := d.Exec(`DELETE FROM task_lead_dispositions WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ExplorationStore delegates so agent tools only need the store handle they
// already hold. A zero taskID falls back to the live task bound to the exploration.
func (s *ExplorationStore) resolveLeadTaskID(taskID int64) int64 {
	if taskID > 0 {
		return taskID
	}
	if s == nil || s.db == nil {
		return 0
	}
	id, err := s.TaskID()
	if err != nil {
		return 0
	}
	return id
}

func (s *ExplorationStore) UpsertLeadDisposition(taskID int64, disp LeadDisposition) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.UpsertLeadDisposition(s.resolveLeadTaskID(taskID), disp)
}

func (s *ExplorationStore) ListLeadDispositions(taskID int64) ([]LeadDisposition, error) {
	if s == nil || s.db == nil {
		return []LeadDisposition{}, nil
	}
	tid := s.resolveLeadTaskID(taskID)
	if tid <= 0 {
		return []LeadDisposition{}, nil
	}
	return s.db.ListLeadDispositions(tid)
}

func (s *ExplorationStore) LeadDispositionMap(taskID int64) (map[string]LeadDisposition, error) {
	items, err := s.ListLeadDispositions(taskID)
	if err != nil {
		return nil, err
	}
	out := map[string]LeadDisposition{}
	for _, item := range items {
		out[NormalizeLeadKey(item.LeadKey)] = item
	}
	return out, nil
}

func (s *ExplorationStore) ClearLeadDispositionFinding(taskID int64, leadKey string) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	return s.db.ClearLeadDispositionFinding(s.resolveLeadTaskID(taskID), leadKey)
}

// LeadTaskID resolves the live task bound to this exploration. A zero-value
// store (no DB handle, used in pure tests) reports 0 without dereferencing nil.
func (s *ExplorationStore) LeadTaskID() (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	return s.TaskID()
}

// SemgrepRun returns the task's last static-scan state through the exploration
// store. Agent tools use it as a second freshness signal next to the INDEX.md
// block: a failed/skipped/unavailable run makes an old leads.txt stale even if
// INDEX.md could not be patched (e.g. it does not exist yet).
func (s *ExplorationStore) SemgrepRun(taskID int64) (*SemgrepRun, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	tid := s.resolveLeadTaskID(taskID)
	if tid <= 0 {
		return nil, nil
	}
	return s.db.GetSemgrepRun(tid)
}
