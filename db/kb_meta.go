package db

import (
	"github.com/Autumn-27/artex/kb"
)

// KBMeta is the ARTEX-side override store for knowledge base entries
// (table kb_entry_meta). The DSH knowledge.db schema is never altered: anything
// ARTEX wants to remember beyond DSH's own columns lives here.

// LookupKB implements kb.MetaStore — overrides for the given codes (missing
// codes omitted).
func (d *DB) LookupKB(codes []string) (map[string]kb.Meta, error) {
	out := map[string]kb.Meta{}
	if len(codes) == 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT code, COALESCE(polarity,''), COALESCE(category,'') FROM kb_entry_meta WHERE code = ANY($1)`, codes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var code, pol, cat string
		if err := rows.Scan(&code, &pol, &cat); err != nil {
			return nil, err
		}
		out[code] = kb.Meta{Polarity: pol, Category: cat}
	}
	return out, rows.Err()
}

// SaveKB implements kb.MetaStore. Empty fields keep the existing value.
func (d *DB) SaveKB(code, polarity, category string) error {
	_, err := d.Exec(`
INSERT INTO kb_entry_meta (code, polarity, category, updated_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (code) DO UPDATE SET
  polarity = CASE WHEN excluded.polarity <> '' THEN excluded.polarity ELSE kb_entry_meta.polarity END,
  category = CASE WHEN excluded.category <> '' THEN excluded.category ELSE kb_entry_meta.category END,
  updated_at = now()`, code, polarity, category)
	return err
}
