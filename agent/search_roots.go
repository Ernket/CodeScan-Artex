package agent

import (
	"context"
	"strings"
)

type searchRootsKey struct{}

// WithSearchRoots narrows the directories a conversation agent's Grep tool may
// search. The server uses it for finding retest/review conversations, which are
// linked to one finding/task and legitimately need that task's absolute source
// path even though their working directory is the per-session directory.
func WithSearchRoots(ctx context.Context, roots ...string) context.Context {
	kept := make([]string, 0, len(roots))
	for _, root := range roots {
		if strings.TrimSpace(root) != "" {
			kept = append(kept, root)
		}
	}
	if len(kept) == 0 {
		return ctx
	}
	return context.WithValue(ctx, searchRootsKey{}, kept)
}

func searchRootsFrom(ctx context.Context) []string {
	roots, _ := ctx.Value(searchRootsKey{}).([]string)
	return append([]string(nil), roots...)
}
