package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

func historyStatus(status string) string {
	switch status {
	case "affected":
		return "受影响"
	case "fixed":
		return "已修复"
	case "unaffected":
		return "未受影响"
	default:
		return "未知"
	}
}

func historyLocation(location *sourcehistory.Location) string {
	if location == nil {
		return "未知"
	}
	return fmt.Sprintf("%s %q:%d", location.SHA, location.Path, location.Line)
}

func historyImpactText(impact *sourcehistory.Impact) string {
	if impact == nil {
		return ""
	}
	var text strings.Builder
	fmt.Fprintf(&text, "仓库：%s\n证据提交：%s\n引入提交：%s\n修复提交：%s\n", impact.RepoURL, historyLocation(&impact.Observed), historyLocation(impact.Introduced), historyLocation(impact.Fixed))
	for _, version := range impact.Versions {
		fmt.Fprintf(&text, "标签 %q · %s · %s", version.Tag, version.SHA, historyStatus(version.Status))
		if version.Evidence != nil {
			fmt.Fprintf(&text, " · %q:%d", version.Evidence.Path, version.Evidence.Line)
		}
		text.WriteByte('\n')
	}
	if len(impact.Versions) == 0 {
		text.WriteString("没有可列出的标签。\n")
	}
	if !impact.TagsListed {
		text.WriteString("标签覆盖不完整，未列出的版本影响未知。\n")
	}
	return text.String()
}

func historyImpactMarkdown(impact *sourcehistory.Impact, level int) string {
	text := historyImpactText(impact)
	if text == "" {
		return ""
	}
	fence := strings.Repeat("`", max(3, longestBacktickRun(text)+1))
	return fmt.Sprintf("\n%s 版本影响\n\n%s\n%s%s\n\n", strings.Repeat("#", level), fence, text, fence)
}
