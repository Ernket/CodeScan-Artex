package sourcehistory

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const Dir = "history"

var shaPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)

type Window struct {
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

func (w Window) Bounds() (time.Time, time.Time, error) {
	from, fromErr := time.Parse(time.DateOnly, w.From)
	to, toErr := time.Parse(time.DateOnly, w.To)
	if fromErr != nil || toErr != nil || from.Year() < 1970 || to.Year() >= 2100 || to.Before(from) || to.Sub(from) >= 90*24*time.Hour {
		return time.Time{}, time.Time{}, errors.New("请选择有效的起止日期，最多 90 天（UTC）")
	}
	return from, to.AddDate(0, 0, 1), nil
}

type Commit struct {
	SHA     string    `json:"sha"`
	Parent  string    `json:"parent,omitempty"`
	Date    time.Time `json:"date"`
	Changes bool      `json:"changes_available"`
	Merge   bool      `json:"merge,omitempty"`
}

type Tag struct {
	Name string `json:"name"`
	SHA  string `json:"sha"`
}

type Manifest struct {
	Window
	Mode            string          `json:"mode,omitempty"`
	Baseline        string          `json:"baseline,omitempty"`
	Tip             string          `json:"tip,omitempty"`
	RangeCoverage   *RangeCoverage  `json:"range_coverage,omitempty"`
	RepoURL         string          `json:"repo_url"`
	Branch          string          `json:"branch"`
	Head            string          `json:"head"`
	Commits         []Commit        `json:"commits"`
	Tags            []Tag           `json:"tags"`
	Snapshots       map[string]bool `json:"snapshots"`
	CommitsComplete bool            `json:"commits_complete"`
	TagsComplete    bool            `json:"tags_complete"`
	Warnings        []string        `json:"warnings,omitempty"`
}

func Load(taskDir string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(taskDir, Dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

type Location struct {
	SHA      string `json:"sha"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Side     string `json:"side,omitempty"`
	Revision string `json:"revision,omitempty"`
}

type Version struct {
	Tag      string    `json:"tag"`
	SHA      string    `json:"sha,omitempty"`
	Status   string    `json:"status"`
	Evidence *Location `json:"evidence,omitempty"`
}

type Impact struct {
	Mode         string    `json:"mode,omitempty"`
	PeriodStatus string    `json:"period_status,omitempty"`
	Symbol       string    `json:"symbol,omitempty"`
	Affected     *Location `json:"affected,omitempty"`
	AtEnd        *Location `json:"at_end,omitempty"`
	RepoURL      string    `json:"repo_url,omitempty"`
	Observed     Location  `json:"observed"`
	Introduced   *Location `json:"introduced,omitempty"`
	Fixed        *Location `json:"fixed,omitempty"`
	Versions     []Version `json:"versions"`
	TagsListed   bool      `json:"tags_complete"`
}

func (m *Manifest) VerifyImpact(taskDir string, input Impact) (*Impact, error) {
	if m.Mode == RangeMode {
		return nil, errors.New("区间审计必须使用实际变更证据")
	}
	input.Mode, input.PeriodStatus, input.Symbol, input.Affected, input.AtEnd = "", "", "", nil, nil
	commits, observed := map[string]Commit{}, map[string]bool{}
	for _, commit := range m.Commits {
		commits[commit.SHA] = commit
		observed[commit.SHA] = true
		if commit.Parent != "" {
			observed[commit.Parent] = true
		}
	}
	if m.Head != "" {
		// head 快照就是任务 source/ 的工作树，提示词也要求模型在期末核对时引用它；
		// 只允许 commits 会让 observed 无法指向模型实际阅读的版本。
		observed[m.Head] = true
	}
	if !observed[input.Observed.SHA] {
		return nil, errors.New("历史证据必须来自清单中的提交、其第一父提交或 head 快照")
	}
	if err := m.verifyLine(taskDir, input.Observed); err != nil {
		return nil, err
	}
	for _, point := range []*Location{input.Introduced, input.Fixed} {
		if point == nil {
			continue
		}
		commit, ok := commits[point.SHA]
		if !ok || (commit.Parent != "" && !m.Snapshots[commit.Parent]) {
			return nil, errors.New("引入或修复提交必须在清单中，且其第一父提交的快照须可用")
		}
		if err := m.verifyLine(taskDir, *point); err != nil {
			return nil, err
		}
	}
	if input.Fixed != nil && commits[input.Fixed.SHA].Parent == "" {
		return nil, errors.New("根提交不能标记为修复提交")
	}
	versions := make(map[string]Version, len(m.Tags))
	for _, tag := range m.Tags {
		versions[tag.Name] = Version{Tag: tag.Name, SHA: tag.SHA, Status: "unknown"}
	}
	seen := make(map[string]bool, len(m.Tags))
	for _, version := range input.Versions {
		registered, ok := versions[version.Tag]
		if !ok || seen[version.Tag] || (version.SHA != "" && version.SHA != registered.SHA) {
			return nil, errors.New("版本结论必须使用清单中的标签及其 SHA，且不可重复")
		}
		seen[version.Tag] = true
		switch version.Status {
		case "unknown":
			continue
		case "affected", "fixed", "unaffected":
			if version.Evidence == nil || version.Evidence.SHA != registered.SHA {
				return nil, errors.New("确定的版本结论必须附该标签 SHA 的源码位置")
			}
			if err := m.verifyLine(taskDir, *version.Evidence); err != nil {
				return nil, err
			}
			registered.Status, registered.Evidence = version.Status, version.Evidence
			versions[version.Tag] = registered
		default:
			return nil, errors.New("版本状态应为 affected、fixed、unaffected 或 unknown")
		}
	}
	input.RepoURL, input.TagsListed = m.RepoURL, m.TagsComplete
	input.Versions = make([]Version, 0, len(m.Tags))
	for _, tag := range m.Tags {
		input.Versions = append(input.Versions, versions[tag.Name])
	}
	return &input, nil
}

func (m *Manifest) verifyLine(taskDir string, at Location) error {
	if !shaPattern.MatchString(at.SHA) || !m.Snapshots[at.SHA] {
		return errors.New("引用的源码快照不可用")
	}
	path, err := filepath.Localize(at.Path)
	if err != nil || path == "." || strings.Contains(at.Path, `\`) || at.Line < 1 || len(path) > 2048 {
		return errors.New("证据必须使用仓库相对路径和正整数行号")
	}
	dir := filepath.Join(taskDir, Dir, "snapshots", at.SHA)
	if at.SHA == m.Head {
		dir = filepath.Join(taskDir, "source")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("源码快照无法读取")
	}
	defer root.Close()
	info, err := root.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return errors.New("证据文件不存在或超过可核对大小")
	}
	file, err := root.Open(path)
	if err != nil {
		return errors.New("证据文件无法读取")
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	for line := 1; scanner.Scan(); line++ {
		if line == at.Line {
			return nil
		}
	}
	return errors.New("证据行号超出文件范围")
}
