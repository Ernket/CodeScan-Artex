"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CpuIcon,
  FlaskConicalIcon,
  GavelIcon,
  KeyboardIcon,
  RadioTowerIcon,
  RefreshCwIcon,
  ScanSearchIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { Settings, Severity } from "@/lib/types";

import { UpdateCard } from "./_components/update-card";

// 漏洞自动复核的严重等级范围：与后端 findings.severity 的四档取值一一对应，
// 顺序按严重程度从高到低，界面展示、提交与后端回显保持一致。
const FINDING_REVIEW_SEVERITY_OPTIONS: ReadonlyArray<{ value: Severity; label: string }> = [
  { value: "critical", label: "严重" },
  { value: "high", label: "高危" },
  { value: "medium", label: "中危" },
  { value: "low", label: "低危" },
];
const ALL_FINDING_REVIEW_SEVERITIES: Severity[] = FINDING_REVIEW_SEVERITY_OPTIONS.map((option) => option.value);
const FINDING_REVIEW_MAX_AGENTS = 32;

// 「重新检测」只回写 Semgrep 相关字段，避免把其它卡片里尚未保存的编辑覆盖掉。
const SEMGREP_SETTINGS_FIELDS: readonly (keyof Settings)[] = [
  "semgrep_bin",
  "semgrep_config_bin",
  "semgrep_effective_bin",
  "semgrep_available",
  "semgrep_disabled",
  "semgrep_timeout_seconds",
  "semgrep_rules_dir",
  "semgrep_config_rules_dir",
  "semgrep_effective_rules_dir",
  "semgrep_config_error",
];

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [noirBin, setNoirBin] = React.useState("");
  const [noirConfigBin, setNoirConfigBin] = React.useState("");
  const [noirEffective, setNoirEffective] = React.useState("");
  const [savingNoir, setSavingNoir] = React.useState(false);
  const [semgrepBin, setSemgrepBin] = React.useState("");
  const [semgrepConfigBin, setSemgrepConfigBin] = React.useState("");
  const [semgrepEffective, setSemgrepEffective] = React.useState("");
  // 引擎可用性由后端探测（semgrep_available）；null = 旧后端未返回/尚未检测。
  const [semgrepAvailable, setSemgrepAvailable] = React.useState<boolean | null>(null);
  const [detectingSemgrep, setDetectingSemgrep] = React.useState(false);
  const [semgrepDisabled, setSemgrepDisabled] = React.useState(false);
  const [semgrepTimeout, setSemgrepTimeout] = React.useState<number | null>(null);
  const [savingSemgrep, setSavingSemgrep] = React.useState(false);
  const [semgrepRulesDir, setSemgrepRulesDir] = React.useState("");
  const [semgrepConfigRulesDir, setSemgrepConfigRulesDir] = React.useState("");
  const [semgrepEffectiveRulesDir, setSemgrepEffectiveRulesDir] = React.useState("");
  const [semgrepConfigError, setSemgrepConfigError] = React.useState("");
  const [savingSemgrepRules, setSavingSemgrepRules] = React.useState(false);
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // 拷打次数：目标被规划者标记完成后，后台「拷打」agent 复核几轮（0=关闭）。
  const [interrogationRounds, setInterrogationRounds] = React.useState("1");
  const [savingInterrogation, setSavingInterrogation] = React.useState(false);
  // 漏洞自动复核：总开关（即时生效）、同时运行的复核 Agent 上限、按严重等级筛选的范围。
  const [findingReviewEnabled, setFindingReviewEnabled] = React.useState(true);
  const [findingReviewMaxAgents, setFindingReviewMaxAgents] = React.useState("3");
  const [findingReviewSeverities, setFindingReviewSeverities] = React.useState<Severity[]>([
    ...ALL_FINDING_REVIEW_SEVERITIES,
  ]);
  const [savingFindingReviewEnabled, setSavingFindingReviewEnabled] = React.useState(false);
  const [savingFindingReviewConfig, setSavingFindingReviewConfig] = React.useState(false);
  // 操作约束注入范围(默认都开)。
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // 实验功能:noa 上下文压缩(默认关)。
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // 纯前端偏好：不走 /api/settings，直接读写 localStorage。
  const sendMode = useChatSendMode();

  // fields 为空时应用整份配置（首次加载）；保存单个字段时只合并本次保存涉及的字段，
  // 避免把其他输入框里尚未保存的编辑覆盖掉。
  const apply = React.useCallback((s: Settings, fields?: readonly (keyof Settings)[]) => {
    const want = (key: keyof Settings) => !fields || fields.includes(key);
    if (want("traffic_capture")) setTrafficCapture(!!s.traffic_capture);
    if (want("agent_traffic_binding")) setAgentTrafficBinding(!!s.agent_traffic_binding);
    if (want("web_search_enabled")) setWebSearch(!!s.web_search_enabled);
    if (want("web_search_backend")) setBackend(s.web_search_backend ? s.web_search_backend : "ddgs");
    if (want("brave_key_set")) setBraveKeySet(!!s.brave_key_set);
    if (want("tavily_key_set")) setTavilyKeySet(!!s.tavily_key_set);
    if (want("web_search_proxy")) setProxyInput(s.web_search_proxy ?? "");
    if (want("global_proxy")) setGlobalProxyInput(s.global_proxy ?? "");
    if (want("python_interpreter")) setPyInterp(s.python_interpreter ?? "");
    if (want("noir_bin")) setNoirBin(s.noir_bin ?? "");
    if (want("noir_config_bin")) setNoirConfigBin(s.noir_config_bin ?? "");
    if (want("noir_effective_bin")) setNoirEffective(s.noir_effective_bin ?? "");
    if (want("semgrep_bin")) setSemgrepBin(s.semgrep_bin ?? "");
    if (want("semgrep_config_bin")) setSemgrepConfigBin(s.semgrep_config_bin ?? "");
    if (want("semgrep_effective_bin")) setSemgrepEffective(s.semgrep_effective_bin ?? "");
    if (want("semgrep_available") && typeof s.semgrep_available === "boolean") {
      setSemgrepAvailable(s.semgrep_available);
    }
    if (want("semgrep_disabled")) setSemgrepDisabled(!!s.semgrep_disabled);
    if (want("semgrep_timeout_seconds") && typeof s.semgrep_timeout_seconds === "number") {
      setSemgrepTimeout(s.semgrep_timeout_seconds);
    }
    if (want("semgrep_rules_dir")) setSemgrepRulesDir(s.semgrep_rules_dir ?? "");
    if (want("semgrep_config_rules_dir")) setSemgrepConfigRulesDir(s.semgrep_config_rules_dir ?? "");
    if (want("semgrep_effective_rules_dir")) setSemgrepEffectiveRulesDir(s.semgrep_effective_rules_dir ?? "");
    if (want("semgrep_config_error")) setSemgrepConfigError(s.semgrep_config_error ?? "");
    if (want("workers")) setWorkers(String(s.workers ?? 3));
    if (want("interrogation_rounds")) setInterrogationRounds(String(s.interrogation_rounds ?? 1));
    if (want("finding_review_enabled")) setFindingReviewEnabled(s.finding_review_enabled !== false);
    if (want("finding_review_max_agents")) setFindingReviewMaxAgents(String(s.finding_review_max_agents ?? 3));
    if (want("finding_review_severities")) {
      // 只保留四档合法等级；旧后端没返回该字段或返回空集合时回落到默认全选。
      const scopes = Array.isArray(s.finding_review_severities)
        ? ALL_FINDING_REVIEW_SEVERITIES.filter((value) => s.finding_review_severities?.includes(value))
        : [];
      setFindingReviewSeverities(scopes.length > 0 ? scopes : [...ALL_FINDING_REVIEW_SEVERITIES]);
    }
    if (want("constraints_inject_planner")) setInjectPlanner(s.constraints_inject_planner !== false);
    if (want("constraints_inject_worker")) setInjectWorker(s.constraints_inject_worker !== false);
    if (want("noa_compaction")) setNoaCompaction(!!s.noa_compaction);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("并发数必须是大于 0 的整数");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s, ["workers"]);
        toast.success("已保存并发工作 agent 数（对之后启动的任务生效）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const saveInterrogation = () => {
    // 空输入 Number("") === 0，直接判整数会通过并把拷打静默关闭——先挡住空串。
    const n = Number(interrogationRounds);
    if (interrogationRounds.trim() === "" || !Number.isInteger(n) || n < 0 || n > 5) {
      toast.error("拷打次数必须是 0 到 5 之间的整数（0=关闭）");
      return;
    }
    setSavingInterrogation(true);
    api
      .setSettings({ interrogation_rounds: n })
      .then((s) => {
        apply(s, ["interrogation_rounds"]);
        toast.success(n === 0 ? "已关闭目标完成后的自动拷打" : `已保存：每个目标最多拷打 ${n} 轮（对之后的目标盖章生效）`);
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingInterrogation(false));
  };

  const toggleFindingReview = (v: boolean) => {
    setFindingReviewEnabled(v); // optimistic
    setSavingFindingReviewEnabled(true);
    api
      .setSettings({ finding_review_enabled: v })
      .then((s) => {
        // 只回写开关，保留并发数/范围里尚未保存的编辑。
        setFindingReviewEnabled(s.finding_review_enabled !== false);
        toast.success(v ? "已开启漏洞自动复核" : "已关闭漏洞自动复核（不再自动发起，手动复核不受影响）");
      })
      .catch((e) => {
        setFindingReviewEnabled(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSavingFindingReviewEnabled(false));
  };

  const toggleFindingReviewSeverity = (value: Severity, checked: boolean) => {
    setFindingReviewSeverities((prev) => {
      if (checked) return prev.includes(value) ? prev : [...prev, value];
      return prev.filter((item) => item !== value);
    });
  };

  const saveFindingReviewConfig = () => {
    const raw = findingReviewMaxAgents.trim();
    const n = Number(raw);
    if (raw === "" || !Number.isInteger(n) || n < 1 || n > FINDING_REVIEW_MAX_AGENTS) {
      toast.error(`最大并发复核 Agent 数必须是 1 到 ${FINDING_REVIEW_MAX_AGENTS} 之间的整数`);
      return;
    }
    // 按固定顺序提交，和后端规范化后的回显一致。
    const scopes = ALL_FINDING_REVIEW_SEVERITIES.filter((value) => findingReviewSeverities.includes(value));
    if (scopes.length === 0) {
      toast.error("至少选择一个自动复核范围（严重等级）");
      return;
    }
    setSavingFindingReviewConfig(true);
    api
      .setSettings({ finding_review_max_agents: n, finding_review_severities: scopes })
      .then((s) => {
        apply(s, ["finding_review_max_agents", "finding_review_severities"]);
        const labels = FINDING_REVIEW_SEVERITY_OPTIONS.filter((option) => scopes.includes(option.value)).map(
          (option) => option.label,
        );
        toast.success(`已保存漏洞复核配置：最多 ${n} 个并发 Agent，范围：${labels.join("、")}`);
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingFindingReviewConfig(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s, ["python_interpreter"]);
        toast.success("已保存 Python 解释器配置");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  const saveNoir = () => {
    setSavingNoir(true);
    api
      .setSettings({ noir_bin: noirBin.trim() })
      .then((s) => {
        apply(s, ["noir_bin", "noir_config_bin", "noir_effective_bin"]);
        toast.success(
          noirBin.trim() ? "已启用外部路由识别（重新建索引后生效）" : "已清除系统设置覆盖（是否启用按 config.json 决定）",
        );
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingNoir(false));
  };

  const saveSemgrep = () => {
    if (semgrepDisabled) {
      toast.warning("当前静态扫描已全局关闭（semgrep.disabled / ARTEX_SEMGREP=off），保存不会生效");
      return;
    }
    setSavingSemgrep(true);
    api
      .setSettings({ semgrep_bin: semgrepBin.trim() })
      .then((s) => {
        apply(s, [
          "semgrep_bin",
          "semgrep_config_bin",
          "semgrep_effective_bin",
          "semgrep_disabled",
          "semgrep_available",
          "semgrep_config_error",
        ]);
        toast.success(
          semgrepBin.trim()
            ? "已保存 Semgrep 可执行文件（下一次扫描生效）"
            : "已清除系统设置覆盖（是否启用按 config.json 决定）",
        );
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingSemgrep(false));
  };

  // 重新检测：刷新整份 settings（含 effective / available / disabled），并按具体状态给出提示，
  // 不再把「未配置」「已关闭」统一说成「请检查路径与执行权限」。
  const detectSemgrep = () => {
    setDetectingSemgrep(true);
    api
      .settings()
      .then((s) => {
        apply(s, SEMGREP_SETTINGS_FIELDS);
        if (s.semgrep_disabled) {
          toast.info("静态扫描已在配置中关闭（semgrep.disabled / ARTEX_SEMGREP=off），引擎不可用");
          return;
        }
        const configError = (s.semgrep_config_error ?? "").trim();
        if (configError) {
          toast.warning(`Semgrep 配置无效：${configError}`);
          return;
        }
        const effective = (s.semgrep_effective_bin ?? "").trim();
        if (!effective) {
          toast.warning("尚未配置 semgrep 可执行文件：请填写路径并保存，或配置 config.json / 环境变量");
          return;
        }
        if (typeof s.semgrep_available !== "boolean") {
          toast.info("当前后端未返回引擎可用性状态");
          return;
        }
        if (s.semgrep_available) toast.success(`Semgrep 引擎可用（${effective}）`);
        else toast.warning(`Semgrep 引擎不可用（${effective}），请检查路径与执行权限`);
      })
      .catch((e) => toast.error("检测失败：" + (e as Error).message))
      .finally(() => setDetectingSemgrep(false));
  };

  const saveSemgrepRules = () => {
    if (semgrepDisabled) {
      toast.warning("当前静态扫描已全局关闭（semgrep.disabled / ARTEX_SEMGREP=off），保存不会生效");
      return;
    }
    setSavingSemgrepRules(true);
    api
      .setSettings({ semgrep_rules_dir: semgrepRulesDir.trim() })
      .then((s) => {
        apply(s, [
          "semgrep_rules_dir",
          "semgrep_config_rules_dir",
          "semgrep_effective_rules_dir",
          "semgrep_config_error",
        ]);
        toast.success(
          semgrepRulesDir.trim()
            ? "已保存自定义规则目录（下一次扫描读取其中的规则）"
            : "已清除自定义规则目录覆盖（按 config.json；未配置则使用内置规则）",
        );
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingSemgrepRules(false));
  };

  // 加载失败必须自成一态：此前 catch 吞掉错误后仍 setLoaded(true)，页面会显示一片
  // 空白默认值，看起来像「未配置」，用户保存还会把真实配置覆盖掉。
  const loadSettings = React.useCallback(() => {
    setLoadError(null);
    api
      .settings()
      .then((s) => {
        apply(s);
        setLoaded(true);
      })
      .catch((e) => {
        const message = (e as Error).message;
        setLoadError(message ? message : "读取系统配置失败");
      });
  }, [apply]);

  React.useEffect(() => {
    loadSettings();
  }, [loadSettings]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then((s) => apply(s, ["traffic_capture"]))
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then((s) => apply(s, ["constraints_inject_planner"]))
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s, ["agent_traffic_binding"]);
        toast.success(v ? "已开启 Agent 自动绑定流量" : "已关闭 Agent 自动绑定流量");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`保存失败：${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then((s) => apply(s, ["constraints_inject_worker"]))
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s, ["noa_compaction"]);
        toast.success(v ? "已开启 noa 上下文压缩（对之后启动的运行生效）" : "已关闭 noa 上下文压缩（恢复内置压缩）");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`保存失败：${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    const fields: (keyof Settings)[] = [];
    if ("web_search_enabled" in patch) fields.push("web_search_enabled");
    if ("web_search_backend" in patch) fields.push("web_search_backend");
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s, fields);
        toast.success("已保存网络搜索配置");
      })
      .catch((e) => {
        toast.error("保存失败：" + (e as Error).message);
        api
          .settings()
          .then((s) => apply(s, fields))
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s, ["brave_key_set"]);
        setBraveKeyInput("");
        toast.success("已保存 Brave API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s, ["tavily_key_set"]);
        setTavilyKeyInput("");
        toast.success("已保存 Tavily API Key");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s, ["web_search_proxy"]);
        toast.success(proxyInput.trim() ? "已保存出口代理" : "已清除出口代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s, ["global_proxy"]);
        toast.success(globalProxyInput.trim() ? "已保存全局代理" : "已清除全局代理（改为直连）");
      })
      .catch((e) => toast.error("保存失败：" + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`搜索测试成功 · ${r.backend} 返回 ${r.count} 条结果`);
        else toast.error("搜索测试失败：" + (r.error || "未知错误"));
      })
      .catch((e) => toast.error("搜索测试失败：" + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  if (!loaded) {
    return (
      <div className="flex flex-1 flex-col gap-4 md:gap-6">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">系统配置</h1>
          <p className="text-muted-foreground text-sm">全局运行时开关</p>
        </div>
        {loadError ? (
          <Card className="border-destructive/50">
            <CardContent className="flex items-start gap-3 py-5">
              <div className="bg-destructive/10 flex size-8 shrink-0 items-center justify-center rounded-full">
                <AlertTriangleIcon className="text-destructive size-4" />
              </div>
              <div className="grid min-w-0 gap-1">
                <p className="text-sm font-medium">读取系统配置失败</p>
                <p className="text-muted-foreground text-xs break-all">
                  {loadError}。当前无法确认真实配置，请重试加载后再修改，避免用默认值覆盖已有设置。
                </p>
                <div>
                  <Button size="sm" variant="outline" onClick={loadSettings}>
                    <RefreshCwIcon data-icon="inline-start" />
                    重试
                  </Button>
                </div>
              </div>
            </CardContent>
          </Card>
        ) : (
          <Card size="sm">
            <CardContent className="text-muted-foreground flex items-center gap-2 py-6 text-sm">
              <Spinner /> 正在读取系统配置…
            </CardContent>
          </Card>
        )}
      </div>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">系统配置</h1>
        <p className="text-muted-foreground text-sm">全局运行时开关</p>
      </div>

      {/* 多列而非 grid：网络搜索卡片比其余高数倍，且高度随所选后端变化（brave/tavily
          的 key 输入是条件渲染）。grid 会按最高的一张撑满整行、在旁边留下大片空白，
          多列则自动按内容高度平衡填充。卡片间距靠 mb 而非 gap——多列布局下
          column-gap 只管列间距，行间距要由子元素自己给。 */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <UpdateCard />

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheckIcon className="size-4" />
              漏洞自动复核
            </CardTitle>
            <CardDescription>
              漏洞落库后，平台会另起独立的「漏洞自动复核」Agent，加载 PUA 方法对原报告做蓝军自攻击，
              按黑盒攻击链是否闭合判定真实性与危害等级，可改等级、确认漏洞或标记误报。
              <br />
              这里控制全局配置：<b>关闭后不再自动发起新的复核</b>，已在进行的复核会继续完成，手动复核不受影响；
              并发上限控制同时运行的自动复核 Agent 数量（默认 3）；范围按漏洞严重等级筛选，
              只自动复核勾选的等级。开关即时生效，数量与范围保存后立即生效，无需重启。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="finding-review-enabled" className="text-sm font-normal text-muted-foreground">
                {findingReviewEnabled ? "已开启 · 漏洞落库后自动发起复核" : "已关闭 · 不再自动发起复核"}
              </Label>
              <Switch
                id="finding-review-enabled"
                checked={findingReviewEnabled}
                disabled={!loaded || savingFindingReviewEnabled}
                onCheckedChange={toggleFindingReview}
              />
            </div>
            <div className="flex flex-col gap-2 border-t pt-4">
              <Label htmlFor="finding-review-max-agents" className="text-sm font-normal">
                最大并发复核 Agent 数
              </Label>
              <Input
                id="finding-review-max-agents"
                type="number"
                min={1}
                max={FINDING_REVIEW_MAX_AGENTS}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={findingReviewMaxAgents}
                disabled={!loaded || savingFindingReviewConfig}
                onChange={(e) => setFindingReviewMaxAgents(e.target.value)}
              />
              <p className="text-muted-foreground text-xs leading-relaxed">
                默认 3（最多同时运行 3 条复核），可设 1–{FINDING_REVIEW_MAX_AGENTS}；设为 1 即逐条串行。调大后
                多条漏洞可同时复核，Token 消耗与模型限流压力也会随之上升；调小后已在进行的复核会继续完成，新复核等待空位。
              </p>
            </div>
            <div className="flex flex-col gap-2 border-t pt-4">
              <Label className="text-sm font-normal">自动复核范围（按漏洞严重等级）</Label>
              <div className="flex flex-wrap items-center gap-x-6 gap-y-2 py-1">
                {FINDING_REVIEW_SEVERITY_OPTIONS.map((option) => (
                  <div key={option.value} className="flex items-center gap-2">
                    <Checkbox
                      id={`finding-review-severity-${option.value}`}
                      checked={findingReviewSeverities.includes(option.value)}
                      disabled={!loaded || savingFindingReviewConfig}
                      onCheckedChange={(checked) => toggleFindingReviewSeverity(option.value, checked === true)}
                    />
                    <Label
                      htmlFor={`finding-review-severity-${option.value}`}
                      className="cursor-pointer text-sm font-normal"
                    >
                      {option.label}
                    </Label>
                  </div>
                ))}
              </div>
              <p className="text-muted-foreground text-xs leading-relaxed">
                只自动复核勾选等级的漏洞，默认全选。例如只保留「严重 / 高危 / 中危」三类时，低危漏洞落库后不会自动复核；
                范围外的漏洞仍可在漏洞详情手动发起复核。复核范围按漏洞的严重等级判断。
              </p>
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-4">
              <p className="text-muted-foreground text-xs">
                并发数与复核范围一起保存，保存后立即对之后发起的自动复核生效。
              </p>
              <Button
                type="button"
                onClick={saveFindingReviewConfig}
                disabled={!loaded || savingFindingReviewConfig}
                className="shrink-0"
              >
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              流量捕获
            </CardTitle>
            <CardDescription>
              渗透测试时期的抓包开关，<b>代码审计平台已不再使用</b>：agent 没有 traffic_search /
              traffic_get 等流量工具，也没有任何出网工具，开关对审计任务没有影响。
              <br />
              保留该开关仅为兼容旧配置与历史数据展示；切换它不会给 Agent 注入任何工具。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture ? "已开启（对代码审计任务无影响）" : "已关闭 · 不记录、不注入代理"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Agent 自动绑定流量
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              渗透测试时期的漏洞↔流量绑定开关，<b>代码审计平台已不再使用</b>：报告 Agent 不会去核对
              HTTP 请求/响应，审计报告的证据来自代码位置与调用链。此开关对审计任务没有影响。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "已开启 · 会增加 Token 消耗" : "已关闭 · 可继续人工绑定"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              全局代理
            </CardTitle>
            <CardDescription>
              渗透测试时期的出网代理配置，<b>代码审计平台已不再使用</b>：agent 只保留本地文件读写
              （Read / Write / Edit / MultiEdit / LS / Glob / Grep），没有任何出网工具，因此本项对审计任务没有影响。
              <br />
              保留该字段仅为兼容旧配置（升级前的数据库里可能已写入值），修改它不会改变审计行为。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              代理地址
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 或 http://host:port（留空=直连）"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? "已配置 · 所有目标流量经此代理出网" : "未配置 · 目标流量直连出网"}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              操作约束注入
            </CardTitle>
            <CardDescription>
              开启后，把每个任务的<b>操作约束</b>（在任务总览「操作约束」里维护的 allow/deny 条目）拼进对应 Agent
              的系统提示，用来框定探索边界（如「仅测当前端口」「禁止爆破」）。
              <br />
              可分别控制注入到 <b>规划者（planner）</b>与 <b>执行者（worker）</b>
              ；默认都开。切换即时生效（下一轮读取），无需重建 Agent。关闭后该 Agent 不再看到约束。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                注入规划者（planner）{injectPlanner ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                注入执行者（worker）{injectWorker ? " · 已开启" : " · 已关闭"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              实验功能
            </CardTitle>
            <CardDescription>
              尚在验证中的机制，默认关闭。可能改变 Agent 行为或影响稳定性，请在了解影响后启用。
              <br />
              <b>noa 上下文压缩</b>：由模型主动压缩长对话历史（norma v0.4.0）。开启后平台接入的四类 Agent（
              <b>规划者 / 执行者 / 主 Agent / 对话</b>）改用 noa 接管上下文，取代内置压缩，
              压缩原文会归档到任务工作目录下便于回溯。切换即时生效（对之后启动的运行生效），无需重建 Agent；
              关闭后立即恢复内置压缩。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa 上下文压缩{noaCompaction ? " · 已开启" : " · 已关闭"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              网络搜索
            </CardTitle>
            <CardDescription>
              渗透测试时期的网络搜索配置，<b>代码审计平台已不再使用</b>：web_search / WebFetch 已从 agent
              工具层删除，任何审计任务都不会联网搜索或抓取正文。
              <br />
              保留该配置仅为兼容旧数据；来源选项（DuckDuckGo / Brave / Tavily / DeepSeek）与总开关均不再生效。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "已开启（对代码审计任务无影响）" : "已关闭 · 各 Agent 无法启用网络搜索"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">搜索来源</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="选择来源" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo（ddgs · 免费无 Key）</SelectItem>
                    <SelectItem value="brave-free">Brave（免费版 · 需 Key）</SelectItem>
                    <SelectItem value="tavily">Tavily（需 Key）</SelectItem>
                    <SelectItem value="deepseek">DeepSeek（官方）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek 官方联网搜索</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  该来源直接复用<b>当前激活的 LLM 配置</b>。因此它
                  <b>仅支持 DeepSeek 官方模型</b>，且该配置<b>必须使用 anthropic 协议</b>
                  ——DeepSeek 的 OpenAI 协议端点不支持服务端搜索。切换 LLM 配置后此来源可能失效。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  与其它来源不同，搜索由 <b>DeepSeek 服务端执行</b>：每次搜索会额外消耗一次模型调用（产生 Token
                  费用），搜索请求<b>不经过上面的出口代理</b>，也<b>不计入流量留痕</b>；返回结果<b>只有标题和链接</b>
                  （无摘要），需要正文时由 WebFetch 抓取。
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  是否满足上述条件由你自行确认，系统不做拦截；可用下方「测试搜索」按钮实际跑一次来验证。
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "已配置（留空则不变）" : "输入 Brave API Key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    已选择 Brave 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  免费版额度约 2,000 次/月。前往 https://brave.com/search/api/ 获取 Key。
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">已配置</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "已配置（留空则不变）" : "输入 Tavily API Key（tvly-…）"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    保存
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    已选择 Tavily 但尚未配置 Key —— 在保存 Key 之前，搜索工具不会启用。
                  </p>
                )}
                <p className="text-muted-foreground text-xs">前往 https://tavily.com 注册并获取 API Key。</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  出口代理（可选）
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port 或 socks5://host:port（留空=直连）"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    保存
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  独立出口代理，仅用于访问搜索端点（VPN/SOCKS 等）。与记录流量的 MITM 代理无关；网络不通时经此代理访问。
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  用当前配置（来源 + 代理 + Key）实际搜索一次「test」，验证是否可用。
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "测试中…" : "测试搜索"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              自定义脚本 · Python 解释器
            </CardTitle>
            <CardDescription>
              自定义 <b>script</b> 类型工具用它跑 Python。开机会自动检测（python3 优先）；此处可手填 venv /
              特定版本的绝对路径，留空则运行时自动检测。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3（留空=自动检测）"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                重新检测
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ScanSearchIcon className="size-4" />
              静态扫描线索 · Semgrep（可选）
            </CardTitle>
            <CardDescription>
              填写 semgrep 可执行文件（或包含 semgrep.exe / semgrep 的目录，也支持虚拟环境根目录；已装进
              PATH 时可直接填 semgrep）后才会启用：上传源码与任务启动时会异步扫描，结果写入
              sourceref/index/leads.txt，并在任务详情「扫描线索」展示。配置优先级：系统设置（DB 覆盖）&gt;
              环境变量 &gt; config.json；系统设置留空 = 使用环境变量 / config.json，两边都没配则不启用。Semgrep
              引擎不随包分发，需自行安装（如 pip install
              semgrep）。规则默认使用程序内置规则包，也可以在下方指定自己的规则目录，改完下一次扫描生效、无需重新编译。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {semgrepDisabled && (
              <p className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
                当前静态扫描已在配置中全局关闭（semgrep.disabled / ARTEX_SEMGREP=off）；保存不会生效，如需启用请先修改配置。
              </p>
            )}
            {semgrepConfigError && (
              <p className="border-destructive/40 bg-destructive/5 text-destructive flex items-start gap-2 rounded-md border px-3 py-2 text-xs">
                <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
                <span className="min-w-0 break-all">
                  静态扫描配置无效：{semgrepConfigError}
                  {" "}请修正规则目录 / 可执行文件配置后保存或重新检测。
                </span>
              </p>
            )}
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="C:\\Python312\\Scripts\\semgrep.exe 或 /usr/local/bin/semgrep（留空=按 config.json）"
                value={semgrepBin}
                disabled={!loaded || savingSemgrep}
                onChange={(e) => setSemgrepBin(e.target.value)}
              />
              <Button
                onClick={saveSemgrep}
                disabled={!loaded || savingSemgrep || semgrepDisabled}
                title={semgrepDisabled ? "静态扫描已全局关闭，保存不会生效" : undefined}
              >
                保存
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              当前生效：
              {semgrepDisabled
                ? "已在配置中关闭（semgrep.disabled / ARTEX_SEMGREP=off）"
                : semgrepEffective || "未启用"}
              {!semgrepDisabled && semgrepConfigBin && !semgrepBin
                ? `（来自 config.json / 环境变量：${semgrepConfigBin}）`
                : ""}
            </p>
            <p className="text-xs text-muted-foreground">
              单次扫描超时：{semgrepTimeout != null ? `${semgrepTimeout} 秒` : "—"}（只读，由 config.json /
              环境变量决定）
            </p>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-muted-foreground">引擎状态：</span>
              {semgrepDisabled ? (
                <Badge variant="outline">已关闭</Badge>
              ) : semgrepConfigError ? (
                <Badge variant="destructive">配置无效</Badge>
              ) : !semgrepEffective ? (
                <Badge variant="outline">未启用（未配置可执行文件）</Badge>
              ) : semgrepAvailable === true ? (
                <Badge
                  variant="outline"
                  className="border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                >
                  引擎可用
                </Badge>
              ) : semgrepAvailable === false ? (
                <Badge variant="destructive">引擎不可用（请检查路径与执行权限）</Badge>
              ) : (
                <Badge variant="outline">未检测</Badge>
              )}
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={detectSemgrep}
                disabled={!loaded || detectingSemgrep}
              >
                <RefreshCwIcon data-icon="inline-start" />
                {detectingSemgrep ? "检测中…" : "重新检测"}
              </Button>
            </div>
            <div className="flex flex-col gap-2 border-t pt-3">
              <Label htmlFor="semgrep-rules-dir" className="text-sm font-normal">
                自定义规则目录（可选，留空 = 使用内置规则）
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="semgrep-rules-dir"
                  className="font-mono text-sm"
                  placeholder="C:\\Tools\\artex-rules 或 /opt/artex/rules（留空=使用内置规则）"
                  value={semgrepRulesDir}
                  disabled={!loaded || savingSemgrepRules}
                  onChange={(e) => setSemgrepRulesDir(e.target.value)}
                />
                <Button
                  onClick={saveSemgrepRules}
                  disabled={!loaded || savingSemgrepRules || semgrepDisabled}
                  title={semgrepDisabled ? "静态扫描已全局关闭，保存不会生效" : undefined}
                >
                  保存
                </Button>
              </div>
              <p className="text-muted-foreground text-xs">
                当前生效：
                {semgrepDisabled
                  ? "已在配置中关闭（semgrep.disabled / ARTEX_SEMGREP=off）"
                  : semgrepEffectiveRulesDir || "内置规则包（随程序内置）"}
                {!semgrepDisabled && semgrepConfigRulesDir && !semgrepRulesDir
                  ? `（来自 config.json / 环境变量：${semgrepConfigRulesDir}）`
                  : ""}
              </p>
              {semgrepConfigError && (
                <p className="text-destructive text-xs break-all">规则/配置无效：{semgrepConfigError}</p>
              )}
              <p className="text-muted-foreground text-xs leading-relaxed">
                规则目录优先级：系统设置（DB 覆盖）&gt; 环境变量 &gt; config.json；都为空则使用内置规则包。
                目录下的 .yml / .yaml（含子目录）在每次扫描时重新读取：改完规则文件，下一次上传 / 启动任务或点「重新扫描」即生效，无需重新编译。配置了自定义目录后使用其中的规则，不再加载内置规则包。
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              外部路由识别 · OWASP Noir（可选）
            </CardTitle>
            <CardDescription>
              填写 noir 可执行文件（或包含 noir.exe 的目录）后，下一次建索引会把 Noir 识别到的接口
              去重合并进 routes.txt，用来补内置规则覆盖不到的框架。留空 = 使用 config.json /
              环境变量；两边都没配则不启用。二进制不随包分发，需自行安装。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="C:\\Tools\\noir\\noir.exe（留空=按 config.json）"
                value={noirBin}
                disabled={!loaded || savingNoir}
                onChange={(e) => setNoirBin(e.target.value)}
              />
              <Button onClick={saveNoir} disabled={!loaded || savingNoir}>
                保存
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              当前生效：{noirEffective || "未启用"}
              {noirConfigBin && !noirBin ? `（来自 config.json / 环境变量：${noirConfigBin}）` : ""}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <GavelIcon className="size-4" />
              目标拷打 · 拷打次数
            </CardTitle>
            <CardDescription>
              规划者把目标标记完成时，平台会<b>另起一个「拷打」agent</b>找茬：不只核对真的做完了吗、
              完成度多少、证据是否只是自证——<b>哪怕目标已完成、指标都对得上，也会继续挑更深一层的审计方向</b>，
              判不通过就把目标退回，逼规划者往更深处审。这里是<b>每个目标</b>最多被拷打的轮数：
              <b>0=关闭</b>，默认 1，上限 5。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={0}
                max={5}
                className="w-32 font-mono text-sm"
                placeholder="1"
                value={interrogationRounds}
                disabled={!loaded || savingInterrogation}
                onChange={(e) => setInterrogationRounds(e.target.value)}
              />
              <Button onClick={saveInterrogation} disabled={!loaded || savingInterrogation}>
                保存
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {Number(interrogationRounds) === 0
                ? "当前：已关闭 · 目标盖章后不拷打"
                : `当前：每个目标最多 ${interrogationRounds || "?"} 轮拷打`}
              （次数用完后若仍未通过，会补一轮不计次数的复验；再不过则放行并标注「未经复审」。
              每轮一次完整 LLM 会话。任务详情页可按任务覆盖，对之后的目标盖章生效）
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              工作并发 · Work Agent 数
            </CardTitle>
            <CardDescription>
              每个任务并发运行的工作 agent 数量（默认 3）。数值越大并发探测越多、消耗也越高。修改后
              <b>对之后启动的任务生效</b>，正在运行的任务不受影响。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                保存
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              会话输入框发送键位
            </CardTitle>
            <CardDescription>
              对话页与任务详情的主 Agent 会话输入框共用此设置，选择后立即生效、无需保存。
              <br />
              该偏好<b>只存在本浏览器</b>，不随账号同步，换浏览器或清理站点数据后需重新设置。
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              发送方式
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
