"use client";

import * as React from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";

const EMPTY = {
  title: "",
  code: "",
  category: "",
  kind: "poc",
  severity: "",
  language: "",
  component: "",
  cve: "",
  tags: "",
  source: "manual",
  source_url: "",
  description: "",
  usage: "",
  content: "",
  filename: "",
  asset_target: "",
  engagement_name: "",
  verified: false,
  verified_note: "",
  polarity: "context",
};

const LANGUAGES = ["python", "bash", "go", "java", "http", "js", "php", "markdown"];
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const SOURCES = ["manual", "self", "web", "nuclei-template"];
const POLARITIES = [
  { v: "context", t: "判据/背景" },
  { v: "positive", t: "正面（可用）" },
  { v: "negative", t: "负面（已证否）" },
];

type Props = {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  categories: string[];
  kinds: string[];
  catLabel: (code?: string) => string;
  onCreated: () => void;
};

export function NewEntryDialog({ open, onOpenChange, categories, kinds, catLabel, onCreated }: Props) {
  const [f, setF] = React.useState({ ...EMPTY });
  const [saving, setSaving] = React.useState(false);

  const up = <K extends keyof typeof EMPTY>(k: K, v: (typeof EMPTY)[K]) => setF((p) => ({ ...p, [k]: v }));

  React.useEffect(() => {
    if (open) setF({ ...EMPTY });
  }, [open]);

  async function submit() {
    if (!f.title.trim()) return toast.error("标题必填");
    if (!f.category) return toast.error("归类必选（不能是 other）");
    if (f.verified && !f.verified_note.trim()) return toast.error("勾了「已验证」就必须写证据");
    setSaving(true);
    try {
      const r = await api.kbCreateEntry({ ...f, verified: f.verified });
      toast.success(`${r.created ? "已新增" : "已合并同 code 条目"}：${r.code}`);
      onCreated();
      onOpenChange(false);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>新建知识条目</DialogTitle>
        </DialogHeader>

        <div className="grid max-h-[70vh] gap-3 overflow-y-auto pr-1 sm:grid-cols-2">
          <div className="space-y-1.5 sm:col-span-2">
            <Label className="text-xs">标题 *</Label>
            <Input value={f.title} onChange={(e) => up("title", e.target.value)} placeholder="如：XX 平台 /api/order 未授权读取" />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">归类 *</Label>
            <NativeSelect size="sm" className="w-full" value={f.category} onChange={(e) => up("category", e.target.value)}>
              <NativeSelectOption value="">请选择</NativeSelectOption>
              {categories.filter((c) => c !== "other").map((c) => (
                <NativeSelectOption key={c} value={c}>{catLabel(c)}</NativeSelectOption>
              ))}
            </NativeSelect>
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">类型</Label>
            <NativeSelect size="sm" className="w-full" value={f.kind} onChange={(e) => up("kind", e.target.value)}>
              {kinds.map((k) => <NativeSelectOption key={k} value={k}>{k}</NativeSelectOption>)}
            </NativeSelect>
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">严重级</Label>
            <NativeSelect size="sm" className="w-full" value={f.severity} onChange={(e) => up("severity", e.target.value)}>
              <NativeSelectOption value="">未标</NativeSelectOption>
              {SEVERITIES.map((s) => <NativeSelectOption key={s} value={s}>{s}</NativeSelectOption>)}
            </NativeSelect>
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">语言（决定落盘文件名）</Label>
            <NativeSelect size="sm" className="w-full" value={f.language} onChange={(e) => up("language", e.target.value)}>
              <NativeSelectOption value="">不指定</NativeSelectOption>
              {LANGUAGES.map((l) => <NativeSelectOption key={l} value={l}>{l}</NativeSelectOption>)}
            </NativeSelect>
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">组件 / 产品</Label>
            <Input value={f.component} onChange={(e) => up("component", e.target.value)} placeholder="如 PHPWind 8.7" />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">CVE / CNVD</Label>
            <Input value={f.cve} onChange={(e) => up("cve", e.target.value)} placeholder="CVE-2026-XXXX" />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">标签（逗号分隔）</Label>
            <Input value={f.tags} onChange={(e) => up("tags", e.target.value)} placeholder="unauth,order,idor" />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">code（留空按标题生成）</Label>
            <Input value={f.code} onChange={(e) => up("code", e.target.value)} placeholder="同 code 会合并刷新" />
          </div>

          <div className="space-y-1.5 sm:col-span-2">
            <Label className="text-xs">说明（原理 / 前提）</Label>
            <Textarea rows={2} value={f.description} onChange={(e) => up("description", e.target.value)} />
          </div>

          <div className="space-y-1.5 sm:col-span-2">
            <Label className="text-xs">用法（复用者最需要的一段）</Label>
            <Textarea rows={2} value={f.usage} onChange={(e) => up("usage", e.target.value)} placeholder="命令 / 请求包 / 参数说明" />
          </div>

          <div className="space-y-1.5 sm:col-span-2">
            <Label className="text-xs">正文（脚本 / 原始请求 / Markdown）</Label>
            <Textarea rows={8} className="font-mono text-xs" value={f.content} onChange={(e) => up("content", e.target.value)} />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">落盘文件名（留空按语言）</Label>
            <Input value={f.filename} onChange={(e) => up("filename", e.target.value)} placeholder="poc.py" />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">资产目标</Label>
            <Input value={f.asset_target} onChange={(e) => up("asset_target", e.target.value)} placeholder="example.com / 1.2.3.4" />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">靶标名称</Label>
            <Input value={f.engagement_name} onChange={(e) => up("engagement_name", e.target.value)} />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">来源</Label>
            <NativeSelect size="sm" className="w-full" value={f.source} onChange={(e) => up("source", e.target.value)}>
              {SOURCES.map((s) => <NativeSelectOption key={s} value={s}>{s}</NativeSelectOption>)}
            </NativeSelect>
          </div>

          <div className="space-y-1.5 sm:col-span-2">
            <Label className="text-xs">来源链接</Label>
            <Input value={f.source_url} onChange={(e) => up("source_url", e.target.value)} placeholder="https://..." />
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs">分档</Label>
            <NativeSelect size="sm" className="w-full" value={f.polarity} onChange={(e) => up("polarity", e.target.value)}>
              {POLARITIES.map((p) => <NativeSelectOption key={p.v} value={p.v}>{p.t}</NativeSelectOption>)}
            </NativeSelect>
          </div>

          <div className="flex items-center gap-2 pt-5">
            <Checkbox id="kb-verified" checked={f.verified} onCheckedChange={(v) => up("verified", v === true)} />
            <Label htmlFor="kb-verified" className="text-xs">已实测验证</Label>
          </div>

          <div className="space-y-1.5 sm:col-span-2">
            <Label className="text-xs">验证证据（勾了已验证必填）</Label>
            <Textarea rows={2} value={f.verified_note} onChange={(e) => up("verified_note", e.target.value)} placeholder="哪台目标、什么回显 / 结果" />
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>取消</Button>
          <Button size="sm" onClick={submit} disabled={saving}>{saving ? "保存中…" : "保存"}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
