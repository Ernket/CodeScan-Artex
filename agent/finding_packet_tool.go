package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// =====================================================================
// 复测报文：内联 vs 单独提交
//
// report_finding 的 retest_packets 里塞的是完整 HTTP 请求/响应正文，多接口时很容易把
// 单次工具参数推到几十 KB —— 正是第 2 轮见过的"参数被截断 → 入参不是完整 JSON"形态，
// 而且一旦截断，模型丢掉的是【整个漏洞上报】，不只是报文。
//
// 这里的做法：主结论继续用 report_finding（报文可选、且内联有体量上限），大体量报文
// 用 attach_retest_packet 逐份补交。两份数据落在同一张表、走同一套校验，页面无需区分。
// =====================================================================

// maxInlinePacketBytes 是 report_finding 内联单份报文的体量上限（raw_request + raw_response）。
// 超过的报文不保存，改为提示"用 attach_retest_packet 单独提交"。8 KiB 足够覆盖绝大多数
// 真实请求，又不会让一次调用变得过大。
const maxInlinePacketBytes = 8 << 10

// maxInlinePacketsTotalBytes 是【一次上报里所有内联报文】的总量上限。只卡单份是不够的：
// 10 份各 7 KiB 的报文仍然能把一次工具参数推到 70 KB，正是"参数被截断 → 整次上报丢失"
// 的成因。总量到位后，剩下的报文一律改走 attach_retest_packet 逐份补交。
const maxInlinePacketsTotalBytes = 32 << 10

const maxAttachedPacketBytes = 64 << 10

// maxEvidenceChars 是 report_finding.evidence 的体量提示（见 agent/tools.go 的 strMax）：
// 证据要求是"源码位置 + 那一行代码"，正常几十到几百字；声明上限只是不让模型把整份文件
// 贴进来，把一次调用推到截断区。它是 schema 提示，不是校验闸门。
const maxEvidenceChars = 4000

// packetSize counts the packet fields stored with the attachment.
func packetSize(p retestPacketArg) int {
	size := len(p.AssetID) + len(p.RawRequest) + len(p.RawResponse)
	for _, ref := range p.GroundedRefs {
		size += len(ref)
	}
	for _, assumption := range p.Assumptions {
		size += len(assumption)
	}
	return size
}

type skippedPacket struct {
	note      string
	oversized bool
	size      int
}

func capInlinePackets(pkts []retestPacketArg) (kept []retestPacketArg, skipped []skippedPacket) {
	total := 0
	for i, p := range pkts {
		if strings.TrimSpace(p.RawRequest) == "" {
			skipped = append(skipped, skippedPacket{note: fmt.Sprintf("第 %d 份缺少请求内容", i+1)})
			continue
		}
		size := packetSize(p)
		if size > maxInlinePacketBytes {
			skipped = append(skipped, skippedPacket{oversized: true, size: size, note: fmt.Sprintf("第 %d 份（%.1f KiB，超过单份上限 %d KiB）",
				i+1, float64(size)/(1<<10), maxInlinePacketBytes>>10)})
			continue
		}
		if total+size > maxInlinePacketsTotalBytes {
			skipped = append(skipped, skippedPacket{oversized: true, size: size, note: fmt.Sprintf("第 %d 份（%.1f KiB，本次合计已超 %d KiB 上限）",
				i+1, float64(size)/(1<<10), maxInlinePacketsTotalBytes>>10)})
			continue
		}
		total += size
		kept = append(kept, p)
	}
	return kept, skipped
}

func packetSkipNote(ctx context.Context, skipped []skippedPacket) (status, note string) {
	status = "oversized"
	var canAttach bool
	notes := make([]string, 0, len(skipped))
	for _, p := range skipped {
		notes = append(notes, p.note)
		if !p.oversized {
			status = "invalid"
		}
		canAttach = canAttach || p.oversized && p.size <= maxAttachedPacketBytes
	}
	note = "漏洞已登记。以下报文未保存：" + strings.Join(notes, "、") + "。"
	if run := toolDispatchFrom(ctx); canAttach && run != nil && run.guard != nil && run.guard.writable["attach_retest_packet"] {
		note += fmt.Sprintf("可用 attach_retest_packet 补交未超 %d KiB 的报文。", maxAttachedPacketBytes>>10)
	} else {
		note += "如需补齐，请在漏洞详情页修订相应报文。"
	}
	return status, note
}

// attachRetestPacket exposes "save one retest packet for an existing finding" as its
// own tool, so a large packet never rides along with the finding report.
func (t *ToolSet) attachRetestPacket() actool.CoreTool {
	return writeTool("attach_retest_packet",
		"把【一份】依据源码推演的复测报文挂到已经登记过的漏洞上。用途：报文含完整 HTTP 请求/响应正文、塞进 report_finding 会让单次参数过大时，先报主结论（不带报文），再用本工具逐份补交。\n"+
			"约束与 report_finding 内的报文一致：一份报文只对应它声明的那个接口；取值必须有源码依据（grounded_refs 写 文件:行号）；凭证一律写占位符；这是**非证据**的复测用例，不是抓包证据。\n"+
			"只接受本任务登记的漏洞（finding_id 用 report_finding 返回的独立漏洞记录 ID，不是探索节点 ID）。重复提交同一接口会覆盖该接口那一份并递增 revision。",
		obj(map[string]any{
			"finding_id":   idp("要挂报文的漏洞记录 ID（report_finding 返回的 finding_id，不是 node id）"),
			"asset_id":     idp("这份报文对应哪个接口资产：必须是该漏洞锚定的接口之一（list_assets 返回的接口资产 id）"),
			"raw_request":  str("依据源码推演、可直接粘贴复测的完整 HTTP/1.1 请求报文：起始行 + Host 等头部 + 空行 + 正文。路径与参数必须与 asset_id 指向的那个接口一致，字段取值必须有源码依据，凭证一律写 <占位符>。"),
			"raw_response": str("可选：同一请求的预期响应报文（同为推演产物，仅作参考）"),
			"grounded_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "每条报文取值的源码依据，格式 文件:行号（例如 src/main/java/com/x/UserController.java:88）"},
			"assumptions": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "无法从源码确定、按假设填写的值（例如会话凭证、运行时生成的 ID）"},
		}, "finding_id", "asset_id", "raw_request"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID   json.RawMessage `json:"finding_id"`
				AssetID     json.RawMessage `json:"asset_id"`
				RawRequest  string          `json:"raw_request"`
				RawResponse string          `json:"raw_response"`
				Grounded    []string        `json:"grounded_refs"`
				Assumptions []string        `json:"assumptions"`
			}
			if res, ok := decodeToolArgs("attach_retest_packet", in, &a); !ok {
				return res, nil
			}
			findingID := pid(a.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id 必填：用 report_finding 返回的独立漏洞记录 ID"), nil
			}
			if strings.TrimSpace(a.RawRequest) == "" {
				return actool.Errorf("raw_request 不能为空"), nil
			}
			pkt := retestPacketArg{
				AssetID:      a.AssetID,
				RawRequest:   a.RawRequest,
				RawResponse:  a.RawResponse,
				GroundedRefs: a.Grounded,
				Assumptions:  a.Assumptions,
			}
			if packetSize(pkt) > maxAttachedPacketBytes {
				return actool.Errorf(fmt.Sprintf("报文超过单份补交上限 %d KiB，请缩短内容后提交。", maxAttachedPacketBytes>>10)), nil
			}
			if t.ts == nil {
				return actool.Errorf("attach_retest_packet 需要任务上下文；平台对话无法写报文"), nil
			}
			assetIDs, owned, err := t.ts.FindingAssetIDsOwned(findingID)
			if err != nil {
				return actool.Errorf("读取漏洞失败：" + err.Error()), nil
			}
			if !owned {
				return actool.Errorf(fmt.Sprintf("finding_id=%d 不是本任务登记的漏洞；报文只能挂在本任务已上报的漏洞上", findingID)), nil
			}
			status, note := t.saveRetestPackets(ctx, findingID, assetIDs, []retestPacketArg{pkt})
			switch status {
			case "error":
				return actool.Errorf(note), nil
			case "":
				return actool.Errorf("报文未保存：raw_request 为空"), nil
			default:
				return actool.Text(note), nil
			}
		})
}
