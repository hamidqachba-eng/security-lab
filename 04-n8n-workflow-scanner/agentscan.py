#!/usr/bin/env python3
"""Launch Gate for n8n AI agents: static checks plus a client-ready HTML report.

Reads exported workflow JSON only. It never contacts n8n, runs a workflow, or
sends a prompt. It extends n8nscan.py (secrets, webhooks, TLS) with rules that
follow the connections around each AI Agent node:

  AGT-001  Agent reachable by outsiders can act with no human approval
  AGT-002  Agent holds a shell tool (Execute Command / SSH)
  AGT-003  The model chooses the web address or writes the SQL
  AGT-004  All conversations share one memory key
  AGT-005  MCP server connected with every tool enabled
  AGT-006  Agent reachable by outsiders has no system message
  AGT-007  Agent reachable by outsiders starts a sub-workflow this file does not show
  AGT-008  Text an AI model writes from outside input is sent onward with no person reading it first

Exit codes: 0 ready, 1 hold, 2 bad input, 3 ready with conditions or nothing to judge.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from n8nscan import Finding, scan_workflow

LC = "@n8n/n8n-nodes-langchain."
# Triggers whose content is written by people outside the company.
OUTSIDE_TRIGGERS = {
    "webhook", "formTrigger", "whatsAppTrigger", "telegramTrigger", "gmailTrigger",
    "emailReadImap", "twilioTrigger", "facebookTrigger",
}
HARMLESS_TOOLS = {"toolCalculator", "toolThink", "toolWikipedia", "toolWolframAlpha", "toolSearXng", "toolVectorStore"}
# Exports leave out default values. These tools read when no operation is shown
# (defaults taken from n8n-nodes-base 3.7.5).
READS_BY_DEFAULT = {"baserowTool", "airtableTool", "googleSheetsTool", "mongoDbTool", "redisTool", "nocoDbTool"}
SHELL_TOOLS = {"executeCommandTool", "sshTool"}
# AI steps that are not an agent: they write text, and the next node can send it.
# Classifiers only pick a route, so they are left out.
LLM_STEPS = {"anthropic", "openAi", "googleGemini", "ollama", "chainLlm", "chainSummarization", "chainRetrievalQa"}
LLM_HOSTS = ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "openrouter.ai", "api.mistral.ai")
# Nodes that send an email. Chat replies are left out: a person chatting with a bot mostly steers their own conversation,
# while an email can go to a recipient the business never chose, in the business's name.
SEND_NODES = {"gmail", "emailSend", "microsoftOutlook", "sendGrid", "mailgun", "mailjet", "sendInBlue", "brevo"}
READ_OPERATION = re.compile(r"^(get|search|read|list|select|find|availability|lookup)", re.IGNORECASE)
# True when an expression or placeholder decides the host, not just the path.
MODEL_PICKS_HOST = re.compile(r"^=?\s*(https?://)?[^/]*(\$fromAI\s*\(|(?<!\{)\{(?!\{)\w+\})", re.IGNORECASE)

Problem = tuple[str, str, str, str]  # rule, severity, node name, message


def short(node: dict) -> str:
    """'n8n-nodes-base.gmailTool' -> 'gmailTool'."""
    return str(node.get("type", "")).rsplit(".", 1)[-1]


def params(node: dict) -> dict:
    value = node.get("parameters")
    return value if isinstance(value, dict) else {}


def is_agent(node: dict) -> bool:
    return str(node.get("type", "")) in {LC + "agent", LC + "agentTool"}


def is_llm_step(node: dict) -> bool:
    """A step that asks a model for text without being an agent: a model node, or a plain call to a model API."""
    if str(node.get("type", "")).startswith(LC):
        return short(node) in LLM_STEPS
    return short(node) == "httpRequest" and any(host in str(params(node).get("url", "")) for host in LLM_HOSTS)


def is_send_step(node: dict) -> bool:
    """Delivers a message with no person approving it (n8n's own 'Send and Wait' operation is an approval)."""
    kind, p = short(node), params(node)
    operation, resource = str(p.get("operation", "")), str(p.get("resource", ""))
    if kind not in SEND_NODES or operation == "sendAndWait":
        return False
    if kind in {"gmail", "microsoftOutlook"}:  # exports omit defaults: message + send is what an empty node does
        return resource in {"", "message"} and operation in {"", "send", "reply"}
    return not READ_OPERATION.match(operation)


def is_outside_trigger(node: dict) -> bool:
    if short(node) == "chatTrigger":
        return params(node).get("public") is True
    return short(node) in OUTSIDE_TRIGGERS


class Graph:
    """Enabled nodes plus their connections. n8n connects nodes by name."""

    def __init__(self, workflow: dict):
        nodes = workflow.get("nodes") or []
        self.nodes = {str(n["name"]): n for n in nodes if isinstance(n, dict) and n.get("name") and not n.get("disabled")}
        self.edges: list[tuple[str, str, str]] = []  # (source, kind, target)
        for source, kinds in (workflow.get("connections") or {}).items():
            for kind, outputs in (kinds or {}).items():
                for output in outputs or []:
                    for link in output or []:  # an unused output is null
                        target = link.get("node")
                        if source in self.nodes and target in self.nodes:
                            self.edges.append((source, kind, target))

    def attached(self, name: str, kind: str) -> list[dict]:
        """Sub-nodes plugged into `name`, e.g. its tools or its memory."""
        return [self.nodes[s] for s, k, t in self.edges if t == name and k == kind]

    def exposed_agents(self) -> set[str]:
        """Agents that outsiders' content can reach, sub-agents included."""
        seen: set[str] = set()
        queue = [name for name, node in self.nodes.items() if is_outside_trigger(node)]
        while queue:
            name = queue.pop()
            if name in seen:
                continue
            seen.add(name)
            queue += [t for s, k, t in self.edges if s == name and k == "main"]
            if is_agent(self.nodes[name]):
                queue += [n["name"] for n, _ in self.tools(name) if is_agent(n)]
        return {name for name in seen if is_agent(self.nodes[name])}

    def downstream(self, starts: set[str]) -> set[str]:
        """The nodes reached by following the normal data flow, starting points included."""
        seen: set[str] = set()
        queue = list(starts)
        while queue:
            name = queue.pop()
            if name not in seen:
                seen.add(name)
                queue += [t for s, k, t in self.edges if s == name and k == "main"]
        return seen

    def tools(self, agent: str) -> list[tuple[dict, bool]]:
        """(tool, needs_human_approval) for every tool the agent can call."""
        found = []
        for tool in self.attached(agent, "ai_tool"):
            if short(tool).endswith("HitlTool"):  # n8n's own naming rule for approval steps
                found += [(gated, True) for gated in self.attached(tool["name"], "ai_tool")]
            else:
                found.append((tool, False))
        return found


def can_act(tool: dict) -> bool:
    """Can this tool change or send something? Unknown tools count as yes."""
    kind, p = short(tool), params(tool)
    if kind in HARMLESS_TOOLS or is_agent(tool):  # sub-agents are judged on their own tools
        return False
    if kind.startswith("vectorStore"):  # a knowledge base used as a tool only searches
        return p.get("mode") == "insert"
    if kind in READS_BY_DEFAULT and "operation" not in p and "resource" not in p:
        return False
    if kind in {"httpRequestTool", "toolHttpRequest"}:
        return str(p.get("method", "GET")).upper() != "GET"
    return not READ_OPERATION.match(str(p.get("operation", "")))


def llm_to_send_problems(graph: Graph) -> list[Problem]:
    """Outside input reaches a model step, and a send step later in the flow delivers what the model wrote."""
    reached = graph.downstream({name for name, node in graph.nodes.items() if is_outside_trigger(node)})
    writer: dict[str, str] = {}  # send node -> the first model step that feeds it
    for name in sorted(reached):
        if is_llm_step(graph.nodes[name]):
            for target in sorted(graph.downstream({name}) - {name}):
                if is_send_step(graph.nodes[target]):
                    writer.setdefault(target, name)
    return [("AGT-008", "medium", send, f"Text written by '{llm}' from outside input is sent by '{send}' with no approval.")
            for send, llm in writer.items()]


def agent_problems(workflow: dict) -> tuple[list[Problem], int]:
    """Return (problems, number of agents looked at)."""
    graph = Graph(workflow)
    agents = [name for name, node in graph.nodes.items() if is_agent(node)]
    exposed = graph.exposed_agents()
    out: list[Problem] = []

    for agent in agents:
        outside = agent in exposed
        for tool, approved in graph.tools(agent):
            name, kind, p = tool["name"], short(tool), params(tool)
            if kind in SHELL_TOOLS:
                out.append(("AGT-002", "medium" if approved else "high", name, f"Agent '{agent}' can run commands on a server."))
            elif kind == "mcpClientTool":
                if p.get("include", "all") == "all" and not approved:  # n8n's default is 'all'
                    out.append(("AGT-005", "medium", name, f"Agent '{agent}' gets every tool this MCP server offers, now and later."))
            elif kind == "toolWorkflow":
                if outside and not approved:  # its content is in another file, so ask instead of accusing
                    out.append(("AGT-007", "medium", name, f"Agent '{agent}' can start a sub-workflow that is not in this file."))
            elif outside and not approved and can_act(tool):
                out.append(("AGT-001", "high", name, f"Agent '{agent}' reads outside messages and can use this tool with no approval."))

            url, query = str(p.get("url", "")), str(p.get("query", ""))
            if MODEL_PICKS_HOST.match(url):
                out.append(("AGT-003", "high", name, f"Agent '{agent}' decides which web address is called."))
            if "$fromAI" in query and p.get("operation") == "executeQuery":
                out.append(("AGT-003", "high", name, f"Agent '{agent}' writes part of the SQL text itself."))

        for memory in graph.attached(agent, "ai_memory"):
            p = params(memory)
            key = str(p.get("sessionKey", ""))
            if outside and p.get("sessionIdType") == "customKey" and key and "{{" not in key:
                out.append(("AGT-004", "high", memory["name"], f"Agent '{agent}' uses the same memory key for everyone."))

        options = params(graph.nodes[agent]).get("options")
        if outside and not (isinstance(options, dict) and str(options.get("systemMessage", "")).strip()):
            out.append(("AGT-006", "low", agent, "No system message limits what the agent should do."))
    return out + llm_to_send_problems(graph), len(agents)


def scan(workflow: dict, file: str) -> tuple[list[Finding], int]:
    name = str(workflow.get("name", "(unnamed)"))
    problems, agents = agent_problems(workflow)
    findings = [Finding(rule, severity, file, name, node, "connections", text) for rule, severity, node, text in problems]
    findings += scan_workflow(workflow, file)
    order = ["high", "medium", "low", "info"]
    findings.sort(key=lambda f: (order.index(f.severity), f.rule, f.node))
    return findings, agents


def decide(findings: list[Finding], agents: int) -> str:
    severities = {f.severity for f in findings}
    if "high" in severities:
        return "hold"
    if not agents and not any(f.rule.startswith("AGT-") for f in findings):
        return "no_agent"  # never call a workflow with no AI step "ready"
    return "conditions" if "medium" in severities else "ready"


# ---------------------------------------------------------------- report

# rule -> language -> (what it means for the business, what to do)
ADVICE = {
    "AGT-001": {
        "en": ("A stranger's message could push the agent into sending, booking or changing something nobody approved.",
               "Add a Human review step in front of this tool, or replace it with a fixed step outside the agent."),
        "ar": ("قد تدفع رسالة من شخص غريب الوكيلَ إلى إرسال أو حجز أو تعديل شيء لم يوافق عليه أحد.",
               "أضف خطوة Human review قبل هذه الأداة، أو استبدلها بخطوة ثابتة خارج الوكيل.")},
    "AGT-002": {
        "en": ("A mistake or a manipulated message could damage the server and everything on it.",
               "Remove the shell tool. Give the agent one narrow sub-workflow that does only the needed job."),
        "ar": ("خطأ واحد أو رسالة مخادعة قد تضر الخادم وكل ما عليه.",
               "احذف أداة الأوامر، وأعطِ الوكيل مساراً فرعياً ضيقاً يؤدي المهمة المطلوبة فقط.")},
    "AGT-003": {
        "en": ("Data could be sent to the wrong place, or the database could return or change more than intended.",
               "Fix the address or the SQL text, and let the model fill in only checked values (query parameters)."),
        "ar": ("قد تُرسل البيانات إلى مكان خاطئ، أو تكشف قاعدة البيانات أو تغيّر أكثر من المقصود.",
               "ثبّت العنوان أو نص SQL، ودع النموذج يملأ قيماً محددة ومفحوصة فقط (query parameters).")},
    "AGT-004": {
        "en": ("One customer can be shown details from another customer's conversation.",
               "Set the memory key to something unique per customer, such as the sender's phone number."),
        "ar": ("قد يرى عميل تفاصيل من محادثة عميل آخر.",
               "اجعل مفتاح الذاكرة فريداً لكل عميل، مثل رقم هاتف المرسل.")},
    "AGT-005": {
        "en": ("The agent gains any new ability the server adds later, without anyone reviewing it.",
               "Set 'Tools to Include' to Selected and tick only the tools the agent needs."),
        "ar": ("يكتسب الوكيل أي قدرة جديدة يضيفها الخادم لاحقاً دون أن يراجعها أحد.",
               "اضبط Tools to Include على Selected واختر الأدوات اللازمة فقط.")},
    "AGT-006": {
        "en": ("The agent has no written limits, so off-topic or risky answers are more likely.",
               "Add a system message with its job, its limits and when to hand over to a person."),
        "ar": ("لا توجد حدود مكتوبة للوكيل، فتزيد احتمالات الردود الخارجة عن الموضوع أو الخطرة.",
               "أضف رسالة نظام تحدد مهمته وحدوده ومتى يحوّل المحادثة إلى شخص.")},
    "AGT-007": {
        "en": ("The agent can trigger work we could not see, so its effect is unknown.",
               "Send us that sub-workflow to check, or add a Human review step in front of it."),
        "ar": ("يستطيع الوكيل تشغيل مسار لم نره، فأثره غير معروف.",
               "أرسل لنا هذا المسار الفرعي لفحصه، أو أضف خطوة Human review قبله.")},
    "AGT-008": {
        "en": ("Someone outside can steer what the model writes, and it goes out as if the business wrote it.",
               "Put a human approval step (Send and Wait) before sending,"
               " or send a fixed template and let the model fill only checked fields."),
        "ar": ("يستطيع شخص من الخارج توجيه ما يكتبه النموذج، ويخرج الرد كأن الشركة كتبته.",
               "ضع خطوة موافقة بشرية (Send and Wait) قبل الإرسال، أو أرسل قالباً ثابتاً ودع النموذج يملأ حقولاً مفحوصة فقط.")},
    "N8N-001": {
        "en": ("Anyone who learns the address can start this automation.", "Turn on authentication for the webhook."),
        "ar": ("يستطيع أي شخص يعرف العنوان تشغيل هذه الأتمتة.", "فعّل المصادقة على الـ webhook.")},
    "N8N-002": {
        "en": ("Anyone who sees this workflow can use the account behind the key.", "Replace the key, then store it as an n8n credential."),
        "ar": ("من يرى هذا المسار يستطيع استخدام الحساب المرتبط بالمفتاح.", "استبدل المفتاح، ثم خزّنه في n8n credentials.")},
    "N8N-003": {
        "en": ("Custom code runs with more power than it needs.", "Rewrite the code step without shell commands or eval."),
        "ar": ("يعمل الكود المخصص بصلاحيات أكبر من حاجته.", "أعد كتابة خطوة الكود دون أوامر نظام أو eval.")},
    "N8N-004": {
        "en": ("This automation runs commands directly on the server.", "Replace it with a dedicated node or a fixed script."),
        "ar": ("تشغّل هذه الأتمتة أوامر مباشرة على الخادم.", "استبدلها بعقدة مخصصة أو سكربت ثابت.")},
    "N8N-005": {
        "en": ("Data may be read or altered on its way.", "Use https and keep certificate checks on."),
        "ar": ("قد تُقرأ البيانات أو تُعدّل أثناء انتقالها.", "استخدم https وأبقِ فحص الشهادات مفعّلاً.")},
    "N8N-006": {
        "en": ("A real key is saved in the test data and travels with every export.", "Unpin the data and replace the key."),
        "ar": ("يوجد مفتاح حقيقي داخل بيانات الاختبار وينتقل مع كل تصدير.", "أزل تثبيت البيانات واستبدل المفتاح.")},
    "N8N-007": {
        "en": ("If it breaks, nobody is told.", "Set an error workflow that alerts someone."),
        "ar": ("إذا تعطلت الأتمتة فلن يعلم أحد.", "حدد error workflow ينبّه شخصاً مسؤولاً.")},
}

TEXT = {
    "en": {
        "dir": "ltr", "title": "AI Agent Launch Gate", "for": "Workflow", "date": "Date", "by": "Prepared by", "agents": "Agents checked",
        "hold": "Hold the launch", "conditions": "Ready with conditions", "ready": "Ready", "no_agent": "No AI agent found",
        "hold_why": "At least one serious problem should be fixed first.",
        "conditions_why": "No serious problem found. Agree on the points below before launch.",
        "ready_why": "No serious or medium problem found by the checks listed here.",
        "no_agent_why": "This file has no AI Agent node, so agent safety could not be judged.",
        "high": "Serious", "medium": "Medium", "low": "Minor", "info": "Note",
        "where": "Where", "means": "What it means", "fix": "What to do",
        "findings": "What we found", "none": "Nothing to report.",
        "recheck": "Re-check", "fixed": "Fixed", "open": "Still open", "new": "New",
        "limits": "What we did not check",
        "limit_items": ["How the agent behaves in live conversation: no messages were sent to it",
                        "What happens inside sub-workflows, MCP servers and other connected services",
                        "Account permissions behind each credential, and the n8n server itself",
                        "Agents built in other tools, and AI steps this tool does not recognise"],
        "closing": "This is a review of the exported design. It is not a penetration test or a guarantee.",
    },
    "ar": {
        "dir": "rtl", "title": "بوابة إطلاق وكيل الذكاء الاصطناعي", "for": "المسار", "date": "التاريخ",
        "by": "إعداد", "agents": "عدد الوكلاء",
        "hold": "أوقف الإطلاق", "conditions": "جاهز بشروط", "ready": "جاهز", "no_agent": "لا يوجد وكيل",
        "hold_why": "توجد مشكلة خطيرة واحدة على الأقل يجب إصلاحها أولاً.",
        "conditions_why": "لا توجد مشكلة خطيرة. اتفقوا على النقاط أدناه قبل الإطلاق.",
        "ready_why": "لم تجد الفحوص المذكورة هنا مشكلة خطيرة أو متوسطة.",
        "no_agent_why": "لا يحتوي الملف على عقدة AI Agent، فلا يمكن الحكم على أمان الوكيل.",
        "high": "خطير", "medium": "متوسط", "low": "بسيط", "info": "ملاحظة", "where": "المكان", "means": "ماذا يعني", "fix": "ما العمل",
        "findings": "ما وجدناه", "none": "لا يوجد ما يُذكر.",
        "recheck": "إعادة الفحص", "fixed": "أُصلح", "open": "ما زال مفتوحاً", "new": "جديد",
        "limits": "ما لم نفحصه",
        "limit_items": ["سلوك الوكيل في محادثة حية: لم نرسل إليه أي رسالة",
                        "ما يحدث داخل المسارات الفرعية وخوادم MCP والخدمات المتصلة",
                        "صلاحيات الحسابات خلف كل credential، وخادم n8n نفسه",
                        "الوكلاء المبنيون في أدوات أخرى، وخطوات الذكاء الاصطناعي التي لا تتعرف عليها هذه الأداة"],
        "closing": "هذه مراجعة للتصميم المُصدَّر، وليست اختبار اختراق ولا ضماناً.",
    },
}

CSS = """
body{font:16px/1.6 system-ui,'Segoe UI',Tahoma,sans-serif;color:#1c2430;background:#fff;max-width:760px;margin:0 auto;padding:28px 18px}
h1{font-size:26px;line-height:1.25;margin:0 0 6px}h2{font-size:19px;margin:32px 0 8px}p{margin:4px 0}.meta{color:#566173;font-size:14px}
.verdict{margin:22px 0;padding:18px 20px;border-radius:8px;color:#fff}.verdict b{font-size:24px;display:block}
.hold{background:#a3271f}.conditions{background:#8a5a00}.ready{background:#1d6b43}.no_agent{background:#4a5568}
.item{border-top:1px solid #d5dae1;padding:14px 0;break-inside:avoid}.tag{font-size:13px;font-weight:700}
.high{color:#a3271f}.medium{color:#8a5a00}.low,.info{color:#566173}
bdi{font-weight:600;overflow-wrap:anywhere}li{margin:4px 0}
"""


def identity(finding: Finding) -> tuple[str, str]:
    return finding.rule, finding.node


def render(findings: list[Finding], agents: int, name: str, lang: str, brand: str, before: set[tuple[str, str]] | None) -> str:
    t, e = TEXT[lang], html.escape  # every value from the workflow is untrusted text
    verdict = decide(findings, agents)
    body = [f"<h1>{t['title']}</h1>",
            f"<p class=meta>{t['for']}: <bdi>{e(name)}</bdi>"
            + (f" · {t['agents']}: {agents}" if agents else "")
            + f" · {t['date']}: {datetime.now(UTC):%Y-%m-%d}"
            + (f" · {t['by']}: <bdi>{e(brand)}</bdi>" if brand else "") + "</p>",
            f"<div class='verdict {verdict}'><b>{t[verdict]}</b>{t[verdict + '_why']}</div>"]
    if before is not None:
        now = {identity(f) for f in findings}
        body.append(f"<h2>{t['recheck']}</h2><ul>")
        for label, group in (("fixed", before - now), ("open", before & now), ("new", now - before)):
            names = ", ".join(f"<bdi>{e(node)}</bdi> ({rule})" for rule, node in sorted(group))
            body.append(f"<li><b>{t[label]}: {len(group)}</b>{' – ' + names if names else ''}</li>")
        body.append("</ul>")
    body.append(f"<h2>{t['findings']}</h2>")
    if not findings:
        body.append(f"<p>{t['none']}</p>")
    for f in findings:
        means, fix = ADVICE[f.rule][lang]
        body.append(f"<div class=item><p class='tag {f.severity}'>{t[f.severity]} · {f.rule}</p>"
                    f"<p><b>{t['means']}:</b> {means}</p>"
                    f"<p><b>{t['where']}:</b> <bdi>{e(f.node)}</bdi></p><p><b>{t['fix']}:</b> {fix}</p></div>")
    limits = "".join(f"<li>{item}</li>" for item in t["limit_items"])
    body.append(f"<h2>{t['limits']}</h2><ul>{limits}</ul><p class=meta>{t['closing']}</p>")
    return (f"<!DOCTYPE html><html lang={lang} dir={t['dir']}><head><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>{t['title']}</title><style>{CSS}</style></head><body>{''.join(body)}</body></html>\n")


def load_workflows(path: Path) -> list[tuple[str, dict]]:
    """(label, workflow) from one export, a backup holding many, or a folder of exports."""
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    found: list[tuple[str, dict]] = []
    for file in files:
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            if not path.is_dir():
                raise
            print(f"skipped {file}: {exc}", file=sys.stderr)
            continue
        if isinstance(data, dict) and isinstance(data.get("data"), list):  # a page returned by the n8n REST API
            data = data["data"]
        items = data if isinstance(data, list) else [data]
        found += [(file.name, w) for w in items if isinstance(w, dict) and isinstance(w.get("nodes"), list)]
    if not found:
        raise ValueError("no n8n workflow found")
    return found


def load_workflow(path: Path) -> dict:
    items = load_workflows(path)
    if len(items) != 1:
        raise ValueError("expected one workflow")
    return items[0][1]


def run_batch(workflows: list[tuple[str, dict]], args: argparse.Namespace) -> int:
    """One line per workflow that has an AI agent. A broken workflow is listed, never skipped silently."""
    rows = []
    if args.html:
        args.html.mkdir(parents=True, exist_ok=True)
    for index, (label, workflow) in enumerate(workflows):
        name = str(workflow.get("name") or label)
        try:
            findings, agents = scan(workflow, label)
        except (AttributeError, TypeError, ValueError):
            rows.append(("error", 0, 0, name))
            continue
        verdict = decide(findings, agents)
        rows.append((verdict, agents, sum(f.severity == "high" for f in findings), name))
        if args.html and verdict != "no_agent":
            slug = re.sub(r"[^\w-]+", "-", name).strip("-")[:60]
            report = render(findings, agents, name, args.lang, args.brand, None)
            (args.html / f"{index:02d}-{slug}.html").write_text(report, encoding="utf-8")
    rank = {"hold": 0, "error": 1, "conditions": 2, "ready": 3, "no_agent": 4}
    rows.sort(key=lambda row: (rank[row[0]], row[3]))
    for verdict, agents, high, name in rows:
        if verdict != "no_agent":
            print(f"{verdict.upper():<10} agents={agents} high={high}  {name}")
    counts = {v: sum(1 for row in rows if row[0] == v) for v in rank}
    print(f"\n{len(rows)} workflows: " + ", ".join(f"{n} {v}" for v, n in counts.items()))
    return 1 if counts["hold"] else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check exported n8n AI agents before launch.")
    ap.add_argument("workflow", type=Path, help="one export, a backup file with many workflows, or a folder")
    ap.add_argument("--before", type=Path, help="the earlier export, to show what was fixed (single workflow only)")
    ap.add_argument("--html", type=Path, help="write the client report here (a folder when checking many)")
    ap.add_argument("--lang", choices=sorted(TEXT), default="en")
    ap.add_argument("--brand", default="", help="agency name shown on the report")
    ap.add_argument("--json", action="store_true", help="print findings as JSON (single workflow only)")
    args = ap.parse_args(argv)
    try:
        workflows = load_workflows(args.workflow)
        if len(workflows) > 1:
            return run_batch(workflows, args)
        workflow = workflows[0][1]
        findings, agents = scan(workflow, str(args.workflow))
        before = {identity(f) for f in scan(load_workflow(args.before), "")[0]} if args.before else None
        if args.html:
            args.html.write_text(render(findings, agents, str(workflow.get("name", "")), args.lang, args.brand, before), encoding="utf-8")
    except (OSError, ValueError, AttributeError, TypeError) as exc:  # malformed exports must never look like a pass
        print(f"error: cannot check this file: {exc}", file=sys.stderr)
        return 2

    verdict = decide(findings, agents)
    if args.json:
        print(json.dumps({"verdict": verdict, "agents": agents, "findings": [asdict(f) for f in findings]}, indent=2, ensure_ascii=False))
    else:
        for f in findings:
            print(f"[{f.severity.upper():<6}] {f.rule} {f.node}: {f.message}")
        print(f"\nAgents: {agents}  Verdict: {TEXT['en'][verdict]}")
    return {"ready": 0, "hold": 1}.get(verdict, 3)


if __name__ == "__main__":
    sys.exit(main())
