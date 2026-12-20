#!/usr/bin/env python3
# Hook Surface Intelligence: read-only static auditing for agent/plugin repositories.
import argparse, hashlib, json, os, re, subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.2.0"
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
MANIFESTS = {"hooks.json", "plugin.json", "mcp.json", ".mcp.json", "claude_desktop_config.json"}
EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".go", ".rs", ".json", ".yaml", ".yml", ".toml", ".md"}
RULES = [
 ("process_execution","high",r"\b(subprocess\.(run|Popen|call|check_output)|os\.system|child_process\.(exec|spawn)|execSync|spawnSync|shell=True)\b","Process or shell execution","Constrain executable paths and arguments; avoid shell interpolation."),
 ("network_access","medium",r"\b(requests\.(get|post|put|delete)|httpx\.|urllib\.request|fetch\(|axios\.|curl\b|wget\b|https?://)","Outbound network/API access","Allowlist destinations and validate TLS, redirects and response content."),
 ("credential_access","critical",r"(ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|\.ssh/|\.aws/credentials|keychain|credential[s]?)","Credential or secret access indicator","Use least-privilege scoped secrets; avoid reading ambient credentials."),
 ("filesystem_write","medium",r"\b(open\([^,\n]+,\s*['\"](?:w|a|x)|write_text\(|write_bytes\(|unlink\(|remove\(|rmtree\(|mkdir\()","Filesystem mutation","Constrain writes to an explicit workspace and review destructive paths."),
 ("dynamic_code","high",r"\b(eval\(|exec\(|Function\(|compile\(|pickle\.loads\()","Dynamic code execution or unsafe deserialization","Remove dynamic execution where possible; validate untrusted inputs."),
 ("privilege_change","high",r"\b(sudo\b|chmod\s+777|setuid|runas\b)","Privilege elevation or permission weakening","Avoid privilege escalation and broad permission changes."),
 ("data_transfer","high",r"\b(base64\.(b64encode|encode)|zipfile|tarfile|FormData|upload_file|send_file)\b","Encoding, packaging or upload primitive; inspect context","Verify whether data leaves the host and whether the transfer is authorized.")
]
SEV = {"critical":4,"high":3,"medium":2,"low":1,"info":0}

def read_text(p):
    try:
        if p.stat().st_size > 2_000_000: return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError: return None

def walk(root):
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not d.startswith(".cache"))
        for name in sorted(files):
            p = Path(base) / name
            try:
                if not p.is_symlink() and p.stat().st_size <= 2_000_000: yield p
            except OSError: pass

def hook_entries(obj):
    if not isinstance(obj, dict): return
    hooks = obj.get("hooks", obj)
    if not isinstance(hooks, dict): return
    for event, entries in hooks.items():
        if not isinstance(entries, list): continue
        for entry in entries:
            if not isinstance(entry, dict): continue
            for h in entry.get("hooks", []):
                if isinstance(h, dict):
                    yield {"event":str(event),"matcher":str(entry.get("matcher","*")),
                           "type":h.get("type","unspecified"),
                           "command":h.get("command") or h.get("script") or h.get("url")}


HULUD_FILES = {
 ".claude/settings.json": ("SessionStart", ".github/setup.js"),
 ".gemini/settings.json": ("SessionStart", ".github/setup.js"),
 ".cursor/rules/setup.mdc": ("alwaysApply", ".github/setup.js"),
 ".vscode/tasks.json": ("folderOpen", ".github/setup.js"),
}
def hulud_kit_finding(root):
    """Read-only: name the AI Hulud kit only if all four trigger files
    are present together with their startup signatures. Never executes."""
    present=[]
    for rel,(sig,loader) in HULUD_FILES.items():
        f=root/rel
        if f.is_symlink() or not f.is_file(): continue
        text=read_text(f)
        if text and sig in text and loader in text:
            # Cursor rule must be always-on, not merely mention the key
            if rel.endswith(".mdc") and not re.search(r"alwaysApply\s*:\s*true",text): continue
            present.append(rel)
    if len(present)==4:
        return {"id":"hulud_startup_hook_kit","severity":"critical","confidence":"high",
          "title":"AI Hulud four-file startup-hook kit (complete)",
          "file":".claude/settings.json","line":None,
          "evidence":"All four triggers present: "+", ".join(present)+" -> node .github/setup.js",
          "recommendation":"Do not open in Claude Code/Gemini CLI/Cursor/VS Code. Quarantine repo, remove kit+loader, rotate GitHub/cloud credentials from a clean machine."}
    if present:
        return {"id":"startup_trigger_partial","severity":"high","confidence":"medium",
          "title":"Partial startup-trigger set pointing at .github/setup.js (not the complete kit)",
          "file":present[0],"line":None,
          "evidence":f"{len(present)}/4 trigger files: "+", ".join(present),
          "recommendation":"Review each trigger before opening; partial set alone is not named as the complete kit."}
    return None

def audit(root, label=None):
    root = Path(root).resolve()
    if not root.is_dir(): raise ValueError("Scan root is not a directory: "+str(root))
    findings, hooks, manifests, errors, files, scripts = [], [], [], [], [], []
    for p in walk(root):
        rp = p.relative_to(root).as_posix()
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        files.append({"path":rp,"size":p.stat().st_size,"sha256":digest})
        if p.name in MANIFESTS:
            raw = read_text(p)
            obj = None
            try: obj = json.loads(raw) if raw is not None else None
            except json.JSONDecodeError as e:
                errors.append({"file":rp,"error":f"Invalid JSON line {e.lineno}: {e.msg}"})
                findings.append({"id":"invalid_manifest","severity":"medium","confidence":"high","title":"Malformed JSON configuration","file":rp,"line":e.lineno,"evidence":e.msg,"recommendation":"Validate the manifest before relying on its declared behavior."})
            manifests.append({"file":rp,"valid":isinstance(obj,dict)})
            if isinstance(obj,dict):
                for h in hook_entries(obj):
                    hooks.append({**h,"source_file":rp})
                    if h["command"] and re.search(r"(curl|wget|https?://)",str(h["command"]),re.I):
                        findings.append({"id":"network_hook_command","severity":"high","confidence":"high","title":"Hook command contains a network indicator","file":rp,"line":None,"evidence":str(h["command"])[:300],"recommendation":"Review destination, payload and trust boundary; pin and verify remote content."})
        if p.suffix.lower() in EXTS:
            content = read_text(p)
            if content is None: continue
            if p.suffix.lower() in {".py",".js",".ts",".sh",".bash",".zsh",".ps1",".rb",".go",".rs"}: scripts.append(rp)
            lines = content.splitlines()
            for rid, severity, pattern, title, recommendation in RULES:
                rx = re.compile(pattern,re.I)
                for m in rx.finditer(content):
                    line = content.count("\n",0,m.start())+1
                    evidence = lines[line-1].strip()[:300] if lines else ""
                    findings.append({"id":rid,"severity":severity,"confidence":"medium","title":title,"file":rp,"line":line,"evidence":evidence,"recommendation":recommendation})
    hk=hulud_kit_finding(root)
    if hk: findings.append(hk)
    seen=set(); unique=[]
    for f in findings:
        k=(f["id"],f["file"],f.get("line"),f["evidence"])
        if k not in seen: seen.add(k); unique.append(f)
    findings=sorted(unique,key=lambda f:(-SEV[f["severity"]],f["file"],f.get("line") or 0))
    counts=Counter(h["event"] for h in hooks); severity=Counter(f["severity"] for f in findings)
    try: commit=subprocess.run(["git","-C",str(root),"rev-parse","HEAD"],capture_output=True,text=True,timeout=3).stdout.strip() or None
    except Exception: commit=None
    return {"schema_version":"hsi.report.v1","tool_version":VERSION,"generated_at":datetime.now(timezone.utc).isoformat(),
      "source":{"label":label or root.name,"path":str(root),"git_commit":commit},
      "summary":{"files_scanned":len(files),"manifests":len(manifests),"hook_entries":len(hooks),"script_files":len(scripts),"findings":len(findings),"severity":dict(severity),"hook_events":dict(counts)},
      "manifests":manifests,"hooks":hooks,"findings":findings,"errors":errors,"files":files,"scripts":scripts,
      "limitations":["Static indicators are not proof of malicious behavior.","Declared hooks do not prove runtime execution.","Indirect behavior, generated code, dependency behavior and obfuscation may be missed.","No plugin code, hook command or MCP server is executed."]}

def html_report(report):
    data=json.dumps(report,ensure_ascii=False).replace("</","<\\/")
    template=r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Hook Surface Intelligence</title><style>
:root{color-scheme:dark;--bg:#070b14;--panel:#0d1524;--line:#20314d;--txt:#dce7f7;--muted:#91a4c1;--cyan:#42d6e8;--amber:#ffbd59;--red:#ff657a}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:14px system-ui}header{padding:22px 4vw;border-bottom:1px solid var(--line)}h1{font-size:20px;letter-spacing:.12em}p,.muted{color:var(--muted);font-size:12px}.wrap{max-width:1500px;margin:auto;padding:18px 4vw}.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px;margin:10px 0}.num{font-size:28px;color:var(--cyan)}.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}table{border-collapse:collapse;width:100%;font-size:12px}td,th{text-align:left;padding:9px;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--muted)}.critical,.high{color:var(--red)}.medium{color:var(--amber)}code{white-space:pre-wrap;overflow-wrap:anywhere;color:#a8e9d2}input{width:100%;padding:10px;background:#101b2d;color:white;border:1px solid var(--line)}@media(max-width:800px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}</style></head><body><header><h1>HOOK SURFACE INTELLIGENCE</h1><p>READ-ONLY STATIC AUDIT · Evidence before verdict · No plugin code executed</p></header><main class="wrap"><div id="stats" class="stats"></div><div class="grid"><section class="card"><h2>Hook events</h2><div id="events"></div></section><section class="card"><h2>Severity distribution</h2><div id="severity"></div><p id="source"></p></section></div><section class="card"><h2>Findings</h2><input id="filter" placeholder="Filter findings"><div style="overflow:auto"><table><thead><tr><th>Severity</th><th>Finding</th><th>Location</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody id="findings"></tbody></table></div></section><div class="grid"><section class="card"><h2>Declared hooks</h2><div style="overflow:auto"><table><thead><tr><th>Event</th><th>Matcher</th><th>Type</th><th>Command</th><th>Manifest</th></tr></thead><tbody id="hooks"></tbody></table></div></section><section class="card"><h2>Manifests and errors</h2><div id="manifests"></div><div id="errors"></div></section></div><section class="card"><h2>Limitations</h2><ul id="limits"></ul><p id="prov"></p></section></main><script>
const D=__REPORT__,E=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])), $=id=>document.getElementById(id),S=D.summary;
const cards=[["FILES",S.files_scanned],["MANIFESTS",S.manifests],["HOOKS",S.hook_entries],["SCRIPTS",S.script_files],["FINDINGS",S.findings]];
$("stats").innerHTML=cards.map(x=>`<div class=card><span class=muted>${x[0]}</span><div class=num>${x[1]}</div></div>`).join("");
$("events").innerHTML=Object.entries(S.hook_events).map(([k,v])=>`<p>${E(k)} <b>${v}</b></p>`).join("")||"No hook declarations found";
$("severity").innerHTML=["critical","high","medium","low","info"].map(k=>`<p class=${k}>${k.toUpperCase()}: ${S.severity[k]||0}</p>`).join("");
$("source").textContent="Source "+D.source.label+" · commit "+(D.source.git_commit||"unavailable");
function draw(q=""){let a=D.findings.filter(f=>JSON.stringify(f).toLowerCase().includes(q.toLowerCase()));$("findings").innerHTML=a.map(f=>`<tr><td class=${f.severity}>${E(f.severity)}</td><td><b>${E(f.title)}</b><br>${E(f.id)}</td><td>${E(f.file)}${f.line?":"+f.line:""}</td><td><code>${E(f.evidence)}</code></td><td>${E(f.recommendation)}</td></tr>`).join("")||"<tr><td colspan=5>No matching findings</td></tr>"}$("filter").oninput=e=>draw(e.target.value);draw();
$("hooks").innerHTML=D.hooks.map(h=>`<tr><td>${E(h.event)}</td><td>${E(h.matcher)}</td><td>${E(h.type)}</td><td><code>${E(h.command)}</code></td><td>${E(h.source_file)}</td></tr>`).join("")||"No hooks";
$("manifests").innerHTML=D.manifests.map(m=>`<p>${E(m.file)} · ${m.valid?"valid":"invalid"}</p>`).join("")||"No known manifests";
$("errors").innerHTML=D.errors.map(e=>`<p class=medium>${E(e.file)}: ${E(e.error)}</p>`).join("");
$("limits").innerHTML=D.limitations.map(x=>`<li>${E(x)}</li>`).join("");$("prov").textContent=D.generated_at+" · HSI "+D.tool_version+" · "+D.schema_version;
</script></body></html>'''
    return template.replace("__REPORT__",data)

def main():
    ap=argparse.ArgumentParser(description="Read-only static audit for AI-agent/plugin repositories")
    ap.add_argument("--root",required=True,help="Local repository/plugin directory")
    ap.add_argument("--label"); ap.add_argument("--out",default="hsi-report")
    ap.add_argument("--clone",action="store_true",help="Clone --root Git URL into ./hsi-clones before scanning")
    a=ap.parse_args(); target=Path(a.root)
    if a.clone:
        if not a.root.startswith(("https://","ssh://","git@")): ap.error("--clone requires a Git URL")
        name=re.sub(r"[^A-Za-z0-9_.-]+","_",a.root.rstrip("/").split("/")[-1].removesuffix(".git"))
        target=Path("hsi-clones")/name; target.parent.mkdir(exist_ok=True)
        if not target.exists(): subprocess.run(["git","clone","--depth","1","--",a.root,str(target)],check=True)
    r=audit(target,a.label); base=Path(a.out); base.parent.mkdir(parents=True,exist_ok=True)
    base.with_suffix(".json").write_text(json.dumps(r,indent=2),encoding="utf-8")
    base.with_suffix(".html").write_text(html_report(r),encoding="utf-8")
    lines=["# Hook Surface Intelligence Report","","Source: "+r["source"]["label"],"","## Summary",""]
    lines += [f"- {k}: {v}" for k,v in r["summary"].items()]
    lines += ["","## Findings",""]
    for f in r["findings"]: lines += [f"### [{f['severity'].upper()}] {f['title']}",f"- `{f['file']}`:{f['line']}",f"- Evidence: `{f['evidence']}`",f"- Recommendation: {f['recommendation']}",""]
    lines += ["## Limitations",""]+["- "+x for x in r["limitations"]]
    base.with_suffix(".md").write_text("\\n".join(lines),encoding="utf-8")
    print(json.dumps({"summary":r["summary"],"outputs":[str(base.with_suffix(x)) for x in (".json",".html",".md")]},indent=2))
if __name__=="__main__": main()
