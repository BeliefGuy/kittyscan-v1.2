package common

// ---------------------------------------------------------------------------
// 结构化 HTML 报告输出（-o xxx.html / -o xxx.htm）
//
// 需求(2026-11-07 用户)：-o 输出 html 时自动把结果分成"端口 / 存活 / Web指纹 /
// 漏洞"几个独立内容区域，同时要解决"内容过多渲染很卡"的问题。
//
// 与原有输出的关系：
//   - -o 输出文件名不是 .html/.htm → 走原来的 WriteFile 追加写，行为一字不变；
//   - -o 输出 .html/.htm            → 结果不再逐行追加，改为分类收集进内存，
//     每 3 秒（数据有变化时）整文件重写：先写 <file>.tmp 再 os.Rename 原子替换，
//     文件任何时刻都是完整可打开的；-json 与 .html 同时给出时 .html 优先。
//
// 卡顿问题的四条对策（都在下面的模板里）：
//   1. 数据只以 JSON 内嵌（<script type="application/json">），初始 DOM 只有几十
//      个节点 —— 浏览器解析几 MB 的 JSON 远快于解析几 MB 的标签；
//   2. 分区懒渲染：折叠区第一次展开才创建该区 DOM；
//   3. 分区分页：每个列表固定 200 条/页，DOM 里同时只有一屏节点，与总量无关；
//   4. 长文本（POC 请求/响应证据）默认折进 <details>，不占首屏布局。
//   另外：所有文本一律用 textContent 写入，扫描回来的页面内容不会被当成 HTML
//   执行（标题里带 <script> 也不会在报告里跑起来）。
// ---------------------------------------------------------------------------

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 分类枚举：与 log.go 的 logTypePrefixes 前缀一一对应，外加"存活"这一类
// （存活主机行不走 LogSuccess，由 Plugins/icmp.go 直接调 AddHtmlAlive）。
const (
	htmlCatPort  = iota // [port]  开放端口
	htmlCatAlive        // 存活主机（ICMP/Ping 探测结果 + 有开放端口的主机）
	htmlCatInfo         // [info]  规则指纹识别
	htmlCatWeb          // [web]   站点探测(code/len/title)
	htmlCatVul          // [vul]   漏洞 / 弱口令 / 未授权
	htmlCatOther        // 其余输出
	htmlCatCount
)

const (
	// htmlMaxEntries 报告条目总上限：超出后只累加 dropped 计数不再入内存，
	// 防止超大扫描把进程内存拖垮（20 万条 × 平均 60B ≈ 12MB JSON）。
	htmlMaxEntries = 200000
	// htmlMaxEntryLen 单条长度上限：POC 的请求/响应可能整页几 MB，
	// 截断后报告体积与渲染开销都可控（超出部分标记截断，不静默丢）。
	htmlMaxEntryLen = 64 * 1024
	// htmlFlushInterval 扫描期间的落盘周期；单次文档超过 htmlBigReport 时
	// 自动放慢到 4 倍周期，避免超大报告反复整文件重写拖慢扫描。
	htmlFlushInterval = 3 * time.Second
	htmlBigReport     = 8 << 20 // 8MB
)

// htmlCatKeys 分类 → JSON 字段名（与模板里 SECTIONS 的 key 对应）。
var htmlCatKeys = [htmlCatCount]string{
	"port",
	"alive",
	"info",
	"web",
	"vul",
	"other",
}

type htmlReport struct {
	mu      sync.Mutex // 保护下方字段与 sections
	writeMu sync.Mutex // 串行化"渲染+写盘"，周期收尾与最终收尾不并发写

	enabled  bool      // ParseInput 预检通过后置 true
	started  bool      // 周期落盘协程已启动
	dirty    bool      // 有未落盘的新数据
	final    bool      // 已做过最终落盘
	written  int       // 最近一次写出的文档字节数（供周期自适应）
	errShown bool      // 写盘失败只提示一次
	target   string    // 报告头展示的目标
	startAt  time.Time // 扫描开始时间
	sections [htmlCatCount][]string
	aliveSet map[string]struct{} // 存活主机去重
	dropped  int                 // 因超上限被丢弃的条数
}

var htmlRep = &htmlReport{}

// IsHtmlOutput 当前 -o 是否按结构化 HTML 报告输出。
// -no（TmpSave→IsSave=false）时恒为 false，与"不保存结果到文件"语义一致。
func IsHtmlOutput() bool {
	if !IsSave {
		return false
	}
	ext := strings.ToLower(filepath.Ext(Outputfile))
	return ext == ".html" || ext == ".htm"
}

// StartHtmlReport 由 ParseInput 在输出文件预检通过后调用：
// 初始化报告状态并启动周期落盘协程，同时立刻写出一份空骨架，
// 保证扫描刚开始（甚至 0 结果）时目标文件已经是合法可打开的 HTML。
func StartHtmlReport(target string) {
	if !IsHtmlOutput() {
		return
	}
	htmlRep.mu.Lock()
	if htmlRep.started {
		htmlRep.mu.Unlock()
		return
	}
	htmlRep.started = true
	htmlRep.enabled = true
	htmlRep.dirty = true
	htmlRep.startAt = time.Now()
	htmlRep.target = target
	if htmlRep.aliveSet == nil {
		htmlRep.aliveSet = make(map[string]struct{})
	}
	htmlRep.mu.Unlock()

	// 立即写出首份骨架（空报告也是合法 HTML），失败信息由 flush 内部打印
	_, _ = htmlRep.flush(false)
	go htmlFlushLoop()
}

// htmlFlushLoop 扫描期间周期落盘。数据没变化的周期直接跳过（不重写文件）；
// 文档超过 htmlBigReport 时把周期放宽到 4 倍，减少大报告的重复写盘。
func htmlFlushLoop() {
	wait := htmlFlushInterval
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		<-timer.C
		size, done := htmlRep.flush(false)
		if done {
			return
		}
		wait = htmlFlushInterval
		if size > htmlBigReport {
			wait = htmlFlushInterval * 4
		}
		timer.Reset(wait)
	}
}

// FlushHtmlReport 最终落盘（幂等）。调用点：
//   - main.go 正常扫描结束（Plugins.Scan 返回后）；
//   - main.go 中断信号收尾（DrainLogs 之后、os.Exit 之前）。
//
// 之后周期协程观察到 final 自行退出。
func FlushHtmlReport() {
	_, _ = htmlRep.flush(true)
}

// flush 渲染并写出整份报告。final=false 表示周期性落盘。
// 返回 (最近一次写出的字节数, 是否已收尾)。
func (r *htmlReport) flush(final bool) (int, bool) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()

	r.mu.Lock()
	if !r.enabled {
		r.mu.Unlock()
		return 0, false
	}
	if r.final && !final {
		// 已经收尾过，周期协程可以退出了
		r.mu.Unlock()
		return r.written, true
	}
	if final {
		r.final = true
	}
	// 注意：最终落盘即使"没有新数据"也必须重写一次 —— 报告头的 done 收尾标记
	// 只在 final 这次渲染里变 1（2026-11-07 实测：全程无结果的扫描若跳过这次
	// 重写，文件会永远停在"扫描进行中"）。周期落盘无新数据才跳过。
	if !r.dirty && !final {
		sz := r.written
		done := r.final
		r.mu.Unlock()
		return sz, done
	}
	doc := r.renderLocked()
	r.dirty = false
	r.mu.Unlock()

	if err := writeAtomically(Outputfile, doc); err != nil {
		r.mu.Lock()
		if !r.errShown {
			r.errShown = true
			fmt.Printf("[-] 写 HTML 报告 %q 失败: %v\n", Outputfile, err)
		}
		// 写失败把 dirty 还原，下一次周期落盘自动重试（否则这批结果永久丢在内存里）
		r.dirty = true
		r.mu.Unlock()
		return 0, false
	}
	r.mu.Lock()
	r.written = len(doc)
	r.mu.Unlock()
	return len(doc), false
}

// writeAtomically 先写 <name>.tmp 再 rename 覆盖：读者任何时刻打开文件都是
// 完整文档，不会读到半截。Windows 上目标文件被占用（编辑器/浏览器独占）导致
// rename 失败时，退回直接截断写，至少保证有最新内容。
func writeAtomically(name string, doc []byte) error {
	tmp := name + ".tmp"
	werr := os.WriteFile(tmp, doc, 0666)
	if werr == nil {
		if err := os.Rename(tmp, name); err == nil {
			return nil
		}
	}
	// 兜底：直接写目标文件
	if err := os.WriteFile(name, doc, 0666); err != nil {
		if werr != nil {
			return werr
		}
		return err
	}
	os.Remove(tmp)
	return nil
}

// HtmlAdd 由 common/log.go 的 SaveLog 调用：分类收集一条结果。
func HtmlAdd(result string) {
	htmlRep.add(result)
}

// AddHtmlAlive 由 Plugins/icmp.go 调用：登记一个 ICMP/Ping 探测到的存活主机。
// 存活行原本只 fmt.Printf 到控制台、不进 -o 文件，这里仅供 HTML 报告的
// "存活主机"分区使用，不改变任何控制台/文本输出行为。
func AddHtmlAlive(host string) {
	if host == "" || !IsHtmlOutput() {
		return
	}
	htmlRep.addAlive(host)
}

// classifyHtml 按日志前缀分类；返回 (分类, 去掉前缀后的正文)。
func classifyHtml(s string) (int, string) {
	switch {
	case strings.HasPrefix(s, "[port]"):
		return htmlCatPort, strings.TrimSpace(s[len("[port]"):])
	case strings.HasPrefix(s, "[info]"):
		return htmlCatInfo, strings.TrimSpace(s[len("[info]"):])
	case strings.HasPrefix(s, "[web]"):
		return htmlCatWeb, strings.TrimSpace(s[len("[web]"):])
	case strings.HasPrefix(s, "[vul]"):
		// 漏洞块是多行的（标题 + pocSep + 请求/响应 + pocSepEnd），整块保留
		return htmlCatVul, strings.TrimLeft(s[len("[vul]"):], " \t")
	default:
		return htmlCatOther, s
	}
}

// cutMaxLen 按字节截断且不切断 UTF-8 多字节字符。
func cutMaxLen(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	cut := max
	for cut > 0 && !isUTF8Start(s[cut]) {
		cut--
	}
	return s[:cut] + "\n…(单条超过 64KB，已截断)", true
}

func isUTF8Start(b byte) bool { return b&0xC0 != 0x80 }

func (r *htmlReport) add(result string) {
	// 与 WriteFile 一致：落盘内容先剥离 ANSI 转义
	s := ansiRe.ReplaceAllString(result, "")
	cat, text := classifyHtml(s)
	if text == "" {
		return
	}
	if len(text) > htmlMaxEntryLen {
		text, _ = cutMaxLen(text, htmlMaxEntryLen)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled {
		return
	}
	if cat == htmlCatPort {
		// 端口行形如 "192.168.1.1:80(http)"，主机同时算作"有开放端口的存活主机"
		if h := hostOfPortLine(text); h != "" {
			r.addAliveLocked(h)
		}
	}
	if r.totalLocked() >= htmlMaxEntries {
		r.dropped++
		return
	}
	r.sections[cat] = append(r.sections[cat], text)
	r.dirty = true
}

func (r *htmlReport) addAlive(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled {
		return
	}
	if r.totalLocked() >= htmlMaxEntries {
		r.dropped++
		return
	}
	r.addAliveLocked(host)
}

// addAliveLocked 去重追加存活主机；调用方须已持 r.mu。
func (r *htmlReport) addAliveLocked(host string) {
	if r.aliveSet == nil {
		r.aliveSet = make(map[string]struct{})
	}
	if _, ok := r.aliveSet[host]; ok {
		return
	}
	if r.totalLocked() >= htmlMaxEntries {
		r.dropped++
		return
	}
	r.aliveSet[host] = struct{}{}
	r.sections[htmlCatAlive] = append(r.sections[htmlCatAlive], host)
	r.dirty = true
}

func (r *htmlReport) totalLocked() int {
	n := r.dropped
	for i := 0; i < htmlCatCount; i++ {
		n += len(r.sections[i])
	}
	return n
}

// hostOfPortLine 从 "1.2.3.4:80(http)" / "1.2.3.4:22" 取出主机部分。
// 认不出（无冒号、冒号后不是纯数字）时返回空串，不猜。
func hostOfPortLine(s string) string {
	if i := strings.Index(s, "("); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	i := strings.LastIndex(s, ":")
	if i <= 0 || i == len(s)-1 {
		return ""
	}
	for _, c := range s[i+1:] {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return s[:i]
}

// renderLocked 组装整份 HTML 文档（调用方须已持 r.mu）。
func (r *htmlReport) renderLocked() []byte {
	now := time.Now()
	done := "0"
	if r.final {
		done = "1"
	}
	mode := Scantype
	if mode == "" {
		mode = "all"
	}
	meta := map[string]string{
		"tool":   "K1ttySc4n v1.4",
		"target": r.target,
		"mode":   mode,
		"start":  r.startAt.Format("2006-01-02 15:04:05"),
		"gen":    now.Format("2006-01-02 15:04:05"),
		"args":   strings.Join(os.Args[1:], " "),
		"done":   done,
	}
	counts := map[string]int{}
	data := map[string][]string{}
	total := 0
	for i := 0; i < htmlCatCount; i++ {
		key := htmlCatKeys[i]
		counts[key] = len(r.sections[i])
		// 共享底层数组：只读交给 json.Marshal（marshal期间不会写这些元素）
		data[key] = r.sections[i]
		total += len(r.sections[i])
	}
	counts["total"] = total
	counts["dropped"] = r.dropped

	payload := struct {
		Meta   map[string]string   `json:"meta"`
		Counts map[string]int      `json:"counts"`
		Data   map[string][]string `json:"data"`
	}{Meta: meta, Counts: counts, Data: data}

	// json.Marshal 默认转义 < > & 与 U+2028/U+2029，
	// 因此内嵌进 <script type="application/json"> 不会被 </script> 提前闭合。
	buf, err := json.Marshal(payload)
	if err != nil {
		buf = []byte(`{"meta":{},"counts":{},"data":{}}`)
	}
	doc := make([]byte, 0, len(htmlHead)+len(buf)+len(htmlTail))
	doc = append(doc, htmlHead...)
	doc = append(doc, buf...)
	doc = append(doc, htmlTail...)
	return doc
}

const htmlHead = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="generator" content="K1ttySc4n v1.4">
<title>K1ttySc4n 扫描报告</title>
<style>
:root{--bg:#0f1216;--card:#171c22;--line:#262d36;--fg:#dbe2ea;--dim:#8b96a5;--port:#58a6ff;--alive:#3fb950;--web:#e3b341;--vul:#f85149;}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.6 "Segoe UI",-apple-system,"Microsoft YaHei",sans-serif}
header{position:sticky;top:0;z-index:20;background:rgba(15,18,22,.96);border-bottom:1px solid var(--line);padding:12px 20px}
h1{margin:0 0 4px;font-size:17px}
.meta{color:var(--dim);font-size:12px;word-break:break-all}
nav{margin-top:9px;display:flex;gap:8px;flex-wrap:wrap}
nav a{color:var(--fg);text-decoration:none;border:1px solid var(--line);border-radius:999px;padding:3px 11px;font-size:12px;background:var(--card)}
nav a:hover{border-color:#3d444d}
nav a b{color:var(--dim);font-weight:400}
main{padding:16px 20px 70px;max-width:1440px;margin:0 auto}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-bottom:14px;overflow:hidden}
section>h2{margin:0;padding:12px 14px;font-size:15px;display:flex;align-items:center;gap:10px;cursor:pointer;user-select:none}
section>h2:hover{background:#1b222a}
section>h2 .cnt{color:var(--dim);font-size:12px;font-weight:400}
section>h2 .chev{margin-left:auto;color:var(--dim);font-size:12px}
.secbody{display:none;padding:0 14px 14px}
section.open .secbody{display:block}
.sub{margin-top:14px}
.sub h3{font-size:13px;color:var(--dim);margin:0 0 6px;font-weight:600}
.toolbar{display:flex;gap:8px;margin:6px 0;flex-wrap:wrap;align-items:center}
.toolbar input[type=search]{background:#0d1117;border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:5px 8px;min-width:260px;outline:none}
.toolbar input[type=search]:focus{border-color:#3d444d}
button{background:#21262d;border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:5px 10px;cursor:pointer;font-size:12px}
button:hover{background:#30363d}
.rows{border-top:1px solid var(--line)}
.row{display:flex;gap:10px;padding:5px 4px;border-bottom:1px solid #1c2128}
.row .idx{color:#4d5661;min-width:52px;text-align:right;flex:none;user-select:none;font-family:Consolas,"Courier New",monospace;font-size:12px;padding-top:2px}
.row .col{flex:1;min-width:0}
.row .txt{font-family:Consolas,"Courier New",monospace;font-size:13px;white-space:pre-wrap;word-break:break-all}
.pager{display:flex;gap:8px;align-items:center;padding:8px 0;color:var(--dim);font-size:12px;flex-wrap:wrap}
.pager input[type=number]{width:74px;background:#0d1117;border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:4px 6px}
.empty{color:var(--dim);padding:8px 4px;font-size:13px}
details.d{margin:5px 0 4px;border-left:2px solid var(--line);padding-left:8px}
details.d summary{cursor:pointer;color:var(--dim);font-size:12px;user-select:none}
details.d pre{margin:6px 0 2px;background:#0d1117;border:1px solid var(--line);border-radius:6px;padding:8px;overflow:auto;max-height:440px;font-size:12px;white-space:pre-wrap;word-break:break-all;color:#c9d1d9}
.tag-port{color:var(--port)}.tag-alive{color:var(--alive)}.tag-web{color:var(--web)}.tag-vul{color:var(--vul)}.tag-other{color:var(--dim)}
#status{position:fixed;right:16px;bottom:16px;background:#161b22;border:1px solid var(--line);border-radius:8px;padding:8px 12px;font-size:12px;color:var(--dim);max-width:60vw}
#status b{color:var(--web);font-weight:600}
footer{color:#4d5661;font-size:12px;text-align:center;padding:10px 0 20px}
</style>
</head>
<body>
<header>
  <h1>K1ttySc4n 扫描报告</h1>
  <div class="meta" id="meta"></div>
  <nav id="nav"></nav>
</header>
<main id="main"></main>
<footer>分区懒渲染 + 每页 200 条分页：数据量不影响打开速度 · 文本一律按纯文本写入，不执行页面内容</footer>
<div id="status"></div>
<script id="rpt" type="application/json">`

const htmlTail = `</script>
<script>
(function(){
"use strict";
var PAGE=200;
var DATA=null;
try{DATA=JSON.parse(document.getElementById("rpt").textContent);}
catch(e){document.getElementById("main").textContent="报告数据解析失败: "+e;return;}
var D=DATA.data||{},C=DATA.counts||{},M=DATA.meta||{};
function arr(k){return D[k]||[];}
function len(k){return arr(k).length;}
var SECTIONS=[
 {id:"vul",title:"漏洞",cls:"tag-vul",lists:[{key:"vul",label:"漏洞 / 弱口令 / 未授权（含请求响应证据）"}]},
 {id:"finger",title:"Web 指纹",cls:"tag-web",lists:[{key:"web",label:"站点探测 [web]"},{key:"info",label:"规则识别 [info]"}]},
 {id:"port",title:"端口",cls:"tag-port",lists:[{key:"port",label:"开放端口"}]},
 {id:"alive",title:"存活主机",cls:"tag-alive",lists:[{key:"alive",label:"存活主机"}]},
 {id:"other",title:"其他输出",cls:"tag-other",lists:[{key:"other",label:"其他输出"}]}
];
function sectionTotal(s){var t=0;for(var i=0;i<s.lists.length;i++){t+=len(s.lists[i].key);}return t;}
function allTotal(){var t=0;for(var i=0;i<SECTIONS.length;i++){t+=sectionTotal(SECTIONS[i]);}return t;}
function mk(tag,cls,txt){var e=document.createElement(tag);if(cls){e.className=cls;}if(txt!==undefined){e.textContent=txt;}return e;}
function mkbtn(label,fn){var b=mk("button",null,label);b.type="button";b.addEventListener("click",fn);return b;}
function copyText(t,btn,orig){
  function ok(){if(btn){btn.textContent="已复制";setTimeout(function(){btn.textContent=orig;},1200);}}
  function bad(){if(btn){btn.textContent="复制失败";setTimeout(function(){btn.textContent=orig;},1200);}}
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(ok,bad);return;}
  var ta=document.createElement("textarea");ta.value=t;ta.style.position="fixed";ta.style.opacity="0";
  document.body.appendChild(ta);ta.select();
  try{if(document.execCommand("copy")){ok();}else{bad();}}catch(e){bad();}
  document.body.removeChild(ta);
}
function makeRow(n,text){
  var row=mk("div","row");
  row.appendChild(mk("span","idx",String(n)));
  var col=mk("div","col");
  var nl=text.indexOf("\n");
  col.appendChild(mk("div","txt",nl<0?text:text.substring(0,nl)));
  if(nl>=0){
    var det=document.createElement("details");det.className="d";
    var sum=document.createElement("summary");
    sum.textContent="展开完整内容（共 "+text.split("\n").length+" 行）";
    var pre=document.createElement("pre");pre.textContent=text;
    det.appendChild(sum);det.appendChild(pre);
    col.appendChild(det);
  }
  row.appendChild(col);
  return row;
}
function buildList(L){
  var a=arr(L.key);
  var wrap=mk("div","sub");
  wrap.appendChild(mk("h3",null,L.label+"（"+a.length+" 条）"));
  if(!a.length){wrap.appendChild(mk("div","empty","暂无数据"));return wrap;}
  var bar=mk("div","toolbar");
  var q=mk("input");q.type="search";q.placeholder="在本区搜索，如 3306 / shiro / 192.168.";
  var cp=mkbtn("复制本区",function(){});
  bar.appendChild(q);bar.appendChild(cp);
  var pager=mk("div","pager");
  var rows=mk("div","rows");
  wrap.appendChild(bar);wrap.appendChild(pager);wrap.appendChild(rows);
  var view=null,page=0,lower=null,timer=null;
  function full(){var v=new Array(a.length);for(var i=0;i<a.length;i++){v[i]=i;}return v;}
  function applyFilter(){
    var s=(q.value||"").replace(/^\s+|\s+$/g,"").toLowerCase();
    if(!s){view=full();}
    else{
      if(lower===null){lower=new Array(a.length);for(var i=0;i<a.length;i++){lower[i]=a[i].toLowerCase();}}
      view=[];for(var i=0;i<a.length;i++){if(lower[i].indexOf(s)>=0){view.push(i);}}
    }
    page=0;render();
  }
  q.addEventListener("input",function(){clearTimeout(timer);timer=setTimeout(applyFilter,200);});
  cp.addEventListener("click",function(){
    var v=view||full();var out=new Array(v.length);
    for(var i=0;i<v.length;i++){out[i]=a[v[i]];}
    copyText(out.join("\n"),cp,"复制本区");
  });
  function render(){
    if(view===null){view=full();}
    var v=view;
    var pages=Math.max(1,Math.ceil(v.length/PAGE));
    if(page>pages-1){page=pages-1;}
    if(page<0){page=0;}
    pager.textContent="";
    pager.appendChild(mkbtn("上一页",function(){if(page>0){page--;render();}}));
    pager.appendChild(mk("span",null,"第 "+(page+1)+"/"+pages+" 页 · "+v.length+" 条"+(v.length!==a.length?"（筛选自 "+a.length+" 条）":"")));
    pager.appendChild(mkbtn("下一页",function(){if(page<pages-1){page++;render();}}));
    var jp=mk("input");jp.type="number";jp.min="1";jp.max=String(pages);jp.value=String(page+1);
    jp.addEventListener("change",function(){var n=parseInt(jp.value,10);if(!isNaN(n)){page=n-1;render();}});
    pager.appendChild(jp);
    rows.textContent="";
    var start=page*PAGE,end=Math.min(v.length,start+PAGE);
    var frag=document.createDocumentFragment();
    for(var i=start;i<end;i++){frag.appendChild(makeRow(i+1,a[v[i]]));}
    rows.appendChild(frag);
  }
  render();
  return wrap;
}
document.getElementById("meta").textContent=
  "目标: "+(M.target||"-")+"  ·  模式: "+(M.mode||"-")+"  ·  开始: "+(M.start||"-")+
  "  ·  生成: "+(M.gen||"-")+"  ·  参数: "+(M.args||"-");
var st=document.getElementById("status");
if(M.done==="0"){
  st.appendChild(mk("b",null,"扫描进行中"));
  st.appendChild(document.createTextNode(" · 数据每 3 秒落盘，刷新页面查看最新结果"));
}else{
  st.textContent="报告已生成 · 共 "+allTotal()+" 条"+(C.dropped?"（超出上限截断 "+C.dropped+" 条）":"");
}
var nav=document.getElementById("nav");
for(var i=0;i<SECTIONS.length;i++){(function(sec){
  var a=mk("a",null,sec.title+" ");
  a.href="#sec-"+sec.id;
  a.appendChild(mk("b",null,String(sectionTotal(sec))));
  nav.appendChild(a);
})(SECTIONS[i]);}
var main=document.getElementById("main");
var OPENERS={};
for(var j=0;j<SECTIONS.length;j++){(function(sec){
  var s=mk("section");s.id="sec-"+sec.id;
  var h=mk("h2");
  h.appendChild(mk("span",sec.cls,sec.title));
  h.appendChild(mk("span","cnt",sectionTotal(sec)+" 条"));
  var chev=mk("span","chev","▸");
  h.appendChild(chev);
  var body=mk("div","secbody");
  s.appendChild(h);s.appendChild(body);
  main.appendChild(s);
  var rendered=false;
  function open(){
    if(s.classList.contains("open")){return;}
    s.classList.add("open");chev.textContent="▾";
    if(!rendered){
      rendered=true;
      for(var k=0;k<sec.lists.length;k++){body.appendChild(buildList(sec.lists[k]));}
    }
  }
  h.addEventListener("click",function(){
    if(s.classList.contains("open")){s.classList.remove("open");chev.textContent="▸";}
    else{open();}
  });
  OPENERS[sec.id]=open;
})(SECTIONS[j]);}
var opened=false;
for(var n=0;n<SECTIONS.length;n++){
  if(sectionTotal(SECTIONS[n])>0){OPENERS[SECTIONS[n].id]();opened=true;break;}
}
if(!opened){OPENERS[SECTIONS[SECTIONS.length-1].id]();}
})();
</script>
</body>
</html>
`
