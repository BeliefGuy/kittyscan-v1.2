package common

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestClassifyHtml(t *testing.T) {
	cases := []struct {
		in   string
		cat  int
		text string
	}{
		{"[port] 192.168.1.1:22", htmlCatPort, "192.168.1.1:22"},
		{"[port] 192.168.1.1:80(http)", htmlCatPort, "192.168.1.1:80(http)"},
		{"[info] http://h/ [Apache, Nginx]", htmlCatInfo, "http://h/ [Apache, Nginx]"},
		{"[web] http://h/ code:200 len:10 title:t", htmlCatWeb, "http://h/ code:200 len:10 title:t"},
		{"[vul] Redis 1.1.1.1 unauthorized\n----\nbody\n----", htmlCatVul, "Redis 1.1.1.1 unauthorized\n----\nbody\n----"},
		{"[*] 其他输出", htmlCatOther, "[*] 其他输出"},
	}
	for _, c := range cases {
		cat, text := classifyHtml(c.in)
		if cat != c.cat || text != c.text {
			t.Errorf("classifyHtml(%q) = (%d,%q), want (%d,%q)", c.in, cat, text, c.cat, c.text)
		}
	}
}

func TestHostOfPortLine(t *testing.T) {
	cases := map[string]string{
		"192.168.1.1:22":       "192.168.1.1",
		"192.168.1.1:80(http)": "192.168.1.1",
		"10.0.0.1:3306(mysql)": "10.0.0.1",
		"noport":               "",
		"1.2.3.4:abc":          "",
		":80":                  "",
	}
	for in, want := range cases {
		if got := hostOfPortLine(in); got != want {
			t.Errorf("hostOfPortLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsHtmlOutput(t *testing.T) {
	oldFile, oldSave := Outputfile, IsSave
	defer func() { Outputfile, IsSave = oldFile, oldSave }()

	Outputfile, IsSave = "a/b/report.html", true
	if !IsHtmlOutput() {
		t.Error("report.html 应判定为 HTML 输出")
	}
	Outputfile = "report.HTM"
	if !IsHtmlOutput() {
		t.Error("report.HTM 应判定为 HTML 输出（大小写不敏感）")
	}
	Outputfile = "output.txt"
	if IsHtmlOutput() {
		t.Error("output.txt 不应判定为 HTML 输出")
	}
	Outputfile = "report.html"
	IsSave = false // -no
	if IsHtmlOutput() {
		t.Error("-no 时不保存文件，不应判定为 HTML 输出")
	}
}

func TestCutMaxLenKeepsRunes(t *testing.T) {
	s := strings.Repeat("中", 100) // 每字 3 字节
	out, cut := cutMaxLen(s, 100) // 100 字节切在多字节字符中间
	if !cut {
		t.Fatal("应判定为已截断")
	}
	if !utf8.ValidString(out) {
		t.Error("截断切断了 UTF-8 多字节字符")
	}
	if len(out) > 100+4+len("\n…(单条超过 64KB，已截断)") {
		t.Errorf("截断后长度异常: %d", len(out))
	}
	if out2, _ := cutMaxLen("short", 100); out2 != "short" {
		t.Error("未超限不应被修改")
	}
}

// resetHtmlRep 重置全局报告状态（测试专用）
func resetHtmlRep() {
	htmlRep.mu.Lock()
	defer htmlRep.mu.Unlock()
	htmlRep.enabled = false
	htmlRep.started = false
	htmlRep.dirty = false
	htmlRep.final = false
	htmlRep.written = 0
	htmlRep.errShown = false
	htmlRep.dropped = 0
	htmlRep.target = ""
	htmlRep.startAt = time.Time{}
	htmlRep.aliveSet = make(map[string]struct{})
	for i := range htmlRep.sections {
		htmlRep.sections[i] = nil
	}
}

// TestHtmlReportEndToEnd 端到端：收集 → 落盘 → 解出内嵌 JSON 校验分区与计数。
func TestHtmlReportEndToEnd(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.html")

	oldFile, oldSave, oldJson := Outputfile, IsSave, JsonOutput
	defer func() { Outputfile, IsSave, JsonOutput = oldFile, oldSave, oldJson }()
	Outputfile, IsSave, JsonOutput = out, true, false
	resetHtmlRep()
	// 测试结束让周期协程退出
	defer func() {
		htmlRep.mu.Lock()
		htmlRep.final = true
		htmlRep.mu.Unlock()
	}()

	StartHtmlReport("192.168.1.0/24")

	for i := 0; i < 3000; i++ {
		HtmlAdd(fmt.Sprintf("[port] 10.%d.%d.%d:%d", i/65536%256, i/256%256, i%256, 1+i%1000))
	}
	for i := 0; i < 500; i++ {
		HtmlAdd(fmt.Sprintf("[web] http://h%d/ code:200 len:10 title:t%d", i, i))
		HtmlAdd(fmt.Sprintf("[info] http://h%d/ [Finger%d]", i, i))
	}
	HtmlAdd("[vul] PocScan http://x/y shiro\n" + strings.Repeat("-"+"req/resp 证据\n", 20))
	HtmlAdd("[vul] mysql 10.0.0.1:3306:root 123456")
	AddHtmlAlive("10.9.9.9")
	AddHtmlAlive("10.9.9.9") // 去重
	HtmlAdd("[*] 其他输出一行")
	FlushHtmlReport()

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("读取报告失败: %v", err)
	}
	s := string(raw)
	const headMark = `<script id="rpt" type="application/json">`
	i := strings.Index(s, headMark)
	if i < 0 {
		t.Fatal("找不到内嵌数据块")
	}
	i += len(headMark)
	j := strings.Index(s[i:], "</script>")
	if j < 0 {
		t.Fatal("数据块未闭合")
	}
	var payload struct {
		Meta   map[string]string   `json:"meta"`
		Counts map[string]int      `json:"counts"`
		Data   map[string][]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(s[i:i+j]), &payload); err != nil {
		t.Fatalf("内嵌 JSON 非法: %v", err)
	}
	if payload.Meta["done"] != "1" {
		t.Errorf("最终落盘后 done 应为 1，实际 %q", payload.Meta["done"])
	}
	if payload.Meta["target"] != "192.168.1.0/24" {
		t.Errorf("target = %q", payload.Meta["target"])
	}
	// alive = 端口行推导出的 3000 个主机 + AddHtmlAlive 的 10.9.9.9（重复调用去重为 1 条）
	want := map[string]int{
		"port": 3000, "web": 500, "info": 500, "vul": 2, "alive": 3001, "other": 1,
		"total": 7004, "dropped": 0,
	}
	for k, v := range want {
		if payload.Counts[k] != v {
			t.Errorf("counts[%s] = %d, want %d", k, payload.Counts[k], v)
		}
	}
	if len(payload.Data["port"]) != 3000 {
		t.Errorf("data.port 长度 %d", len(payload.Data["port"]))
	}
	if !strings.Contains(payload.Data["vul"][0], "req/resp 证据") {
		t.Error("多行漏洞块未完整保留")
	}
	// 模板必需元素
	for _, need := range []string{
		"<!doctype html>", `id="nav"`, `id="main"`, `id="status"`,
		`function buildList`, `PAGE=200`, "</html>",
	} {
		if !strings.Contains(s, need) {
			t.Errorf("模板缺少 %s", need)
		}
	}
	// 内嵌 JSON 不得提前闭合 script（json.Marshal 会转义 <）
	if strings.Contains(s[i:i+j], "</script") {
		t.Error("内嵌数据含 </script，会截断脚本")
	}
}

// TestHtmlReportRenderPerf 大报告渲染耗时与体积（5 万条）。
func TestHtmlReportRenderPerf(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式跳过")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "big.html")
	oldFile, oldSave := Outputfile, IsSave
	defer func() { Outputfile, IsSave = oldFile, oldSave }()
	Outputfile, IsSave = out, true
	resetHtmlRep()
	defer func() {
		htmlRep.mu.Lock()
		htmlRep.final = true
		htmlRep.mu.Unlock()
	}()

	StartHtmlReport("big")
	const n = 50000
	for i := 0; i < n; i++ {
		HtmlAdd(fmt.Sprintf("[port] 172.16.%d.%d:%d", i/256%256, i%256, 1+i%65535))
	}
	st := time.Now()
	FlushHtmlReport()
	el := time.Since(st)
	fi, err := os.Stat(out)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	t.Logf("5 万条渲染+落盘耗时 %v，报告体积 %.2fMB", el, float64(fi.Size())/(1<<20))
	if el > 5*time.Second {
		t.Errorf("渲染过慢: %v", el)
	}
	if fi.Size() > 20<<20 {
		t.Errorf("报告体积异常: %d 字节", fi.Size())
	}
}

// TestHtmlReportFinalWithoutData 回归：扫描全程没有产生任何结果时，最终落盘也
// 必须重写一次把报告头 done 置 1。否则文件永远停在"扫描进行中"
// （2026-11-07 慢扫描实测踩到：周期落盘没新数据跳过，最终落盘也被 dirty 拦下）。
func TestHtmlReportFinalWithoutData(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "empty.html")
	oldFile, oldSave := Outputfile, IsSave
	defer func() { Outputfile, IsSave = oldFile, oldSave }()
	Outputfile, IsSave = out, true
	resetHtmlRep()
	defer func() {
		htmlRep.mu.Lock()
		htmlRep.final = true
		htmlRep.mu.Unlock()
	}()

	StartHtmlReport("no-data")

	// 周期落盘（无新数据）：不重写，也不该让周期协程退出
	if _, done := htmlRep.flush(false); done {
		t.Fatal("未收尾时周期落盘不应返回退出")
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("读取骨架失败: %v", err)
	}
	if !strings.Contains(string(b), `"done":"0"`) {
		t.Error("扫描中的骨架应为 done=0")
	}

	// 最终落盘：即使没有新数据也必须写出 done=1
	FlushHtmlReport()
	b, err = os.ReadFile(out)
	if err != nil {
		t.Fatalf("读取收尾报告失败: %v", err)
	}
	if !strings.Contains(string(b), `"done":"1"`) {
		t.Error("最终落盘必须写 done=1，否则页面永远显示扫描进行中")
	}

	// 收尾后周期落盘应直接返回退出，避免协程空转
	if _, done := htmlRep.flush(false); !done {
		t.Error("收尾后周期落盘应返回退出")
	}
}
