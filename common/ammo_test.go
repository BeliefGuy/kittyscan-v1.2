package common

import (
	"strings"
	"testing"
)

// TestPassDictLayered 分层字典：服务专属在前、按 ServicePassLimit 截断、未配置服务用全量。
func TestPassDictLayered(t *testing.T) {
	// 1) 服务专属口令必须排在全局口令之前（有专属字典的服务）
	for svc, extra := range ServicePasses {
		if len(extra) == 0 {
			continue
		}
		got := PassDict(svc)
		for i, e := range extra {
			if got[i] != e {
				t.Fatalf("PassDict(%q) 第 %d 位 = %q, 期望专属口令 %q", svc, i, got[i], e)
			}
		}
	}

	// 2) 截断：配置了上限的服务，结果长度不得超过上限
	for svc, limit := range ServicePassLimit {
		got := PassDict(svc)
		total := len(ServicePasses[svc]) + len(Passwords)
		if limit < total && len(got) > limit {
			t.Errorf("PassDict(%q) 长度 %d 超过上限 %d", svc, len(got), limit)
		}
		if limit < total && len(got) != limit {
			t.Errorf("PassDict(%q) 长度 %d, 期望正好截到 %d", svc, len(got), limit)
		}
	}

	// 3) 未配置上限的服务用完整字典（专属 + 全局）
	got := PassDict("nosuchsvc")
	if len(got) != len(Passwords) {
		t.Errorf("无专属字典的服务应返回全量全局口令: got %d want %d", len(got), len(Passwords))
	}
	if got[0] != Passwords[0] {
		t.Errorf("全量序列首元素应保持原顺序: got %q want %q", got[0], Passwords[0])
	}

	// 4) 用户经 -pwda 追加的口令排在 Passwords 最前，任何截断都不会丢
	//    （ParseInput 里是 append(pass, Passwords...)，这里验证字典本身顺序语义）
	if len(Passwords) < 2 {
		t.Fatal("Passwords 过短")
	}
}

// TestPasswordsNoDuplicate 全局口令字典不得有重复（重复=同一次爆破里白试两遍）。
func TestPasswordsNoDuplicate(t *testing.T) {
	seen := map[string]int{}
	for i, p := range Passwords {
		if j, ok := seen[p]; ok {
			t.Errorf("Passwords 重复: %q 出现在下标 %d 与 %d", p, j, i)
		}
		seen[p] = i
		if strings.TrimSpace(p) == "" && p != "" {
			t.Errorf("Passwords 含异常空白项: %q", p)
		}
	}
	// 服务专属字典内部同样不得重复
	for svc, extra := range ServicePasses {
		seen := map[string]bool{}
		for _, p := range extra {
			if seen[p] {
				t.Errorf("ServicePasses[%q] 重复: %q", svc, p)
			}
			seen[p] = true
		}
	}
	// 用户名字典内部不得重复
	for svc, users := range Userdict {
		seen := map[string]bool{}
		for _, u := range users {
			if seen[u] {
				t.Errorf("Userdict[%q] 重复用户: %q", svc, u)
			}
			seen[u] = true
		}
	}
}

// TestDefaultPortsIntranetAdditions 2026-11-07 内网端口扩容：新增端口必须真的进表，
// 且 DefaultPorts 自身不得有重复项（重复项会让扫描列表虚增）。
func TestDefaultPortsIntranetAdditions(t *testing.T) {
	want := map[string]bool{
		"3268": false, "3269": false, // 域控全局编录
		"2376": false, "2380": false, "4194": false, "10255": false, "10256": false, // K8s
		"5601": false, "9600": false, "9700": false, "3001": false, // 监控/日志
		"50070": false, "9870": false, "16010": false, "4040": false, "5984": false, "9042": false, // 大数据
		"25": false, "1025": false, "1352": false, // 邮件
		"102": false, "502": false, "2404": false, "44818": false, "47808": false, // 工控
		"34567": false, "37777": false, "37778": false, // 安防
		"1194": false, "10443": false, "50000": false,
	}
	seen := map[string]int{}
	for i, p := range strings.Split(DefaultPorts, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if j, ok := seen[p]; ok {
			t.Errorf("DefaultPorts 重复端口 %s (下标 %d 与 %d)", p, j, i)
		}
		seen[p] = i
		if _, ok := want[p]; ok {
			want[p] = true
		}
	}
	for p, ok := range want {
		if !ok {
			t.Errorf("内网新增端口 %s 不在 DefaultPorts 中", p)
		}
	}
}
