package Plugins

import (
	"crypto/tls"
	"fmt"
	"github.com/shadow1ng/fscan/common"
	"net"
	"strings"
	"sync"
	"time"
)

func LdapScan(info *common.HostInfo) (tmperr error) {
	// 匿名可读检测属于"未授权检测"而非口令爆破（语义对齐 ftp.go 的匿名访问检测），
	// -nobr（仅做漏洞检测）时也必须执行，所以放在 IsBrute 判断之前。
	LdapAnonEnum(info)
	if common.IsBrute {
		return
	}
	// -br 并发爆破：先把字典组装成组合列表，user 主序、pass 次序与原双重 for 循环完全一致，
	// {user} 替换语义不变；组合为空直接返回，与原循环不执行等价。
	type combo struct{ user, pass string }
	var combos []combo
	for _, user := range common.Userdict["ldap"] {
		for _, pass := range common.PassDict("ldap") {
			pass = strings.Replace(pass, "{user}", user, -1)
			combos = append(combos, combo{user, pass})
		}
	}
	if len(combos) == 0 {
		return tmperr
	}
	workers := common.BruteThread
	if workers < 1 {
		workers = 1
	}
	// 共享状态全部由 mu 保护；closed 保证 close(stop) 只执行一次（防重复 close panic）
	var (
		mu     sync.Mutex
		found  bool
		closed bool
		stop   = make(chan struct{})
	)
	judge := common.ErrJudge{} // 连续超时判定: 超时3次才停, 致命错误立即停(2026-09-29)
	start := time.Now()
	// 预算沿用原公式：组合数 × BruteTimeout2 秒，只按 worker 数摊薄
	budget := time.Duration(len(combos)) * time.Duration(common.BruteTimeout2) * time.Second / time.Duration(workers)
	// 预填充有缓冲 channel：容量=组合数，投递不阻塞、worker 提前退出也不会死锁
	jobs := make(chan combo, len(combos))
	for _, c := range combos {
		jobs <- c
	}
	close(jobs)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				select { // 已有结果/致命错误，立即退出
				case <-stop:
					return
				default:
				}
				if time.Since(start) > budget { // 预算兜底
					return
				}
				flag, err := LdapConn(info, c.user, c.pass)
				mu.Lock()
				if flag && err == nil {
					if !found {
						found = true
						tmperr = nil // 成功返回 nil，与原 return err(err==nil) 一致
						if !closed {
							closed = true
							close(stop)
						}
					}
					mu.Unlock()
					return
				}
				if found || closed { // 已有结果，抑制在途尝试的多余 [-] 日志
					mu.Unlock()
					return
				}
				// Bind 被拒（服务端拒绝凭据）而 err==nil 时，避免日志打出 <nil>；格式串与字段不变
				errMsg := "bind rejected"
				if err != nil {
					errMsg = err.Error()
				}
				common.LogError(fmt.Sprintf("[-] ldap %v:%v %v %v %v", info.Host, info.Ports, c.user, c.pass, errMsg))
				tmperr = err
				if judge.ShouldStop(err) {
					if !closed {
						closed = true
						close(stop)
					}
					mu.Unlock()
					return
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return tmperr
}

func LdapConn(info *common.HostInfo, user string, pass string) (flag bool, err error) {
	flag = false
	realhost := fmt.Sprintf("%s:%v", info.Host, info.Ports)
	// 使用 net 包进行 LDAP 绑定测试
	conn, err := common.WrapperTcpWithTimeout("tcp", realhost, time.Duration(common.BruteTimeout2)*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Duration(common.BruteTimeout2) * time.Second))

	// LDAP Bind Request (简单认证)
	// 构造 LDAP BindRequest 包
	dn := fmt.Sprintf("cn=%s", user)
	if strings.Contains(user, "\\") {
		dn = user
	}
	bindRequest := buildLdapBindRequest(dn, pass)

	_, err = conn.Write(bindRequest)
	if err != nil {
		return
	}

	reply := make([]byte, 1024)
	n, err := conn.Read(reply)
	if err != nil || n < 7 {
		return
	}

	// 检查 LDAP Bind Response（BER 解析）
	// 报文结构：30 <len> 02 01 01 61 <len> 0A 01 00 ...，0x61 = BindResponse，resultCode 0 = success
	// 不写死下标：长度字段支持长短格式，越界或长度异常返回 false，不会 panic
	if ldapBindSuccess(reply[:n]) {
		flag = true
		result := fmt.Sprintf("[vul] LDAP %v:%v:%v %v", info.Host, info.Ports, user, pass)
		common.LogSuccess(result)
	}
	return
}

// buildLdapBindRequest 构造 LDAP Simple Bind 请求
func buildLdapBindRequest(dn, password string) []byte {
	dnBytes := []byte(dn)
	passBytes := []byte(password)

	// LDAP Message = [tag 0x30] [length] [messageID] [BindRequest]
	// BindRequest = [tag 0x60] [length] [version] [name] [authentication]

	version := []byte{0x02, 0x01, 0x03} // version 3
	name := append([]byte{0x04, byte(len(dnBytes))}, dnBytes...)
	auth := append([]byte{0x80, byte(len(passBytes))}, passBytes...)

	bindReq := append([]byte{0x60, byte(len(version) + len(name) + len(auth))}, version...)
	bindReq = append(bindReq, name...)
	bindReq = append(bindReq, auth...)

	msgID := []byte{0x02, 0x01, 0x01} // messageID = 1
	msgLen := len(msgID) + len(bindReq)
	msg := append([]byte{0x30, byte(msgLen)}, msgID...)
	msg = append(msg, bindReq...)

	return msg
}

// berLen 解析 BER 长度字段（b[pos] 为长度首字节），返回内容起始下标与内容长度。
// 短格式(0x00-0x7F)与长格式(0x81-0x84)均支持；不定长(0x80)、越界或溢出一律返回 ok=false。
func berLen(b []byte, pos int) (start int, length int, ok bool) {
	if pos < 0 || pos >= len(b) {
		return 0, 0, false
	}
	first := int(b[pos])
	pos++
	if first < 0x80 {
		length = first
	} else {
		num := first & 0x7f
		if num == 0 || num > 4 || pos+num > len(b) {
			return 0, 0, false
		}
		for i := 0; i < num; i++ {
			length = length<<8 | int(b[pos+i])
		}
		pos += num
	}
	// 先判 length 是否超过整个缓冲区再做加法：32 位构建下 pos+length 可能溢出成
	// 负数绕过 `> len(b)` 检查，随后 b[start:start+length] 直接 panic（恶意长度字段
	// FF FF FF 7F 即可触发）。length > len(b) 在 64 位上等价于原判断，无行为变化。
	if length < 0 || length > len(b) || pos+length > len(b) {
		return 0, 0, false
	}
	return pos, length, true
}

// ldapBindSuccess 按 BER 结构解析 LDAP BindResponse，判断 resultCode 是否为 success(0)。
// 结构：LDAPMessage(0x30) = SEQUENCE{ messageID(0x02), BindResponse(0x61) }，
// BindResponse = SEQUENCE{ resultCode ENUMERATED(0x0A), matchedDN, diagnosticMessage }。
// 每步取值前都先校验长度，输入任意长度都不会越界 panic，异常返回 false。
func ldapBindSuccess(b []byte) bool {
	// 外层 LDAPMessage SEQUENCE
	if len(b) < 2 || b[0] != 0x30 {
		return false
	}
	msgStart, msgLen, ok := berLen(b, 1)
	if !ok || msgLen < 2 {
		return false
	}
	msg := b[msgStart : msgStart+msgLen]
	// messageID INTEGER
	if msg[0] != 0x02 {
		return false
	}
	idStart, idLen, ok := berLen(msg, 1)
	if !ok {
		return false
	}
	body := msg[idStart+idLen:]
	// BindResponse APPLICATION 1
	if len(body) < 2 || body[0] != 0x61 {
		return false
	}
	respStart, respLen, ok := berLen(body, 1)
	if !ok {
		return false
	}
	resp := body[respStart : respStart+respLen]
	// resultCode ENUMERATED，success = 0
	if len(resp) < 1 || resp[0] != 0x0a {
		return false
	}
	codeStart, codeLen, ok := berLen(resp, 1)
	if !ok || codeLen < 1 {
		return false
	}
	return resp[codeStart] == 0x00
}

// ===================== LDAP 匿名可读检测（未授权枚举） =====================

// LdapAnonEnum LDAP 匿名可读检测：匿名 simple bind 成功后，先从 RootDSE 取
// namingContexts，再在 namingContext 上做 subtree 搜索，只有真的翻出
// user/person 条目才告警。属于未授权检测而非口令爆破，-nobr 时也执行。
//
// 防误报判定链条（每一环都必须成立，缺一环就静默 return）：
//  1. TCP/TLS 拨号成功（失败静默，不打 [-] 噪音）；
//  2. 匿名 bind 的 resultCode ∈ {0 success, 5 unauthenticatedBind}，
//     其余（invalidCredentials 等）说明该服务不允许匿名绑定 → 直接退出；
//  3. RootDSE 只用来取 namingContexts 作为搜索 base —— AD/OpenLDAP 默认就允许
//     匿名读 RootDSE，这是正常配置，**本身绝不告警**；
//  4. 必须在 namingContext 上 scope=subtree 搜索 (objectClass=user)/(objectClass=person)
//     且返回 ≥1 条 searchResEntry(APPLICATION 4) 才判定为漏洞；
//  5. 搜索 0 条、响应解析失败、读超时、流损坏 → 全部静默，一条日志都不打。
func LdapAnonEnum(info *common.HostInfo) {
	addr := fmt.Sprintf("%v:%v", info.Host, info.Ports)
	timeout := time.Duration(common.Timeout) * time.Second
	var conn net.Conn
	var err error
	if info.Ports == "636" {
		// LDAPS 走 TLS；扫描场景证书多为自签名，跳过校验才能连上。
		// 不能用 tls.DialWithDialer（它只吃 *net.Dialer，代理拨号注入不进去）：
		// 先用统一拨号层建 TCP（socks5 时代理、否则直连），再做 TLS 握手，
		// 并像 DialWithDialer 一样给握手设 deadline，否则对端半开连接时会挂死。
		raw, derr := common.WrapperTcpWithTimeout("tcp", addr, timeout)
		if derr != nil {
			return
		}
		_ = raw.SetDeadline(time.Now().Add(timeout))
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
		if herr := tc.Handshake(); herr != nil {
			_ = raw.Close()
			return
		}
		_ = raw.SetDeadline(time.Time{}) // 握手完成清掉 deadline，后续读写交给调用方
		conn = tc
	} else {
		conn, err = common.WrapperTcpWithTimeout("tcp", addr, timeout)
	}
	if err != nil {
		return // 连不上：静默（不是漏洞，不打印错误）
	}
	defer conn.Close()

	// 每轮交互前刷新绝对 deadline：读写超时会立刻报错并走静默 return，不会挂死扫描协程
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1) 匿名 simple bind：name 与 password 均为空（RFC 4513 §5.1.2：两者皆空即匿名绑定）
	if _, err = conn.Write(buildLdapBindRequestAnon()); err != nil {
		return
	}
	r := &ldapReader{conn: conn}
	msg, ok := r.next()
	if !ok {
		return // 读不到/读不满一条 LDAPMessage：静默
	}
	code, ok := ldapBindResultCode(msg)
	if !ok || (code != 0 && code != 5) {
		return // 只认 success(0)/unauthenticatedBind(5)，其余 resultCode 一律退出
	}

	// 2) RootDSE：baseObject=""、scope=base(0)、filter=present objectClass，只要 namingContexts
	_ = conn.SetDeadline(time.Now().Add(timeout))
	rootReq := buildLdapSearchRequest(0x02, "", 0, 1, ldapFilterPresent("objectClass"), []string{"namingContexts"})
	if _, err = conn.Write(rootReq); err != nil {
		return
	}
	_, bases, ok := r.readSearch("namingContexts")
	if !ok {
		return // 响应没读全/格式异常：静默，绝不猜测
	}
	if len(bases) == 0 {
		bases = []string{""} // 拿不到 namingContexts 就用空 base 兜底试一次
	}

	// 3) 防误报核心：在 namingContext 上 subtree 搜索用户类对象。
	// 只有真的返回 ≥1 条 searchResEntry 才判定漏洞；0 条就什么都不打印。
	// base 数量封顶 3：AD 的 namingContexts 常含 domain/Configuration/Schema 多个 NC，
	// 多试几个提高召回，同时给单次检测耗时兜底（每个 base 最多 2 次搜索）。
	maxBase := len(bases)
	if maxBase > 3 {
		maxBase = 3
	}
	for i := 0; i < maxBase; i++ {
		base := bases[i]
		for _, oc := range []string{"user", "person"} {
			_ = conn.SetDeadline(time.Now().Add(timeout))
			// scope=subtree(2)、sizeLimit=5；filter 为等值匹配 (objectClass=xxx)。
			// attributes 显式给 objectClass（过滤条件命中的属性必然存在），
			// 避免依赖"空 AttributeSelection"的语义差异，同时把响应体积压到最小。
			req := buildLdapSearchRequest(0x03, base, 2, 5, ldapFilterEquality("objectClass", oc), []string{"objectClass"})
			if _, err = conn.Write(req); err != nil {
				return
			}
			entries, _, ok := r.readSearch("")
			if !ok {
				return // 解析失败一律静默 return，不告警（宁可漏报也不误报）
			}
			if entries >= 1 {
				common.LogSuccess(fmt.Sprintf("[vul] LDAP %v:%v anonymous bind 可匿名读取用户条目 (base=%v, 命中>=%v)",
					info.Host, info.Ports, base, entries))
				return
			}
		}
	}
	// 搜索返回 0 条：什么都不打印，直接返回
}

// buildLdapBindRequestAnon 构造匿名 simple bind（name 为空、password 为空）。
// 直接复用现有 buildLdapBindRequest("", "")：BER 结构与普通口令 bind 完全一致，
// 只是 name/authentication 两个 OCTET STRING 长度为 0，不重复造轮子。
func buildLdapBindRequestAnon() []byte {
	return buildLdapBindRequest("", "")
}

// berEncodeLen 编码 BER 长度字段。
// 现有 buildLdapBindRequest 直接用 byte(len(...))，只在长度 < 128 时成立；
// SearchRequest 带上 baseDN 可能超过 127，必须用长格式(0x81/0x82)，
// 否则服务端按错误边界解包导致漏报。
func berEncodeLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

// berTLV 拼一个 BER TLV（tag + 长度 + 内容）
func berTLV(tag byte, content []byte) []byte {
	l := berEncodeLen(len(content))
	out := make([]byte, 0, 1+len(l)+len(content))
	out = append(out, tag)
	out = append(out, l...)
	return append(out, content...)
}

// berTLVParse 从 b 的 pos 处解析一个 TLV，返回 tag、内容切片、下一个元素下标。
// 越界或长度字段非法一律 ok=false；berLen 已保证 content 不越界，因此不会 panic。
func berTLVParse(b []byte, pos int) (tag byte, content []byte, next int, ok bool) {
	if pos < 0 || pos+1 > len(b) {
		return 0, nil, 0, false
	}
	tag = b[pos]
	start, length, ok := berLen(b, pos+1)
	if !ok {
		return 0, nil, 0, false
	}
	return tag, b[start : start+length], start + length, true
}

// ldapFilterPresent 构造 present 过滤器：BER tag 0x87 + 属性名（RFC 4511 §4.5.1）
func ldapFilterPresent(attr string) []byte {
	return berTLV(0x87, []byte(attr))
}

// ldapFilterEquality 构造 (attr=value) 等值过滤器：[3] AttributeValueAssertion，tag 0xa3
func ldapFilterEquality(attr, value string) []byte {
	inner := append(berTLV(0x04, []byte(attr)), berTLV(0x04, []byte(value))...)
	return berTLV(0xa3, inner)
}

// buildLdapSearchRequest 构造 LDAP SearchRequest（APPLICATION 3，tag 0x63）。
// scope: 0=base、2=subtree；sizeLimit 为服务端最多返回条数；
// filter 必须传入已编码好的 BER Filter 片段（ldapFilterPresent/ldapFilterEquality）；
// attrs 为要返回的属性列表（RootDSE 查询传 ["namingContexts"]，探测搜索传 nil=全部属性）。
func buildLdapSearchRequest(msgID byte, base string, scope byte, sizeLimit byte, filter []byte, attrs []string) []byte {
	var inner []byte
	inner = append(inner, berTLV(0x04, []byte(base))...)      // baseObject LDAPDN
	inner = append(inner, berTLV(0x0a, []byte{scope})...)     // scope ENUMERATED
	inner = append(inner, berTLV(0x0a, []byte{0x00})...)      // derefAliases = neverDerefAliases
	inner = append(inner, berTLV(0x02, []byte{sizeLimit})...) // sizeLimit INTEGER
	inner = append(inner, berTLV(0x02, []byte{0x00})...)      // timeLimit INTEGER（0=不限）
	inner = append(inner, berTLV(0x01, []byte{0x00})...)      // typesOnly BOOLEAN FALSE
	inner = append(inner, filter...)                          // filter
	var sel []byte
	for _, a := range attrs {
		sel = append(sel, berTLV(0x04, []byte(a))...) // AttributeSelection
	}
	inner = append(inner, berTLV(0x30, sel)...)
	op := berTLV(0x63, inner) // SearchRequest [APPLICATION 3]
	return berTLV(0x30, append(berTLV(0x02, []byte{msgID}), op...))
}

// ldapMsgBody 取 LDAPMessage 的 protocolOp（跳过外层 SEQUENCE 与 messageID）。
// 结构：SEQUENCE{ messageID INTEGER, protocolOp }；任一环节非法返回 ok=false。
func ldapMsgBody(msg []byte) (body []byte, ok bool) {
	if len(msg) < 2 || msg[0] != 0x30 {
		return nil, false
	}
	start, length, ok := berLen(msg, 1)
	if !ok {
		return nil, false
	}
	content := msg[start : start+length]
	tag, id, next, ok := berTLVParse(content, 0)
	if !ok || tag != 0x02 || len(id) == 0 || next >= len(content) {
		return nil, false // messageID 缺失或其后没有 protocolOp
	}
	return content[next:], true
}

// ldapOpResult 解析 LDAPResult 类协议操作的 resultCode，用于 BindResponse(0x61)
// 与 SearchResultDone(0x65)：二者内容都是 LDAPResult SEQUENCE，首元素即
// ENUMERATED resultCode（RFC 4511 §4.1.6；本文件既有的 ldapBindSuccess 也是按
// 首元素取的，保持一致）。
func ldapOpResult(body []byte, opTag byte) (code int, ok bool) {
	if len(body) < 2 || body[0] != opTag {
		return 0, false
	}
	_, content, _, ok := berTLVParse(body, 0)
	if !ok || len(content) < 2 {
		return 0, false
	}
	tag, cc, _, ok := berTLVParse(content, 0)
	if !ok || tag != 0x0a || len(cc) == 0 || len(cc) > 4 {
		return 0, false // resultCode 必须是 1~4 字节的 ENUMERATED
	}
	for _, b := range cc {
		code = code<<8 | int(b)
	}
	return code, true
}

// ldapBindResultCode 解析 BindResponse 的 resultCode。
// BER 链路：LDAPMessage(0x30) → messageID(0x02) → BindResponse(0x61)
// → SEQUENCE{ resultCode ENUMERATED(0x0a), matchedDN, diagnosticMessage }。
// 每步都先校验长度，任意输入都不会越界 panic，解析失败返回 ok=false。
func ldapBindResultCode(msg []byte) (code int, ok bool) {
	body, ok := ldapMsgBody(msg)
	if !ok {
		return 0, false
	}
	return ldapOpResult(body, 0x61)
}

// ldapMaxMsgs 单次搜索最多处理的响应条数上限：防止异常服务端无限刷
// SearchResultEntry 把扫描协程拖死。
const ldapMaxMsgs = 256

// ldapMaxMsgLen 单条 LDAPMessage 长度上限（1MB）：超过即判流损坏，
// 既防内存膨胀，也避免按错误边界一直等下去。
const ldapMaxMsgLen = 1 << 20

// ldapReader 按 LDAPMessage 的 BER 边界从连接里切消息。
// 一次 Read 可能带回多条消息、也可能一条消息分多次到达，
// 因此未消费的字节留在 buf 里跨次拼接。
type ldapReader struct {
	conn net.Conn
	buf  []byte
	tmp  [4096]byte
}

// next 返回一条完整 LDAPMessage。
// 读超时、对端关闭、流损坏（首字节非 0x30、长度字段非法、超长）一律 ok=false，
// 由调用方静默处理；所有下标运算都先校验，不会 panic。
func (r *ldapReader) next() (msg []byte, ok bool) {
	for {
		m, rest, st := ldapSplitMsg(r.buf)
		switch st {
		case 1:
			r.buf = rest // rest 与 m 同底层数组但起点在 m 之后，后续 append 不会覆盖 m
			return m, true
		case -1:
			return nil, false // 流损坏
		}
		n, err := r.conn.Read(r.tmp[:])
		if err != nil || n <= 0 {
			return nil, false // 超时/连接关闭：静默
		}
		r.buf = append(r.buf, r.tmp[:n]...)
	}
}

// ldapSplitMsg 从 b 中按 BER 边界切出一条完整 LDAPMessage。
// st=1 已切出（msg=该条消息、rest=剩余字节）；st=0 数据不足需继续读；
// st=-1 流损坏。一次读取里可能有多条消息，由调用方反复调用切分。
func ldapSplitMsg(b []byte) (msg, rest []byte, st int) {
	if len(b) < 2 {
		return nil, b, 0
	}
	if b[0] != 0x30 {
		return nil, b, -1 // 不是 LDAPMessage 起始 tag
	}
	var contentStart, contentLen int
	if b[1] < 0x80 {
		contentStart, contentLen = 2, int(b[1]) // 短格式
	} else {
		num := int(b[1] & 0x7f)
		if num == 0 || num > 4 {
			return nil, b, -1 // 不定长(0x80)或非法长度字节数
		}
		if len(b) < 2+num {
			return nil, b, 0 // 长度字段本身还没读全
		}
		for i := 0; i < num; i++ {
			contentLen = contentLen<<8 | int(b[2+i])
		}
		// 先按上限截断判断再相加：32 位构建下 contentStart+contentLen 可能溢出为
		// 负数，绕过下面两处比较后 b[:total] 会 panic。contentLen 单独与上限比较
		// 即可（上限 1MB，远小于 32 位上溢边界），64 位行为不变。
		if contentLen < 0 || contentLen > ldapMaxMsgLen {
			return nil, b, -1 // 下溢成负数 / 异常大包：判损坏
		}
		contentStart = 2 + num // 长格式
	}
	total := contentStart + contentLen
	if total > len(b) {
		return nil, b, 0 // 内容还没读全
	}
	return b[:total], b[total:], 1
}

// readSearch 读取一次 Search 的全部响应，直到 SearchResultDone(0x65)。
// 返回 entry 条数、wantAttr 属性值（传 "" 则不提取）、是否完整解析成功。
// 一次响应里可能混着多条 SearchResultEntry(0x64) 与 SearchResultReference(0x66)，
// 按 LDAPMessage 边界逐条切分；任何越界/格式异常都 ok=false 静默返回。
func (r *ldapReader) readSearch(wantAttr string) (entries int, vals []string, ok bool) {
	for i := 0; i < ldapMaxMsgs; i++ {
		m, good := r.next()
		if !good {
			return entries, vals, false
		}
		body, good := ldapMsgBody(m)
		if !good || len(body) < 2 {
			return entries, vals, false
		}
		switch body[0] {
		case 0x64: // SearchResultEntry [APPLICATION 4]：真实数据条目
			entries++
			if wantAttr != "" && len(vals) == 0 {
				vals = append(vals, ldapEntryAttrValues(body, wantAttr)...)
			}
		case 0x66: // SearchResultReference [APPLICATION 6]：跨分区引用，跳过继续读
		case 0x65: // SearchResultDone [APPLICATION 5]：终止消息，读出 resultCode
			if _, cok := ldapOpResult(body, 0x65); !cok {
				return entries, vals, false
			}
			return entries, vals, true
		default:
			return entries, vals, false // 意外的协议操作：判失败，静默
		}
	}
	return entries, vals, false // 消息数超上限
}

// ldapEntryAttrValues 从 SearchResultEntry(0x64) 中取出名为 attr 的属性全部值。
// 结构：[APPLICATION 4] SEQUENCE{ objectName, attributes SEQUENCE OF
// PartialAttribute{ type OCTET STRING, vals SET OF OCTET STRING } }。
// 找不到属性返回 nil（不是错误），全程按长度校验，不会 panic。
func ldapEntryAttrValues(body []byte, attr string) (out []string) {
	if len(body) < 2 || body[0] != 0x64 {
		return nil
	}
	_, entry, _, ok := berTLVParse(body, 0)
	if !ok {
		return nil
	}
	// objectName（RootDSE 查询时为空串）
	tag, _, next, ok := berTLVParse(entry, 0)
	if !ok || tag != 0x04 {
		return nil
	}
	tag, attrs, _, ok := berTLVParse(entry, next)
	if !ok || tag != 0x30 {
		return nil
	}
	pos := 0
	for pos < len(attrs) {
		ptag, pa, npos, pok := berTLVParse(attrs, pos)
		if !pok || ptag != 0x30 {
			return out // PartialAttribute 边界异常：返回已取到的部分
		}
		pos = npos // berTLVParse 成功时 npos > pos，必然前进，不会死循环
		ttag, tval, tnext, tok := berTLVParse(pa, 0)
		if !tok || ttag != 0x04 {
			continue
		}
		if string(tval) != attr {
			continue
		}
		vtag, vset, _, vok := berTLVParse(pa, tnext)
		if !vok || vtag != 0x31 {
			return out
		}
		vpos := 0
		for vpos < len(vset) {
			stag, sval, svnext, sok := berTLVParse(vset, vpos)
			if !sok || stag != 0x04 {
				break
			}
			out = append(out, string(sval))
			vpos = svnext
		}
		return out // 目标属性已取到
	}
	return out
}
