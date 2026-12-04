package Plugins

import (
	"fmt"
	"github.com/hirochachacha/go-smb2"
	"github.com/shadow1ng/fscan/common"
	"strings"
	"time"
)

// SmbNullEnum SMB 空会话（匿名/guest）共享枚举 —— 属于未授权检测而非口令爆破，
// 由 SmbScan 在 IsBrute 判断之前调用，因此 -nobr（仅做漏洞检测）时同样执行，
// 语义对齐 ftp.go 的匿名访问检测。
//
// 防误报：只有"真的列出共享名"才告警。拨号失败、会话建立失败（空会话被禁）、
// 枚举共享失败、枚举到 0 条，一律静默 return，不打印任何 [-] 日志——
// "服务端关闭空会话"是正常加固配置，刷成日志只会制造噪音。
// 连接与会话全部由 defer 关闭（Logoff 先于 conn.Close 执行），任何分支都不泄漏；
// 本函数不做任何下标运算，也没有可 panic 的路径。
func SmbNullEnum(info *common.HostInfo) {
	// 依次用 空用户、guest 两种"无有效凭据"身份尝试，命中即止。
	// go-smb2 v1.1.0 的 Dialer 明确拒绝空用户名（client.go: "Anonymous account is
	// not supported yet. Use guest account instead"），所以真正的枚举路径是
	// guest/空密码（经典空会话姿势）；保留空用户一次是为了语义完整且对库版本不敏感。
	// 每次尝试都在 smbNullShares 内部新建一条 TCP 连接：go-smb2 不支持在同一条
	// 连接上建立第二个会话（client.go Dial 注释），重试必须换连接。
	for _, user := range []string{"", "guest"} {
		names, ok := smbNullShares(info, user)
		if !ok || len(names) == 0 {
			continue // 枚举失败或没共享：静默，不告警
		}
		common.LogSuccess(fmt.Sprintf("[vul] SMB %v:445 null session 可枚举共享 (%v)",
			info.Host, strings.Join(names, ",")))
		return
	}
	// 全部失败：什么都不打印
}

// smbNullShares 用 (user, 空密码) 建立 SMB2 会话并枚举共享名，
// 返回 (共享名列表, 是否成功完成枚举)。
// 每一步失败都静默返回 (nil, false)：不打印错误、不 panic、连接/会话一定关闭。
func smbNullShares(info *common.HostInfo, user string) ([]string, bool) {
	conn, err := common.WrapperTcpWithTimeout("tcp", fmt.Sprintf("%v:445", info.Host),
		time.Duration(common.Timeout)*time.Second)
	if err != nil {
		return nil, false // 连不上：静默
	}
	defer conn.Close()
	// go-smb2 不会给调用方传入的 conn 设 deadline（同 smb2.go 的 Q1 注释），
	// 半开连接会让 Dial/ListSharenames 无限挂死；拨号后立即设绝对 deadline，
	// 本次全部 SMB2 读写都会在 common.Timeout 内报错返回。
	_ = conn.SetDeadline(time.Now().Add(time.Duration(common.Timeout) * time.Second))

	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: user, Password: ""}}
	s, err := d.Dial(conn)
	if err != nil {
		return nil, false // 认证失败（空会话被禁/账号不可用）：静默
	}
	defer s.Logoff() // LIFO：先注销会话，再由外层 defer 关闭 TCP 连接
	names, err := s.ListSharenames()
	if err != nil {
		return nil, false // 枚举共享失败：静默
	}
	return names, true
}
