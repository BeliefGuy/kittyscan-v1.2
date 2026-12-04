package common

import (
	"context"
	"errors"
	"golang.org/x/net/proxy"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// WrapperTcpWithTimeoutCtx 与 WrapperTcpWithTimeout 同语义，但保留 ctx 取消：
//   - 无代理：等价于 (&net.Dialer{Timeout}).DialContext(ctx,...)，与原生逐字一致；
//   - 有 socks5：代理解析/拨号，并桥接 ctx（ctx 取消立即返回，后台那次拨号的
//     结果由收尾 goroutine 关闭，不泄漏 conn）。
//
// 给 http.Transport.DialContext 与 winrm 的连接 pin 用：它们天然带 ctx，
// 而 x/net/proxy 的 Dialer 不带。
func WrapperTcpWithTimeoutCtx(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	if Socks5Proxy == "" {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, address)
	}
	dialer, err := Socks5Dailer(&net.Dialer{Timeout: timeout})
	if err != nil {
		return nil, err
	}
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, e := dialer.Dial(network, address)
		ch <- result{c, e}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// EnableGlobalHTTPProxy 把 http.DefaultTransport 换成"拨号走 SOCKS5"的副本。
//
// 必要性：activemq / elasticsearch / rabbitmq / svn / tomcat / weblogic 等插件
// 自建的 &http.Client{} 都是 Transport==nil，会回落到 http.DefaultTransport，
// 而 Go 原生 DefaultTransport 只认 HTTP_PROXY 环境变量、不认 -proxy —— 不改它
// 这些 HTTP 流量就绕过代理直连（内网目标不可达 + 代理外泄漏流量）。
//
// 只在 Parse 里检测到 socks5:// 时调用一次；**未设代理时 DefaultTransport 保持
// Go 原生实现，行为零变化**。WebScan 自己的 Transport（InitHttpClient）不走这里，
// 互不影响。
func EnableGlobalHTTPProxy() error {
	// 先探活一次代理配置（地址/方案错误要在参数阶段就报，而不是首个请求才失败）
	if _, err := Socks5Dailer(&net.Dialer{Timeout: 10 * time.Second}); err != nil {
		return err
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	tr := base.Clone()
	// 出口已由 DialContext 走 SOCKS5；保留 ProxyFromEnvironment 会与
	// HTTP_PROXY 环境变量叠成两级代理，这里显式清掉。
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return WrapperTcpWithTimeoutCtx(ctx, network, addr, 10*time.Second)
	}
	http.DefaultTransport = tr
	return nil
}

func WrapperTcpWithTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	return WrapperTCP(network, address, d)
}

func WrapperTCP(network, address string, forward *net.Dialer) (net.Conn, error) {
	//get conn
	var conn net.Conn
	if Socks5Proxy == "" {
		var err error
		conn, err = forward.Dial(network, address)
		if err != nil {
			return nil, err
		}
	} else {
		dailer, err := Socks5Dailer(forward)
		if err != nil {
			return nil, err
		}
		conn, err = dailer.Dial(network, address)
		if err != nil {
			return nil, err
		}
	}
	return conn, nil

}

func Socks5Dailer(forward *net.Dialer) (proxy.Dialer, error) {
	proxyAddr := Socks5Proxy
	var auth *proxy.Auth

	// 处理不同格式的代理地址
	if strings.Contains(proxyAddr, "://") {
		// 完整URL格式: socks5://user:pass@host:port 或 socks5://host:port
		u, err := url.Parse(proxyAddr)
		if err != nil {
			return nil, err
		}
		if strings.ToLower(u.Scheme) != "socks5" {
			return nil, errors.New("Only support socks5")
		}
		proxyAddr = u.Host
		if u.User.String() != "" {
			auth = &proxy.Auth{
				User:     u.User.Username(),
				Password: "",
			}
			if password, ok := u.User.Password(); ok {
				auth.Password = password
			}
		}
	} else if !strings.Contains(proxyAddr, ":") {
		// 纯端口号格式: 1080
		proxyAddr = "127.0.0.1:" + proxyAddr
	}
	// host:port 格式直接使用

	var dailer proxy.Dialer
	var err error
	if auth != nil {
		dailer, err = proxy.SOCKS5("tcp", proxyAddr, auth, forward)
	} else {
		dailer, err = proxy.SOCKS5("tcp", proxyAddr, nil, forward)
	}

	if err != nil {
		return nil, err
	}
	return dailer, nil
}
