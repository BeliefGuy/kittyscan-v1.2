package Plugins

// SQL 拨号统一接入 WrapperTcp（2026-12-04 socks5 代理全链路·第二批）。
//
// 背景：四个 SQL 插件原本都用 sql.Open(driver, dsn)，连接由**驱动内部自己
// net.Dial** —— 绕过 -proxy 直连，socks5 扫内网时这四类爆破全部超时失败，
// 且流量在代理外直连目标 IP。
//
// 做法：只在 socks5 代理时改用各驱动自带的 dialer 钩子，把 TCP 拨号接到
// common.WrapperTcpWithTimeoutCtx（socks5 或直连由其内部决定）；**无代理时
// 直接回落 sql.Open(driverName, dsn)，与改动前逐字一致**。
//
// 各驱动钩子（均已在 go.mod 内，无新增依赖）：
//   - mysql   go-sql-driver/mysql：DSN 用 tcp(...) 网络名 → RegisterDialContext
//     注册同名拨号器（内部有 RWMutex，线程安全；用 sync.Once 只注册一次）
//   - postgres lib/pq：pq.NewConnector(dsn) → Connector.Dialer(d)（导出 setter）
//   - mssql   denisenkom/go-mssqldb：mssql.NewConnector(dsn) → Connector.Dialer 字段
//   - oracle  sijms/go-ora：ora.NewConnector(dsn) → *OracleConnector.Dialer(d)
//
// 三套接口签名不同，统一由 sqlDialer 一个类型实现（pq 还会优先用 DialerContext）。

import (
	"context"
	"database/sql"
	"net"
	"sync"
	"time"

	"github.com/denisenkom/go-mssqldb"
	"github.com/go-sql-driver/mysql"
	"github.com/lib/pq"
	"github.com/shadow1ng/fscan/common"
	ora "github.com/sijms/go-ora/v2"
)

// sqlDialer 实现 mssql.Dialer、pq.Dialer(+pq.DialerContext)、
// go-ora configurations.DialerContext 三套接口，统一委托 WrapperTcp。
type sqlDialer struct{}

func (sqlDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return common.WrapperTcpWithTimeoutCtx(ctx, network, addr, sqlDialTimeout())
}

func (d sqlDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

func (d sqlDialer) DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	return common.WrapperTcpWithTimeoutCtx(context.Background(), network, addr, timeout)
}

// sqlDialTimeout 与各 DSN 里的 timeout 参数一致（BruteTimeout2 秒），
// 避免拨号层与 DSN 层超时不一致造成"拨号已放弃、DSN 还在等"。
func sqlDialTimeout() time.Duration {
	return time.Duration(common.BruteTimeout2) * time.Second
}

// mysql 的 RegisterDialContext 每次调用都会写全局表，爆破循环里没必要反复写。
var registerMySQLDial sync.Once

// openSQL 打开数据库连接（代理感知版），四个 SQL 插件统一从这里走。
//
//	return sql.Open(driverName, dsn)                    // 无代理：与改动前完全一致
//	mysql → RegisterDialContext("tcp", ...) + sql.Open  // 代理：驱动内部拨号改道
//	postgres/mssql/oracle → 各自 Connector 注入 dialer + sql.OpenDB
func openSQL(driverName, dsn string) (*sql.DB, error) {
	if common.Socks5Proxy == "" {
		return sql.Open(driverName, dsn)
	}
	switch driverName {
	case "mysql":
		registerMySQLDial.Do(func() {
			mysql.RegisterDialContext("tcp", func(ctx context.Context, addr string) (net.Conn, error) {
				return common.WrapperTcpWithTimeoutCtx(ctx, "tcp", addr, sqlDialTimeout())
			})
		})
	case "postgres":
		c, err := pq.NewConnector(dsn)
		if err != nil {
			return nil, err
		}
		c.Dialer(sqlDialer{})
		return sql.OpenDB(c), nil
	case "mssql":
		c, err := mssql.NewConnector(dsn)
		if err != nil {
			return nil, err
		}
		c.Dialer = sqlDialer{}
		return sql.OpenDB(c), nil
	case "oracle":
		c := ora.NewConnector(dsn)
		if oc, ok := c.(*ora.OracleConnector); ok {
			oc.Dialer(sqlDialer{})
		}
		return sql.OpenDB(c), nil
	}
	// 未预见的驱动名：退回原路径（四个调用方均为上面四种，实际不会走到）
	return sql.Open(driverName, dsn)
}
