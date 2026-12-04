package Plugins

import (
	"errors"
	"fmt"
	"github.com/shadow1ng/fscan/common"
	"github.com/tomatome/grdp/core"
	"github.com/tomatome/grdp/emission"
	"github.com/tomatome/grdp/glog"
	"github.com/tomatome/grdp/protocol/nla"
	"github.com/tomatome/grdp/protocol/pdu"
	"github.com/tomatome/grdp/protocol/rfb"
	"github.com/tomatome/grdp/protocol/sec"
	"github.com/tomatome/grdp/protocol/t125"
	"github.com/tomatome/grdp/protocol/tpkt"
	"github.com/tomatome/grdp/protocol/x224"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrRdpProtocolBroken 目标的 RDP 协议栈响应不完整（grdp 库内 listener panic 已被捕获）。
// 这类目标无法完成标准 RDP 安全层握手，继续按字典爆破只会重复触发同一错误，
// 因此 worker 收到它后立即停止**该目标**的全部爆破（不是整个扫描）。
var ErrRdpProtocolBroken = errors.New("rdp protocol broken: server response incomplete")

// rdpEmitter grdp 各层 emitter 的公共形状（RecoverWith 由 *emission.Emitter 提升而来，
// 各层内嵌方式不同但方法集一致，用接口约束即可一次性挂载）。
type rdpEmitter interface {
	RecoverWith(emission.RecoveryListener) *emission.Emitter
}

// attachRdpRecovery 给 grdp 各层 emitter 挂恢复器，把库内 listener 的 panic 收敛成
// onPanic 回调，不让它逃逸到进程级。
//
// 为什么必须挂（2026-12-04 实测崩溃，fscan 1.8.4 同栈）：
//   - grdp 的 callListeners 给**每个 listener 单独起一个 goroutine** 执行
//     (emission/emitter.go:200-228)，监听器内部 panic 时调用方无法 recover；
//   - emitter 只有在设置了 recoverer 时才 recover (emitter.go:207-214)，
//     库里从没调用过 RecoverWith → panic 直接让整个扫描进程退出；
//   - 触发点：服务器 GCC 应答里没有 ServerSecurityData 时，mcs.go:408 把 nil 塞进
//     serverData[1]，sec.go:460 判定走标准 RDP 安全层(enableEncryption=true)后
//     调 sendClientRandom()，sec.go:630 `c.ServerSecurityData().ServerRandom`
//     对空指针取偏移 0x10 的字段 → nil pointer dereference（与用户实测栈完全一致）。
//
// 挂载时机：必须在该层任何 Emit 之前（本实现紧随各层构造、首次网络交互之前），
// 使 recoverer 的写入 happens-before 后续 `go func` 派生的监听器 goroutine，不构成数据竞争。
func attachRdpRecovery(onPanic func(error), layers ...rdpEmitter) {
	for _, l := range layers {
		l.RecoverWith(func(event, fn interface{}, err error) {
			onPanic(fmt.Errorf("grdp listener panic(event=%v fn=%v): %v", event, fn, err))
		})
	}
}

type Brutelist struct {
	user string
	pass string
}

func RdpScan(info *common.HostInfo) (tmperr error) {
	if common.IsBrute {
		return
	}

	var wg sync.WaitGroup
	// R3/R4: signal 原为裸 bool —— worker 成功置位(rdp.go 成功分支)、wg.Wait 协程
	// 置位与主协程自旋读三方无任何同步, `-race` 实测构成两对独立 DATA RACE。
	// 改为 atomic.Bool: 写点 Store、自旋读 Load。
	var signal atomic.Bool
	var num = 0
	var all = len(common.Userdict["rdp"]) * len(common.Passwords)
	var mutex sync.Mutex
	// 连续超时判定(2026-09-29, 与其他23个爆破插件对齐): 致命错误立即停、
	// 连续 TimeoutStopThreshold 次超时才停整台、认证拒绝/其他错误清零计数。
	// 非并发安全: 所有 worker 在 mutex 临界区内调用(与读 num 同一把锁)。
	var judge common.ErrJudge
	// brlist 带缓冲（容量=字典项总数）：任一 worker 成功置 signal 后，主协程仍可投递剩余
	// 凭据而不被阻塞，保证 close(brlist) 与 wg.Wait() 在成功/失败两条路径上都能执行到。
	brlist := make(chan Brutelist, all)
	port, _ := strconv.Atoi(info.Ports)

	for i := 0; i < common.BruteThread; i++ {
		wg.Add(1)
		go worker(info.Host, common.Domain, port, &wg, brlist, &signal, &num, all, &mutex, &judge, common.Timeout)
	}

	for _, user := range common.Userdict["rdp"] {
		for _, pass := range common.PassDict("rdp") {
			pass = strings.Replace(pass, "{user}", user, -1)
			brlist <- Brutelist{user, pass}
		}
	}
	close(brlist)
	go func() {
		wg.Wait()
		signal.Store(true) // R4: wg.Wait 后的置位改为原子写
	}()
	// R3: 自旋读用 Load; 每次轮询让步 1ms, 避免原 `for !signal {}` 纯空转
	// 烧满一个 CPU 核。不改变退出条件(成功置位 或 全部 worker 完成), 也不引入
	// 任何超时语义(本循环原本就没有超时)。
	for !signal.Load() {
		time.Sleep(time.Millisecond)
	}

	return tmperr
}

func worker(host, domain string, port int, wg *sync.WaitGroup, brlist chan Brutelist, signal *atomic.Bool, num *int, all int, mutex *sync.Mutex, judge *common.ErrJudge, timeout int64) {
	defer wg.Done()
	for one := range brlist {
		if signal.Load() {
			return
		}
		go incrNum(num, mutex)
		user, pass := one.user, one.pass
		flag, err := RdpConn(host, domain, user, pass, port, timeout)
		// 库内 panic 已被捕获(见 attachRdpRecovery)：该目标协议栈响应不完整，
		// 每次尝试都会走同一条失败路径，立刻停掉这台的剩余爆破，避免空转整本字典。
		if errors.Is(err, ErrRdpProtocolBroken) {
			common.LogError(fmt.Sprintf("[-] rdp %v:%v 协议响应不完整(库内panic已捕获)，停止该目标爆破: %v",
				host, port, err))
			signal.Store(true)
			return
		}
		if flag == true && err == nil {
			var result string
			if domain != "" {
				result = fmt.Sprintf("[vul] RDP %v:%v:%v\\%v %v", host, port, domain, user, pass)
			} else {
				result = fmt.Sprintf("[vul] RDP %v:%v:%v %v", host, port, user, pass)
			}
			common.LogSuccess(result)
			signal.Store(true) // R3: 成功置位改为原子写
			return
		} else {
			// R5: *num 写侧 incrNum 持 mutex, 读侧这里加同一把锁后再读,
			// 消除"worker 无锁读 vs incrNum 持锁写"的数据竞争。
			mutex.Lock()
			cur := *num
			// 连续超时判定与其他爆破插件对齐: 在同一临界区内调 judge
			// (ErrJudge 非并发安全), 致命错误/连续3次超时 → 置 signal 停整台。
			stop := judge.ShouldStop(err)
			mutex.Unlock()
			errlog := fmt.Sprintf("[-] (%v/%v) rdp %v:%v %v %v %v", cur, all, host, port, user, pass, err)
			common.LogError(errlog)
			if stop {
				signal.Store(true)
				return
			}
		}
	}
}

func incrNum(num *int, mutex *sync.Mutex) {
	mutex.Lock()
	*num = *num + 1
	mutex.Unlock()
}

func RdpConn(ip, domain, user, password string, port int, timeout int64) (bool, error) {
	target := fmt.Sprintf("%s:%d", ip, port)
	g := NewClient(target, glog.NONE)
	err := g.Login(domain, user, password, timeout)

	if err == nil {
		return true, nil
	}

	return false, err
}

type Client struct {
	Host string // ip:port
	tpkt *tpkt.TPKT
	x224 *x224.X224
	mcs  *t125.MCSClient
	sec  *sec.Client
	pdu  *pdu.Client
	vnc  *rfb.RFB
}

// glogInit: R1/R2 —— glog.SetLevel/SetLogger 修改的是 grdp glog 包的**全局**
// 变量(level/logger, 见 glog/log.go:29-36), 是给全局打补丁而非给 client 实例配置。
// 并发 worker 每次 NewClient 都调用会形成写-写竞争(`-race` 实测 727 处 DATA RACE
// 里最频繁的两个触发点)。两个函数对本项目而言进程内只需执行一次:
// RdpConn 是唯一 NewClient 调用点且恒传 glog.NONE, Once 收敛与原语义一致。
// happens-before: 所有 glog.Info/Error 读取(含 grdp 库内与其自启协程)都发生在
// 各自 NewClient 的 once.Do 返回之后, 与首次写入构成同步, 不再有并发读写。
// 只改调用侧, 不改 grdp 库源码(模块缓存只读)。
var glogInit sync.Once

func NewClient(host string, logLevel glog.LEVEL) *Client {
	glogInit.Do(func() {
		glog.SetLevel(logLevel)
		logger := log.New(os.Stdout, "", 0)
		glog.SetLogger(logger)
	})
	return &Client{
		Host: host,
	}
}

func (g *Client) Login(domain, user, pwd string, timeout int64) error {
	conn, err := common.WrapperTcpWithTimeout("tcp", g.Host, time.Duration(timeout)*time.Second)
	if err != nil {
		return fmt.Errorf("[dial err] %v", err)
	}
	defer conn.Close()
	// Q1: grdp 全库不调用 SetDeadline，x224/StartNLA 及后续 pdu 读取都是阻塞读，
	// 卡死的目标会让单次尝试无限挂死。连接建立后给底层 conn 设绝对 deadline：
	// grdp 的所有读写（含握手、认证）都会在预算内报错返回。
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	_ = conn.SetDeadline(deadline)
	glog.Info(conn.LocalAddr().String())

	g.tpkt = tpkt.New(core.NewSocketLayer(conn), nla.NewNTLMv2(domain, user, pwd))
	g.x224 = x224.New(g.tpkt)
	g.mcs = t125.NewMCSClient(g.x224)
	g.sec = sec.NewClient(g.mcs)
	g.pdu = pdu.NewClient(g.sec)

	// panic 隔离：见 attachRdpRecovery 注释。panicCh 有缓冲且发送侧带 default，
	// 即使 Login 已返回、库在关闭阶段又触发一次 panic 也不会阻塞监听器 goroutine。
	panicCh := make(chan error, 1)
	attachRdpRecovery(func(e error) {
		select {
		case panicCh <- e:
		default:
		}
	}, g.tpkt, g.x224, g.mcs, g.sec, g.pdu)

	g.sec.SetUser(user)
	g.sec.SetPwd(pwd)
	g.sec.SetDomain(domain)
	//g.sec.SetClientAutoReconnect()

	g.tpkt.SetFastPathListener(g.sec)
	g.sec.SetFastPathListener(g.pdu)
	g.pdu.SetFastPathSender(g.tpkt)

	//g.x224.SetRequestedProtocol(x224.PROTOCOL_SSL)
	//g.x224.SetRequestedProtocol(x224.PROTOCOL_RDP)

	err = g.x224.Connect()
	if err != nil {
		return fmt.Errorf("[x224 connect err] %v", err)
	}
	glog.Info("wait connect ok")
	// Q1: 原 wg.Wait() 无超时：grdp 部分读错误路径（如 recvExtendedHeader/recvData 读失败）
	// 只静默 return、done 事件可能永远不来，单次尝试会永久挂死。改为带剩余预算的 select：
	// 事件正常到达则按原逻辑返回，超时未到则按超时返回，保证在 timeout 内必返回；
	// 不再用 WaitGroup，也避免了"事件永不触发时等待协程泄漏"。
	done := make(chan struct{})
	var doneOnce sync.Once

	g.pdu.On("error", func(e error) {
		err = e
		glog.Error("error", e)
		g.pdu.Emit("done")
	})
	g.pdu.On("close", func() {
		err = errors.New("close")
		glog.Info("on close")
		g.pdu.Emit("done")
	})
	g.pdu.On("success", func() {
		err = nil
		glog.Info("on success")
		g.pdu.Emit("done")
	})
	g.pdu.On("ready", func() {
		glog.Info("on ready")
		g.pdu.Emit("done")
	})
	g.pdu.On("update", func(rectangles []pdu.BitmapData) {
		glog.Info("on update:", rectangles)
	})
	g.pdu.On("done", func() {
		doneOnce.Do(func() {
			close(done)
		})
	})
	select {
	case <-done:
		return err
	case p := <-panicCh:
		// 库内 listener 的 panic 已被 attachRdpRecovery 捕获：协议栈响应不完整，
		// 立刻返回可判定错误而不是干等超时，worker 据此停掉该目标的剩余爆破。
		return fmt.Errorf("%w: %v", ErrRdpProtocolBroken, p)
	case <-time.After(time.Until(deadline)):
		// 超时分支不读 err，避免与事件回调里的 err 写入产生数据竞争
		return fmt.Errorf("[rdp timeout] exceed %vs", timeout)
	}
}
