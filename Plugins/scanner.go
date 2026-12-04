package Plugins

import (
	"fmt"
	"github.com/shadow1ng/fscan/WebScan"
	"github.com/shadow1ng/fscan/WebScan/lib"
	"github.com/shadow1ng/fscan/common"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// udpDispatchTargets 由"UDP 候选探针"确认并派发的 host:port（2026-12-04 修复
// SNMP 派发断链）。端口扫描只发 TCP，UDP 端口永远判不到"开放"，注册在 PluginMap
// 的 SnmpScan 此前一次都没执行过；现在由 scanner 在派发前用 SnmpProbe 确认，
// 命中才写入本表并派发。identify 读到标记后把服务名判为 snmp（打 (snmp) 后缀
// 并经 ServicePluginKey 直接派发），不再落到 webtitle 分支（UDP 端口打 HTTP 必失败）。
// 写入发生在 AddScan 派发之前，读取在任务 goroutine 内，天然有序；进程内单次扫描，
// 不需要清理。
var udpDispatchTargets sync.Map

func Scan(info common.HostInfo) {
	// 显示扫描模式
	// 端口扫描方式（2026-10-19 用户决定改为默认 SYN 优先）：
	//   -tcp        → 强制 TCP Connect（跳过引擎探测）
	//   默认/-syn   → 先试 SYN 引擎（Windows=Npcap需管理员；Linux=raw socket需root），
	//                 不可用自动降级 TCP Connect 并打印原因，结果语义不变。
	if common.TcpScan {
		if !common.Silent {
			fmt.Println("[*] Scan mode: TCP Connect")
		}
	} else if TrySYNScan() {
		if !common.Silent {
			fmt.Println("[*] Scan mode: SYN")
		}
	} else {
		// Windows: 管理员 + Npcap；Linux: root（逐端口 raw socket）。
		// 失败原因（如 Npcap errbuf）由 synFailHint 补充打印。
		fmt.Println("[-] SYN scan not available, fallback to TCP Connect")
		if synFailHint != "" {
			fmt.Println("    " + synFailHint)
		}
	}

	Hosts, err := common.ParseIP(info.Host, common.HostFile, common.NoHosts)
	if err != nil {
		fmt.Println("len(hosts)==0", err)
		// L4: 目标解析失败(ParseIPErr: 非法 IP/-hf 全为空或全被排除等)属于
		// 用法错误。原实现只打印后 return, 进程退出码仍为 0, 脚本/流水线会把
		// "没有目标可扫"误当成功; 改为以退出码 1 终止(与 common.CheckErr/
		// ParseInput 的用法错误退出码语义一致)。此时扫描尚未开始, 无日志需收尾。
		os.Exit(1)
	}
	lib.Inithttp()
	var ch = make(chan struct{}, common.Threads)
	var wg = sync.WaitGroup{}
	web := strconv.Itoa(common.PORTList["web"])
	ms17010 := strconv.Itoa(common.PORTList["ms17010"])
	if len(Hosts) > 0 || len(common.HostPort) > 0 {
		if common.NoPing == false && len(Hosts) > 1 || common.Scantype == "icmp" {
			Hosts = CheckLive(Hosts, common.Ping)
			if !common.Silent {
				fmt.Println("[*] Icmp alive hosts len is:", len(Hosts))
			}
		}
		if common.Scantype == "icmp" {
			common.LogWG.Wait()
			return
		}
		var AlivePorts []string

		// 已派发 target(ip:port) 集合：onPortFound 由 PortScan 的 results 收集
		// goroutine 串行回调，HostPort 循环在 PortScan 的 wg.Wait() 返回之后执行，
		// 两者存在 happens-before 关系，普通 map 无需加锁。
		// 用于 -hf 中 host:port 与端口扫描结果/重复行之间的去重(S4)。
		dispatched := make(map[string]struct{})

		// 流水线回调：发现一个端口 → 服务识别 / 特殊分支派发
		onPortFound := func(targetIP string) {
			// 记录已派发键(与 AlivePorts/-hf 的 ip:port 格式一致)，供 HostPort 去重
			dispatched[targetIP] = struct{}{}
			sHost, sPort := strings.Split(targetIP, ":")[0], strings.Split(targetIP, ":")[1]
			sInfo := common.HostInfo{Host: sHost, Ports: sPort}
			if common.Scantype == "all" || common.Scantype == "main" {
				switch {
				case sPort == "135":
					// 135/445 不走服务识别 → [port] 行(无服务后缀)在此直接打印
					common.LogSuccess("[port] " + targetIP)
					// 135/445 不走服务识别, 保留原特殊分支逻辑(MS17-010/WMI/RPC)
					AddScan(web, sInfo, &ch, &wg)
					AddScan(sPort, sInfo, &ch, &wg)
					if common.IsWmi {
						AddScan("1000005", sInfo, &ch, &wg)
					}
				case sPort == "445":
					common.LogSuccess("[port] " + targetIP)
					AddScan(web, sInfo, &ch, &wg)
					// 保留 MS17-010 检测的同时补上 SMB 弱口令爆破(PluginMap["445"]=SmbScan);
					// switch 分支互斥
					AddScan(ms17010, sInfo, &ch, &wg)
					AddScan(sPort, sInfo, &ch, &wg)
					// CVE-2020-0796 SmbGhost 纯检测(单连接/无爆破, 成本≈0),
					// 2026-09-29 用户批准自动派发; SmbScan2(双倍爆破)暂不并入, 仍 -m smb2 手动
					AddScan("1000002", sInfo, &ch, &wg)
				default:
					// 服务识别驱动(identify.go): [port] 行由 IdentifyScan 在识别完成后
					// 打印(带 (svc) 后缀, 2026-09-29 输出格式), 此处不再打印;
					// 识别出服务→对应爆破+未授权插件; 识别为 Web 或未识别 → WebTitle
					// + ServicePorts 兜底(每服务 1 个兜底端口)。
					AddScan(IdentifyKey, sInfo, &ch, &wg)
				}
			} else {
				// 非 all/main 不走识别: [port] 行在此打印(原 PortConnect 扫描期打印
				// 后移到派发点, 使 -hf ip:port 目标也输出 [port] 行, 与扫描路径一致)。
				// NoPortScan 模式(webpoc/fingeronly/hostname)未真实探测端口,
				// 与原行为一致不打印(避免对未探测端口声称"开放")。
				if common.Scantype != "webpoc" && common.Scantype != "fingeronly" && common.Scantype != "hostname" {
					common.LogSuccess("[port] " + targetIP)
				}
				scantype := strconv.Itoa(common.PORTList[common.Scantype])
				// -m portscan 的派发键为字面量 "0"(PORTList["portscan"]=0)：
				// PluginMap/PortToPlugin 均查不到 "0"，下发只会给每个开放端口
				// 产生一个空 goroutine，使 Num/End 进度虚增(S2)。portscan 模式
				// 不需要任何插件任务，直接跳过；all/main 走上面的 if 分支不受影响。
				if scantype == "0" {
					return
				}
				AddScan(scantype, sInfo, &ch, &wg)
			}
		}

		// 处理 -hf 中直接指定的 host:port（跳过端口扫描）。抽成闭包的原因：
		// `-m portscan` 的提前返回原本排在本处理**之前**（旧 scanner.go:199-202
		// 先 return、:204 才处理 HostPort），导致 -hf 里的 ip:port / cidr:port 行
		// 被静默吞掉——实测 -m portscan 只出端口扫描到的目标，显式写的目标一个都
		// 不出现且无任何提示；换 -m all 则6 个全出。现在提前返回前先派发一次，
		// 处理完置 common.HostPort = nil，第二次调用为空操作（其余模式行为不变）。
		dispatchHostPort := func() {
			if len(common.HostPort) == 0 {
				return
			}
			for _, hp := range common.HostPort {
				// 与已派发集合去重(S4)：-hf 同时含纯 IP 行(该端口已经端口扫描
				// 下发)与 IP:端口 行、或 -hf 内有重复行时，同一 host:port 只派发
				// 一次。去重键为 ip:port 字符串，与 onPortFound 入参/AlivePorts
				// 格式一致。不在集合中的条目照常派发，单条路径行为不变。
				if _, ok := dispatched[hp]; ok {
					continue
				}
				// -hf 显式写 UDP 端口（如 ip:161）时同样打标：identify 据标打
				// (snmp) 后缀并跳过必然失败的 webtitle，与 UDP 候选派发路径行为
				// 一致（此前该路径显示裸 [port] 且多刷一条 webtitle refused 日志）。
				// 若该端口实际是 TCP 服务，IdentifyService 会先给出服务名，标被忽略。
				if parts := strings.Split(hp, ":"); len(parts) == 2 {
					if p, err := strconv.Atoi(parts[1]); err == nil && common.UDPPorts[p] {
						udpDispatchTargets.Store(hp, struct{}{})
					}
				}
				onPortFound(hp)
			}
			common.HostPort = nil
		}

		if common.Scantype == "webonly" || common.Scantype == "webpoc" || common.Scantype == "fingeronly" {
			AlivePorts = NoPortScan(Hosts, common.Ports)
			// webpoc/fingeronly 需要把算出的目标真正下发, 否则模式空跑(0/0)。
			// webonly 在本版本中存在"算出目标但不下发"的历史bug, 为避免影响
			// 既有行为, 这里不改动它, 只对需要的模式下发。
			if common.Scantype == "webpoc" || common.Scantype == "fingeronly" {
				for _, alivePort := range AlivePorts {
					onPortFound(alivePort)
				}
			}
		} else if common.Scantype == "hostname" {
			common.Ports = "139"
			AlivePorts = NoPortScan(Hosts, common.Ports)
			// 与 webpoc/fingeronly 同款：算出的目标必须真正下发，否则模式空跑(0/0)。
			// 派发键取 PORTList["hostname"]=135 → PluginMap["135"]=Findnet，输出主机名信息
			for _, alivePort := range AlivePorts {
				onPortFound(alivePort)
			}
		} else if len(Hosts) > 0 {

			AlivePorts = PortScan(Hosts, common.Ports, common.Timeout, onPortFound)
			if !common.Silent {
				fmt.Println("[*] alive ports len is:", len(AlivePorts))
			}
			// UDP 候选端口派发（2026-12-04 修复 SNMP 派发断链）：
			// 端口扫描只发 TCP，UDP 端口（如 161）永远判不到"开放" → onFound 不触发
			// → PluginMap 注册的 SnmpScan 从未执行（实测 -h x -p161 -m snmp 得到 0/0，
			// 同一目标改用 -hf 写 ip:161 才能出结果）。
			// 处理方式：对候选端口先做 SNMP 探针（字典前3个团体名 × Timeout/12，
			// 默认约 250ms/个，接受任何合法应答），**命中才派发**，避免给没有 SNMP 的
			// 主机假阳性地打 [port]、也避免每台主机白跑爆破：
			//   · 已知 UDP 端口（common.UDPPorts，当前161）恒定入选；
			//   · 用户显式指定的端口（-p/-pa/-portf）额外入选，每主机最多
			//     common.UDPProbeBudget 个，防止 -p 1-65535 给每台主机塞几千次探测；
			//   · -pn 排除已在 common.UDPCandidates 内生效；与 TCP 结果、-hf 的
			//     ip:port 目标都按 dispatched 去重。
			if cands := common.UDPCandidates(); len(cands) > 0 {
				if common.Socks5Proxy != "" {
					// socks5 代理下 UDP 无法转发（x/net/proxy 不实现 UDP ASSOCIATE）：
					// 跳过并明说，否则每个候选都从本机直连超时，会被误判成"目标没开"。
					// 显式指定端口的 UDP 探测也一并跳过（同样无法经代理探测）。
					var udp []string
					for _, p := range cands {
						if common.UDPPorts[p] {
							udp = append(udp, strconv.Itoa(p))
						}
					}
					if len(udp) > 0 {
						fmt.Printf("[-] socks5 代理下跳过 UDP 服务探测（SOCKS5 需 UDP ASSOCIATE，暂不支持）: %s\n",
							strings.Join(udp, ","))
					}
				} else {
					explicit := common.UserRequestedPorts()
					probeTimeout := time.Duration(common.Timeout) * time.Second / 12
					if probeTimeout < 150*time.Millisecond {
						probeTimeout = 150 * time.Millisecond
					}
					for _, h := range Hosts {
						budget := common.UDPProbeBudget
						for _, p := range cands {
							if !common.UDPPorts[p] {
								if !explicit || budget <= 0 {
									continue
								}
								budget--
							}
							addr := fmt.Sprintf("%v:%v", h, p)
							if _, ok := dispatched[addr]; ok {
								continue
							}
							if !SnmpProbe(h, strconv.Itoa(p), probeTimeout) {
								continue // 探针未命中：不派发、不声称开放
							}
							dispatched[addr] = struct{}{}
							udpDispatchTargets.Store(addr, struct{}{})
							onPortFound(addr)
						}
					}
				}
			}
			if common.Scantype == "portscan" {
				// -m portscan 到此结束前必须先派发 -hf 里显式指定的 host:port，
				// 否则这些目标被静默吞掉（见 dispatchHostPort 注释）。
				dispatchHostPort()
				common.LogWG.Wait()
				return
			}
		}
		// -hf 显式 host:port 的派发。与 `-m portscan` 提前返回前那次共用同一
		// 闭包：那边派发后会把 common.HostPort 置 nil，这里再调用即为空操作；
		// 反之非 portscan 模式只在这里派发一次，行为与改动前一致。
		dispatchHostPort()
	}
	for _, url := range common.Urls {
		info.Url = url
		AddScan(web, info, &ch, &wg)
	}
	wg.Wait()
	common.LogWG.Wait()
	close(common.Results)
	if !common.Silent {
		// M1: 读侧与 common/log.go 的 atomic.LoadInt64 配对, 消除跨文件数据竞争
		fmt.Printf("已完成 %v/%v\n", atomic.LoadInt64(&common.End), atomic.LoadInt64(&common.Num))
	}
}

// StopRequested 是中断停止标志(Ctrl+C/SIGTERM 时由 main 置 1, atomic 读写)。
// 置位后 AddScan 不再派发新任务, 已在途任务继续执行完毕, 由 main 侧有界等待收尾。
var StopRequested int64

// RequestStop 置中断停止标志, 供 main.go 的信号处理协程调用。
func RequestStop() {
	atomic.StoreInt64(&StopRequested, 1)
}

// M1: Num/End 写侧改 atomic.AddInt64, 与读侧(common/log.go 的 atomic.LoadInt64)
// 配对。原先写侧用 Mutex、读侧用 atomic 属于不匹配: 读侧拿不到写侧的锁,
// `-race` 仍会报数据竞争, 32 位构建下写侧也必须原子。
// 经全项目 grep 确认 `Plugins.Mutex` 只在本文件 AddScan 内使用、不保护其他字段,
// 故连同 `var Mutex = &sync.Mutex{}` 一并移除(无其他引用点, 删除不破坏编译)。
// Num 改为在派发时同步自增(原在 goroutine 内): 若留在 goroutine 内, 调度前存在
// "Num 尚未自增而其他任务 End 已追平" 的瞬时空窗, 会让中断收尾的 Num==End 判据
// 提前成立; 派发时自增后, Num==End 严格等价于"所有已派发任务均已执行完毕"。
func AddScan(scantype string, info common.HostInfo, ch *chan struct{}, wg *sync.WaitGroup) {
	// M3: 中断后停止派发新任务——不占并发槽、不计入 Num/End, 避免进度虚增
	if atomic.LoadInt64(&StopRequested) != 0 {
		return
	}
	*ch <- struct{}{}
	wg.Add(1)
	atomic.AddInt64(&common.Num, 1)
	go func() {
		ScanFunc(&scantype, &info)
		atomic.AddInt64(&common.End, 1)
		wg.Done()
		<-*ch
	}()
}

func ScanFunc(name *string, info *common.HostInfo) {
	defer func() {
		if err := recover(); err != nil {
			fmt.Printf("[-] %v:%v scan error: %v\n", info.Host, info.Ports, err)
		}
	}()
	// 非标端口映射到标准端口插件
	pluginName := *name
	if standard, ok := PortToPlugin[pluginName]; ok {
		pluginName = standard
	}
	if fn, ok := PluginMap[pluginName]; ok {
		switch f := fn.(type) {
		case func(*common.HostInfo):
			f(info)
		case func(*common.HostInfo) error:
			f(info)
		case func(*common.HostInfo) (error, []WebScan.CheckDatas):
			f(info)
		}
	}
}
