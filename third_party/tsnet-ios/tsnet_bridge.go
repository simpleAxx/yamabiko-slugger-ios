// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/tsnet"
)

const (
	tsConnReadBufCap    = 64 * 1024
	tsConnCompactThresh = 32 * 1024
)

func init() {
	// Default shared Go heap cap; yamabiko_start refines dynamically via os_proc_available_memory().
	debug.SetMemoryLimit(30 << 20)
	debug.SetGCPercent(100)
	enforceDarwinInterfaceBinding()
}

func enforceDarwinInterfaceBinding() {
	noopLog := func(string, ...any) {}
	netns.SetEnabled(true)
	netns.SetDisableBindConnToInterface(noopLog, false)
	netns.SetDisableBindConnToInterfaceAppleExt(noopLog, false)
	netns.SetBindToInterfaceByRoute(noopLog, false)
}

func isPhysicalIfName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, p := range []string{"utun", "lo", "awdl", "llw", "anpi", "ipsec", "bridge", "ap"} {
		if strings.HasPrefix(n, p) {
			return false
		}
	}
	return true
}

func shouldLogTsnetLine(msg string) bool {
	lo := strings.ToLower(msg)
	for _, kw := range []string{
		"netcheck", "endpoints changed", "magicsock: disco", "active", "derp",
		"ipv6", "portmap", "defaultroute", "bindconn", "udp4", "udp6",
		"stun", "relay", "direct",
	} {
		if strings.Contains(lo, kw) {
			return true
		}
	}
	return false
}

type startPayload struct {
	Name          string   `json:"name"`
	AuthKey       string   `json:"auth_key"`
	ControlURL    string   `json:"control_url"`
	Hostname      string   `json:"hostname"`
	TailnetDomain string   `json:"tailnet_domain"`
	Routes        []string `json:"routes"`
	ExitNode      string   `json:"exit_node"`
	Ephemeral     bool     `json:"ephemeral"`
	AcceptRoutes  bool     `json:"accept_routes"`
	StateDir      string   `json:"state_dir"`
}

type tsStreamConn struct {
	id     int64
	conn   net.Conn
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	head   int
	eof    bool
	err    error
	closed bool
}

func newTSStreamConn(id int64, conn net.Conn) *tsStreamConn {
	c := &tsStreamConn{id: id, conn: conn}
	c.cond = sync.NewCond(&c.mu)
	go c.readLoop()
	return c
}

func (c *tsStreamConn) unreadLenLocked() int {
	return len(c.buf) - c.head
}

func (c *tsStreamConn) readLoop() {
	tmp := make([]byte, 16384)
	for {
		c.mu.Lock()
		for !c.closed && c.unreadLenLocked() >= tsConnReadBufCap {
			c.cond.Wait()
		}
		if c.closed {
			c.mu.Unlock()
			return
		}
		c.mu.Unlock()

		n, err := c.conn.Read(tmp)
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		changed := false
		if n > 0 {
			if c.head == len(c.buf) {
				c.buf = c.buf[:0]
				c.head = 0
			} else if c.head >= tsConnCompactThresh {
				rem := copy(c.buf, c.buf[c.head:])
				c.buf = c.buf[:rem]
				c.head = 0
			}
			c.buf = append(c.buf, tmp[:n]...)
			changed = true
		}
		if err != nil {
			if err == io.EOF {
				c.eof = true
			} else if c.err == nil {
				c.err = err
			}
			changed = true
		}
		c.mu.Unlock()
		if changed {
			tsNotifyEvent(c.id)
		}
		if err != nil {
			return
		}
	}
}

func (c *tsStreamConn) readNB(out []byte) (rem int, code int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	avail := c.unreadLenLocked()
	if avail > 0 {
		take := len(out)
		if take > avail {
			take = avail
		}
		copy(out[:take], c.buf[c.head:c.head+take])
		c.head += take
		if c.head == len(c.buf) {
			c.buf = c.buf[:0]
			c.head = 0
		} else if c.head >= tsConnCompactThresh {
			r := copy(c.buf, c.buf[c.head:])
			c.buf = c.buf[:r]
			c.head = 0
		}
		rem = c.unreadLenLocked()
		if rem < tsConnReadBufCap {
			c.cond.Signal()
		}
		return rem, take
	}
	if c.eof {
		return 0, -1
	}
	if c.err != nil || c.closed {
		return 0, -2
	}
	return 0, 0
}

func (c *tsStreamConn) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.buf = nil
	c.head = 0
	c.cond.Broadcast()
	c.mu.Unlock()
	_ = c.conn.Close()
}

var (
	mu               sync.Mutex
	readyCond        = sync.NewCond(&mu)
	srv              *tsnet.Server
	cancelFn         context.CancelFunc
	statusText       = "stopped"
	selfIP           = ""
	selfRelay        = ""
	peerCount        = 0
	directPeerCount  = 0
	relayPeerCount   = 0
	sampleDirectAddr = ""
	defaultIfName    = ""
	defaultIfIndex   = 0
	lastPeerMode     = make(map[string]string)
	logBuf           []string
	nextConnID       atomic.Int64
	conns            sync.Map // int64 -> *tsStreamConn
	peerIPCache      sync.Map // lowercase host -> uint32 (host byte order)
	lastPeerRef      time.Time

	tsEvMu    sync.Mutex
	tsEvCond  = sync.NewCond(&tsEvMu)
	tsEvQueue []int64
	tsEvSet   = make(map[int64]struct{})
	tsEvStop  bool
)

func tsNotifyEvent(id int64) {
	tsEvMu.Lock()
	if tsEvStop {
		tsEvMu.Unlock()
		return
	}
	if _, exists := tsEvSet[id]; !exists {
		tsEvSet[id] = struct{}{}
		tsEvQueue = append(tsEvQueue, id)
		tsEvCond.Signal()
	}
	tsEvMu.Unlock()
}

func appendLog(msg string) {
	mu.Lock()
	defer mu.Unlock()
	if len(logBuf) >= 128 {
		logBuf = logBuf[1:]
	}
	logBuf = append(logBuf, msg)
}

func setStatus(s string, ip string, peers int, relay string, directCnt int, relayCnt int, sampleDirect string) {
	mu.Lock()
	statusText = s
	if ip != "" {
		selfIP = ip
	}
	peerCount = peers
	if relay != "" {
		selfRelay = relay
	}
	directPeerCount = directCnt
	relayPeerCount = relayCnt
	sampleDirectAddr = sampleDirect
	readyCond.Broadcast()
	mu.Unlock()
}

func ipv4ToUint32(addr netip.Addr) (uint32, bool) {
	if !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), true
}

func refreshPeersLocked(s *tsnet.Server) {
	lc, err := s.LocalClient()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil || st == nil {
		return
	}
	myIP := ""
	myRelay := ""
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() {
			myIP = ip.String()
			break
		}
	}
	if st.Self != nil {
		myRelay = strings.TrimSpace(st.Self.Relay)
	}
	mu.Lock()
	prevRelay := selfRelay
	prevSelfIP := selfIP
	mu.Unlock()
	if myRelay != "" && (myRelay != prevRelay || (myIP != "" && myIP != prevSelfIP)) {
		appendLog(fmt.Sprintf("tailscale: self ip=%s home-derp=%s", myIP, myRelay))
	}

	cnt := 0
	directCnt := 0
	relayCnt := 0
	sampleDirect := ""
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		cnt++
		var ip4 uint32
		hasIP4 := false
		for _, ip := range p.TailscaleIPs {
			if v, ok := ipv4ToUint32(ip); ok {
				ip4 = v
				hasIP4 = true
				break
			}
		}
		if hasIP4 {
			if dn := strings.TrimSuffix(strings.ToLower(p.DNSName), "."); dn != "" {
				peerIPCache.Store(dn, ip4)
			}
			if hn := strings.ToLower(strings.TrimSpace(p.HostName)); hn != "" {
				peerIPCache.Store(hn, ip4)
			}
		}

		peerLabel := strings.TrimSpace(p.HostName)
		if peerLabel == "" {
			peerLabel = strings.TrimSuffix(strings.TrimSpace(p.DNSName), ".")
		}
		if peerLabel == "" {
			peerLabel = "peer"
		}
		curAddr := strings.TrimSpace(p.CurAddr)
		relay := strings.TrimSpace(p.Relay)
		mode := ""
		if curAddr != "" {
			directCnt++
			if sampleDirect == "" || p.Active {
				sampleDirect = curAddr
			}
			mode = "direct " + curAddr
		} else if relay != "" {
			relayCnt++
			mode = "relay (" + relay + ")"
		}
		if mode != "" {
			mu.Lock()
			if lastPeerMode[peerLabel] != mode {
				lastPeerMode[peerLabel] = mode
				mu.Unlock()
				appendLog(fmt.Sprintf("tailscale: peer %s -> %s", peerLabel, mode))
			} else {
				mu.Unlock()
			}
		}
	}
	setStatus("connected", myIP, cnt, myRelay, directCnt, relayCnt, sampleDirect)
	mu.Lock()
	lastPeerRef = time.Now()
	mu.Unlock()
}

//export tsnet_set_default_interface
func tsnet_set_default_interface(ifNameC *C.char, ifIndex C.int) {
	ifName := ""
	if ifNameC != nil {
		ifName = strings.TrimSpace(C.GoString(ifNameC))
	}
	idx := int(ifIndex)
	if ifName == "" && idx > 0 {
		if ifc, err := net.InterfaceByIndex(idx); err == nil && ifc != nil {
			ifName = ifc.Name
		}
	}
	if !isPhysicalIfName(ifName) {
		return
	}
	if idx <= 0 {
		if ifc, err := net.InterfaceByName(ifName); err == nil && ifc != nil {
			idx = ifc.Index
		}
	}
	enforceDarwinInterfaceBinding()
	netmon.UpdateLastKnownDefaultRouteInterface(ifName)

	mu.Lock()
	changed := (ifName != defaultIfName || idx != defaultIfIndex)
	defaultIfName = ifName
	defaultIfIndex = idx
	s := srv
	mu.Unlock()

	if changed {
		appendLog(fmt.Sprintf("tailscale: bind physical if=%s idx=%d", ifName, idx))
	}
	if s != nil {
		go refreshPeersLocked(s)
	}
}

//export tsnet_start
func tsnet_start(cfgJSON *C.char) *C.char {
	if cfgJSON == nil {
		return C.CString("empty config")
	}
	var cfg startPayload
	if err := json.Unmarshal([]byte(C.GoString(cfgJSON)), &cfg); err != nil {
		return C.CString(err.Error())
	}
	tsnet_stop()

	tsEvMu.Lock()
	tsEvStop = false
	tsEvQueue = tsEvQueue[:0]
	clear(tsEvSet)
	tsEvMu.Unlock()

	enforceDarwinInterfaceBinding()
	mu.Lock()
	ifName := defaultIfName
	mu.Unlock()
	if ifName != "" {
		netmon.UpdateLastKnownDefaultRouteInterface(ifName)
	}

	hostname := strings.TrimSpace(cfg.Hostname)
	if hostname == "" {
		hostname = "yamabiko-ios"
	}
	s := &tsnet.Server{
		Hostname:   hostname,
		AuthKey:    strings.TrimSpace(cfg.AuthKey),
		ControlURL: strings.TrimSpace(cfg.ControlURL),
		Dir:        strings.TrimSpace(cfg.StateDir),
		Ephemeral:  cfg.Ephemeral,
		Logf: func(format string, args ...any) {
			msg := strings.TrimSpace(fmt.Sprintf(format, args...))
			if msg == "" || !shouldLogTsnetLine(msg) {
				return
			}
			if len(msg) > 220 {
				msg = msg[:220]
			}
			appendLog("tsnet: " + msg)
		},
	}
	ctx, cancel := context.WithCancel(context.Background())

	mu.Lock()
	srv = s
	cancelFn = cancel
	statusText = "connecting"
	selfIP = ""
	selfRelay = ""
	peerCount = 0
	directPeerCount = 0
	relayPeerCount = 0
	sampleDirectAddr = ""
	lastPeerMode = make(map[string]string)
	readyCond.Broadcast()
	mu.Unlock()

	if ifName != "" {
		appendLog(fmt.Sprintf("tailscale: connecting (%s, if=%s)", cfg.Name, ifName))
	} else {
		appendLog(fmt.Sprintf("tailscale: connecting (%s)", cfg.Name))
	}

	go func() {
		upCtx, upCancel := context.WithTimeout(ctx, 45*time.Second)
		defer upCancel()
		st, err := s.Up(upCtx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			setStatus("error: "+err.Error(), "", 0, "", 0, 0, "")
			appendLog("tailscale: join failed: " + err.Error())
			return
		}
		ipStr := ""
		if st != nil {
			for _, ip := range st.TailscaleIPs {
				if ip.Is4() {
					ipStr = ip.String()
					break
				}
			}
		}
		refreshPeersLocked(s)
		mu.Lock()
		pc := peerCount
		if ipStr != "" && selfIP == "" {
			selfIP = ipStr
		}
		curIP := selfIP
		curRelay := selfRelay
		mu.Unlock()
		if curRelay != "" {
			appendLog(fmt.Sprintf("tailscale: joined ip=%s peers=%d home-derp=%s", curIP, pc, curRelay))
		} else {
			appendLog(fmt.Sprintf("tailscale: joined ip=%s peers=%d", curIP, pc))
		}

		go func() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
				refreshPeersLocked(s)
			}
		}()

		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshPeersLocked(s)
			}
		}
	}()

	return C.CString("")
}

//export tsnet_wait_ready
func tsnet_wait_ready(timeoutMs C.int) C.int {
	if timeoutMs <= 0 {
		timeoutMs = 15000
	}
	timedOut := false
	timer := time.AfterFunc(time.Duration(timeoutMs)*time.Millisecond, func() {
		mu.Lock()
		timedOut = true
		readyCond.Broadcast()
		mu.Unlock()
	})
	defer timer.Stop()

	mu.Lock()
	defer mu.Unlock()
	for !timedOut {
		if statusText == "connected" && srv != nil {
			return 1
		}
		if statusText == "stopped" || strings.HasPrefix(statusText, "error:") {
			return 0
		}
		readyCond.Wait()
	}
	return 0
}

//export tsnet_stop
func tsnet_stop() {
	mu.Lock()
	s := srv
	c := cancelFn
	srv = nil
	cancelFn = nil
	statusText = "stopped"
	selfIP = ""
	selfRelay = ""
	peerCount = 0
	directPeerCount = 0
	relayPeerCount = 0
	sampleDirectAddr = ""
	lastPeerMode = make(map[string]string)
	readyCond.Broadcast()
	mu.Unlock()

	tsEvMu.Lock()
	tsEvStop = true
	tsEvQueue = tsEvQueue[:0]
	clear(tsEvSet)
	tsEvCond.Broadcast()
	tsEvMu.Unlock()

	if c != nil {
		c()
	}
	conns.Range(func(k, v any) bool {
		if sc, ok := v.(*tsStreamConn); ok {
			sc.close()
		}
		conns.Delete(k)
		return true
	})
	peerIPCache.Range(func(k, _ any) bool {
		peerIPCache.Delete(k)
		return true
	})
	if s != nil {
		_ = s.Close()
		debug.FreeOSMemory()
	}
}

//export tsnet_status_summary
func tsnet_status_summary() *C.char {
	mu.Lock()
	st := statusText
	ip := selfIP
	relay := selfRelay
	pc := peerCount
	dc := directPeerCount
	sd := sampleDirectAddr
	mu.Unlock()
	if st == "connected" {
		base := "已入网"
		if ip != "" {
			base = "已入网 " + ip
		}
		if dc > 0 {
			if sd != "" {
				return C.CString(fmt.Sprintf("%s · 直连 %d (%s)", base, dc, sd))
			}
			return C.CString(fmt.Sprintf("%s · 直连 %d", base, dc))
		}
		if relay != "" {
			return C.CString(fmt.Sprintf("%s · 中继 (%s) (%d 节点)", base, relay, pc))
		}
		return C.CString(fmt.Sprintf("%s (%d 节点)", base, pc))
	}
	if st == "connecting" {
		return C.CString("正在入网…")
	}
	if st == "stopped" {
		return C.CString("")
	}
	return C.CString(st)
}

//export tsnet_pop_logs
func tsnet_pop_logs() *C.char {
	mu.Lock()
	if len(logBuf) == 0 {
		mu.Unlock()
		return C.CString("")
	}
	out := strings.Join(logBuf, "\n")
	logBuf = nil
	mu.Unlock()
	return C.CString(out)
}

//export tsnet_lookup_ipv4
func tsnet_lookup_ipv4(hostC *C.char) C.uint32_t {
	if hostC == nil {
		return 0
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(C.GoString(hostC))), ".")
	if host == "" {
		return 0
	}
	if v, ok := peerIPCache.Load(host); ok {
		return C.uint32_t(v.(uint32))
	}
	if short, _, ok := strings.Cut(host, "."); ok {
		if v, ok2 := peerIPCache.Load(short); ok2 {
			return C.uint32_t(v.(uint32))
		}
	}
	mu.Lock()
	s := srv
	shouldRef := time.Since(lastPeerRef) > 10*time.Second
	mu.Unlock()
	if s != nil && shouldRef {
		go refreshPeersLocked(s)
	}
	return 0
}

//export tsnet_dial_tcp
func tsnet_dial_tcp(addrC *C.char, timeoutMs C.int) C.longlong {
	if addrC == nil {
		return -1
	}
	mu.Lock()
	s := srv
	mu.Unlock()
	if s == nil {
		return -1
	}
	addr := strings.TrimSpace(C.GoString(addrC))
	t := time.Duration(timeoutMs) * time.Millisecond
	if t <= 0 {
		t = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", addr)
	if err != nil {
		appendLog("tailscale: dial failed " + addr + ": " + err.Error())
		return -1
	}
	id := nextConnID.Add(1)
	sc := newTSStreamConn(id, conn)
	conns.Store(id, sc)
	return C.longlong(id)
}

//export tsnet_conn_read_nb
func tsnet_conn_read_nb(id C.longlong, buf unsafe.Pointer, maxLen C.int, outRem *C.int) C.int {
	if buf == nil || maxLen <= 0 {
		if outRem != nil {
			*outRem = 0
		}
		return -2
	}
	v, ok := conns.Load(int64(id))
	if !ok {
		if outRem != nil {
			*outRem = 0
		}
		return -2
	}
	c := v.(*tsStreamConn)
	out := unsafe.Slice((*byte)(buf), int(maxLen))
	rem, code := c.readNB(out)
	if outRem != nil {
		*outRem = C.int(rem)
	}
	return C.int(code)
}

//export tsnet_wait_events
func tsnet_wait_events(outIDs *C.longlong, maxIDs C.int, timeoutMs C.int) C.int {
	if outIDs == nil || maxIDs <= 0 {
		return -1
	}
	timedOut := false
	var timer *time.Timer
	tsEvMu.Lock()
	if !tsEvStop && len(tsEvQueue) == 0 && timeoutMs > 0 {
		timer = time.AfterFunc(time.Duration(timeoutMs)*time.Millisecond, func() {
			tsEvMu.Lock()
			timedOut = true
			tsEvCond.Broadcast()
			tsEvMu.Unlock()
		})
	}
	for !tsEvStop && len(tsEvQueue) == 0 && !timedOut {
		tsEvCond.Wait()
	}
	if timer != nil {
		timer.Stop()
	}
	if tsEvStop && len(tsEvQueue) == 0 {
		tsEvMu.Unlock()
		return -1
	}
	n := len(tsEvQueue)
	if n > int(maxIDs) {
		n = int(maxIDs)
	}
	dst := unsafe.Slice(outIDs, int(maxIDs))
	for i := 0; i < n; i++ {
		id := tsEvQueue[i]
		dst[i] = C.longlong(id)
		delete(tsEvSet, id)
	}
	rem := copy(tsEvQueue, tsEvQueue[n:])
	tsEvQueue = tsEvQueue[:rem]
	tsEvMu.Unlock()
	return C.int(n)
}

//export tsnet_conn_write
func tsnet_conn_write(id C.longlong, buf unsafe.Pointer, length C.int) C.int {
	if buf == nil || length <= 0 {
		return 0
	}
	v, ok := conns.Load(int64(id))
	if !ok {
		return -1
	}
	c := v.(*tsStreamConn)
	data := unsafe.Slice((*byte)(buf), int(length))
	n, err := c.conn.Write(data)
	if err != nil {
		return -1
	}
	return C.int(n)
}

//export tsnet_conn_close_write
func tsnet_conn_close_write(id C.longlong) {
	v, ok := conns.Load(int64(id))
	if !ok {
		return
	}
	c := v.(*tsStreamConn)
	if tc, ok := c.conn.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	}
}

//export tsnet_conn_close
func tsnet_conn_close(id C.longlong) {
	v, ok := conns.LoadAndDelete(int64(id))
	if !ok {
		return
	}
	if c, ok := v.(*tsStreamConn); ok {
		c.close()
	}
}

func main() {}
