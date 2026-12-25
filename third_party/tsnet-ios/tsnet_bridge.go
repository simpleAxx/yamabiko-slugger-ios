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
	"net"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"tailscale.com/tsnet"
)

func init() {
	// Keep Go heap strictly bounded inside iOS PacketTunnel's 50 MiB Jetsam ceiling.
	debug.SetMemoryLimit(18 << 20)
	debug.SetGCPercent(20)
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

var (
	mu          sync.Mutex
	srv         *tsnet.Server
	cancelFn    context.CancelFunc
	statusText  = "stopped"
	selfIP      = ""
	peerCount   = 0
	logBuf      []string
	nextConnID  atomic.Int64
	conns       sync.Map // int64 -> net.Conn
	peerIPCache sync.Map // lowercase host -> uint32 (host byte order)
	lastPeerRef time.Time
)

func appendLog(msg string) {
	mu.Lock()
	defer mu.Unlock()
	if len(logBuf) >= 64 {
		logBuf = logBuf[1:]
	}
	logBuf = append(logBuf, msg)
}

func setStatus(s string, ip string, peers int) {
	mu.Lock()
	statusText = s
	if ip != "" {
		selfIP = ip
	}
	peerCount = peers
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
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() {
			myIP = ip.String()
			break
		}
	}
	cnt := 0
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
		if !hasIP4 {
			continue
		}
		if dn := strings.TrimSuffix(strings.ToLower(p.DNSName), "."); dn != "" {
			peerIPCache.Store(dn, ip4)
		}
		if hn := strings.ToLower(strings.TrimSpace(p.HostName)); hn != "" {
			peerIPCache.Store(hn, ip4)
		}
	}
	setStatus("connected", myIP, cnt)
	lastPeerRef = time.Now()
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
		Logf:       func(string, ...any) {},
	}
	ctx, cancel := context.WithCancel(context.Background())

	mu.Lock()
	srv = s
	cancelFn = cancel
	statusText = "connecting"
	selfIP = ""
	peerCount = 0
	mu.Unlock()

	appendLog(fmt.Sprintf("tailscale: connecting (%s)", cfg.Name))

	go func() {
		upCtx, upCancel := context.WithTimeout(ctx, 45*time.Second)
		defer upCancel()
		st, err := s.Up(upCtx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			setStatus("error: "+err.Error(), "", 0)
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
		mu.Unlock()
		appendLog(fmt.Sprintf("tailscale: joined ip=%s peers=%d", curIP, pc))

		ticker := time.NewTicker(30 * time.Second)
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

//export tsnet_stop
func tsnet_stop() {
	mu.Lock()
	s := srv
	c := cancelFn
	srv = nil
	cancelFn = nil
	statusText = "stopped"
	selfIP = ""
	peerCount = 0
	mu.Unlock()

	if c != nil {
		c()
	}
	conns.Range(func(k, v any) bool {
		if nc, ok := v.(net.Conn); ok {
			_ = nc.Close()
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
	}
}

//export tsnet_status_summary
func tsnet_status_summary() *C.char {
	mu.Lock()
	st := statusText
	ip := selfIP
	pc := peerCount
	mu.Unlock()
	if st == "connected" {
		if ip != "" {
			return C.CString(fmt.Sprintf("已入网 %s (%d 节点)", ip, pc))
		}
		return C.CString(fmt.Sprintf("已入网 (%d 节点)", pc))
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
	conns.Store(id, conn)
	return C.longlong(id)
}

//export tsnet_conn_read
func tsnet_conn_read(id C.longlong, buf unsafe.Pointer, maxLen C.int) C.int {
	v, ok := conns.Load(int64(id))
	if !ok {
		return -2
	}
	conn := v.(net.Conn)
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	out := unsafe.Slice((*byte)(buf), int(maxLen))
	n, err := conn.Read(out)
	if n > 0 {
		return C.int(n)
	}
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return 0 // wouldBlock
		}
		if err.Error() == "EOF" {
			return -1
		}
		return -2
	}
	return 0
}

//export tsnet_conn_write
func tsnet_conn_write(id C.longlong, buf unsafe.Pointer, length C.int) C.int {
	v, ok := conns.Load(int64(id))
	if !ok {
		return -1
	}
	conn := v.(net.Conn)
	data := unsafe.Slice((*byte)(buf), int(length))
	n, err := conn.Write(data)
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
	if tc, ok := v.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	}
}

//export tsnet_conn_close
func tsnet_conn_close(id C.longlong) {
	v, ok := conns.LoadAndDelete(int64(id))
	if !ok {
		return
	}
	if conn, ok := v.(net.Conn); ok {
		_ = conn.Close()
	}
}

func main() {}
