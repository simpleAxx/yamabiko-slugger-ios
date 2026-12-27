// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/AFK-in-RL/yamabiko/mobile"
	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/channel"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
)

const (
	ybMaxOutQueue       = 1024
	ybMaxPktPoolBytes   = 2048
	ybConnReadBufCap    = 64 * 1024
	ybConnCompactThresh = 32 * 1024
	ybOriginNICID       = 1
)

type ybStartPayload struct {
	Name        string `json:"name"`
	Server      string `json:"server"`
	PSKHex      string `json:"psk_hex"`
	TunAddr     string `json:"tun_addr"`
	TunMTU      int    `json:"tun_mtu"`
	Paths       int    `json:"paths"`
	PortHop     string `json:"port_hop"`
	ObfsEnabled bool   `json:"obfs_enabled"`
	ObfsPrefix  string `json:"obfs_prefix"`
	Look        string `json:"look"`
	LookName    string `json:"look_name"`
	FECEnabled  bool   `json:"fec_enabled"`
	MaxWire     int    `json:"max_wire"`
	AllowHTTP3  bool   `json:"allow_http3"`
	MemLimitMB  int    `json:"mem_limit_mb"`
	RemoteDNS   string `json:"remote_dns"`
	StateDir    string `json:"state_dir"`
	MeshOnly    bool   `json:"mesh_only"`
	MeshEnabled bool   `json:"mesh_enabled"`
}

// ybStreamConn wraps a lazy-originator net.Conn with a single bounded 64 KiB Go buffer.
// Swift holds zero per-connection buffer and zero per-connection blocked threads.
type ybStreamConn struct {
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

func newYBStreamConn(id int64, conn net.Conn) *ybStreamConn {
	c := &ybStreamConn{
		id:   id,
		conn: conn,
	}
	c.cond = sync.NewCond(&c.mu)
	go c.readLoop()
	return c
}

func (c *ybStreamConn) unreadLenLocked() int {
	return len(c.buf) - c.head
}

func (c *ybStreamConn) readLoop() {
	tmp := make([]byte, 16384)
	for {
		c.mu.Lock()
		for !c.closed && c.unreadLenLocked() >= ybConnReadBufCap {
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
			} else if c.head >= ybConnCompactThresh {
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
			ybNotifyEvent(c.id)
		}
		if err != nil {
			return
		}
	}
}

func (c *ybStreamConn) readNB(out []byte) (n int, rem int, code int) {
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
		} else if c.head >= ybConnCompactThresh {
			r := copy(c.buf, c.buf[c.head:])
			c.buf = c.buf[:r]
			c.head = 0
		}
		rem = c.unreadLenLocked()
		if rem < ybConnReadBufCap {
			c.cond.Signal()
		}
		return take, rem, take
	}
	if c.eof {
		return 0, 0, -1
	}
	if c.err != nil || c.closed {
		return 0, 0, -2
	}
	return 0, 0, 0
}

func (c *ybStreamConn) close() {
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

// ybOriginator is a lazy in-process gVisor TCP/UDP originator used solely by the
// Swift slow path (HTTPS MitM, URL/Body rewrites, JS scripts, TCP:53 fallback).
// It allocates zero bytes until the first slow-path proxy dial occurs.
type ybOriginator struct {
	stack    *stack.Stack
	ep       *channel.Endpoint
	cancel   context.CancelFunc
	resolver *net.Resolver
	dnsAddr  tcpip.FullAddress
	closed   atomic.Bool
}

func newYBOriginator(mtu uint32, localIP netip.Addr, dnsIP netip.Addr) (*ybOriginator, error) {
	if mtu < 1200 || mtu > 1500 {
		mtu = 1280
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(256, mtu, "")
	keep := false
	defer func() {
		if !keep {
			ep.Close()
			s.Close()
		}
	}()
	if err := s.CreateNIC(ybOriginNICID, ep); err != nil {
		return nil, fmt.Errorf("create originator NIC: %v", err)
	}
	la := localIP.As4()
	if err := s.AddProtocolAddress(ybOriginNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(la[:]).WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("add originator addr: %v", err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: ybOriginNICID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	o := &ybOriginator{
		stack:  s,
		ep:     ep,
		cancel: cancel,
	}
	if dnsIP.Is4() {
		da := dnsIP.As4()
		o.dnsAddr = tcpip.FullAddress{NIC: ybOriginNICID, Addr: tcpip.AddrFromSlice(da[:]), Port: 53}
		o.resolver = &net.Resolver{PreferGo: true, Dial: o.dialDNS}
	}
	go o.pump(ctx)
	keep = true
	return o, nil
}

func (o *ybOriginator) pump(ctx context.Context) {
	for {
		pkb := o.ep.ReadContext(ctx)
		if pkb == nil {
			return
		}
		b := pkb.ToBuffer()
		mobile.InputPacket(b.Flatten())
		b.Release()
		pkb.DecRef()
	}
}

func (o *ybOriginator) inject(pkt []byte) {
	if o.closed.Load() || len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	o.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	pkb.DecRef()
}

func (o *ybOriginator) close() {
	if !o.closed.CompareAndSwap(false, true) {
		return
	}
	o.cancel()
	o.ep.Close()
	o.stack.Close()
}

func (o *ybOriginator) dialDNS(ctx context.Context, network, _ string) (net.Conn, error) {
	dst := o.dnsAddr
	switch network {
	case "udp", "udp4":
		return gonet.DialUDP(o.stack, nil, &dst, ipv4.ProtocolNumber)
	case "tcp", "tcp4":
		return gonet.DialContextTCP(ctx, o.stack, dst, ipv4.ProtocolNumber)
	default:
		return nil, errors.New("unsupported dns network: " + network)
	}
}

func (o *ybOriginator) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 0xFFFF {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		if o.resolver == nil {
			return nil, errors.New("no originator dns resolver")
		}
		ips, rerr := o.resolver.LookupIP(ctx, "ip4", host)
		if rerr != nil {
			return nil, rerr
		}
		if len(ips) == 0 {
			return nil, errors.New("no A record for " + host)
		}
		ip = ips[0]
	}
	a4 := ip.To4()
	if a4 == nil {
		return nil, errors.New("ipv6 target unsupported in originator")
	}
	full := tcpip.FullAddress{
		NIC:  ybOriginNICID,
		Addr: tcpip.AddrFromSlice(a4),
		Port: uint16(port),
	}
	return gonet.DialContextTCP(ctx, o.stack, full, ipv4.ProtocolNumber)
}

type ybPacketFlow struct{}

func (ybPacketFlow) ChangeSettings(settings string) {}

var (
	ybMu           sync.Mutex
	ybActive       bool
	ybTunMTU       uint32 = 1280
	ybOriginIP     netip.Addr
	ybOriginIP4    [4]byte
	ybHasOriginIP  atomic.Bool
	ybRemoteDNSIP  netip.Addr
	ybOriginPtr    atomic.Pointer[ybOriginator]
	ybNextConnID   atomic.Int64
	ybConns        sync.Map // int64 -> *ybStreamConn

	ybPktPool = sync.Pool{
		New: func() any {
			b := make([]byte, ybMaxPktPoolBytes)
			return &b
		},
	}

	ybOutMu    sync.Mutex
	ybOutCond  = sync.NewCond(&ybOutMu)
	ybOutQueue []*[]byte
	ybOutStop  bool

	ybEvMu    sync.Mutex
	ybEvCond  = sync.NewCond(&ybEvMu)
	ybEvQueue []int64
	ybEvSet   = make(map[int64]struct{})
	ybEvStop  bool
)

func (ybPacketFlow) WritePacket(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	if len(pkt) >= 20 && (pkt[0]>>4) == 4 && ybHasOriginIP.Load() {
		if pkt[16] == ybOriginIP4[0] && pkt[17] == ybOriginIP4[1] && pkt[18] == ybOriginIP4[2] && pkt[19] == ybOriginIP4[3] {
			if orig := ybOriginPtr.Load(); orig != nil {
				orig.inject(pkt)
				return
			}
		}
	}

	var bp *[]byte
	if len(pkt) <= ybMaxPktPoolBytes {
		bp = ybPktPool.Get().(*[]byte)
		*bp = append((*bp)[:0], pkt...)
	} else {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		bp = &cp
	}

	ybOutMu.Lock()
	if ybOutStop || len(ybOutQueue) >= ybMaxOutQueue {
		ybOutMu.Unlock()
		if cap(*bp) == ybMaxPktPoolBytes {
			ybPktPool.Put(bp)
		}
		return
	}
	ybOutQueue = append(ybOutQueue, bp)
	ybOutCond.Signal()
	ybOutMu.Unlock()
}

func ybNotifyEvent(id int64) {
	ybEvMu.Lock()
	if ybEvStop {
		ybEvMu.Unlock()
		return
	}
	if _, exists := ybEvSet[id]; !exists {
		ybEvSet[id] = struct{}{}
		ybEvQueue = append(ybEvQueue, id)
		ybEvCond.Signal()
	}
	ybEvMu.Unlock()
}

func ybEnsureOriginator() (*ybOriginator, error) {
	if orig := ybOriginPtr.Load(); orig != nil {
		return orig, nil
	}
	ybMu.Lock()
	defer ybMu.Unlock()
	if !ybActive {
		return nil, errors.New("yamabiko tunnel not running")
	}
	if orig := ybOriginPtr.Load(); orig != nil {
		return orig, nil
	}
	orig, err := newYBOriginator(ybTunMTU, ybOriginIP, ybRemoteDNSIP)
	if err != nil {
		return nil, err
	}
	ybOriginPtr.Store(orig)
	return orig, nil
}

func computeOriginIP(tunAddr string) (netip.Addr, error) {
	s := strings.TrimSpace(tunAddr)
	if s == "" {
		s = "10.9.0.42/24"
	}
	if !strings.Contains(s, "/") {
		s += "/24"
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return netip.MustParseAddr("10.9.0.253"), nil
	}
	b := p.Addr().As4()
	cand := byte(253)
	if b[3] == 253 {
		cand = 252
	}
	if b[3] == cand {
		cand = 251
	}
	b[3] = cand
	return netip.AddrFrom4(b), nil
}

func sanitizeTOMLString(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	return s
}

func sanitizeExitName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "=", "-")
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	if s == "" {
		return "main"
	}
	return s
}

func buildYamabikoTunnelTOML(cfg ybStartPayload) string {
	name := sanitizeExitName(cfg.Name)
	server := sanitizeTOMLString(strings.TrimSpace(cfg.Server))
	tunAddr := strings.TrimSpace(cfg.TunAddr)
	if tunAddr == "" {
		tunAddr = "10.9.0.42/24"
	}
	if !strings.Contains(tunAddr, "/") {
		tunAddr += "/24"
	}
	tunMTU := cfg.TunMTU
	if tunMTU < 1200 || tunMTU > 1500 {
		tunMTU = 1280
	}
	paths := cfg.Paths
	if paths < 1 {
		paths = 1
	} else if paths > 4 {
		paths = 4
	}
	remoteDNS := strings.TrimSpace(cfg.RemoteDNS)
	if ip := net.ParseIP(remoteDNS); ip == nil || ip.To4() == nil {
		remoteDNS = "1.1.1.1"
	}
	look := strings.ToLower(strings.TrimSpace(cfg.Look))
	lookName := sanitizeTOMLString(strings.TrimSpace(cfg.LookName))
	obfsPrefix := strings.ToLower(strings.TrimSpace(cfg.ObfsPrefix))

	var b strings.Builder
	b.WriteString("password = \"__primed__\"\n")
	b.WriteString(fmt.Sprintf("exits = [\"%s=%s\"]\n", name, server))
	b.WriteString(fmt.Sprintf("active = \"%s\"\n", name))
	b.WriteString(fmt.Sprintf("tun-addr = \"%s\"\n", sanitizeTOMLString(tunAddr)))
	b.WriteString(fmt.Sprintf("tun-mtu = %d\n", tunMTU))
	b.WriteString("transport = \"udp\"\n")
	b.WriteString(fmt.Sprintf("paths = %d\n", paths))
	b.WriteString("conn-window = \"8M\"\n")
	b.WriteString(fmt.Sprintf("dns = [\"%s\"]\n", remoteDNS))
	if hop := strings.TrimSpace(cfg.PortHop); hop != "" && !strings.EqualFold(hop, "none") && !strings.EqualFold(hop, "off") {
		b.WriteString(fmt.Sprintf("hop = \"%s\"\n", sanitizeTOMLString(hop)))
	}
	if cfg.MaxWire > 1360 && cfg.MaxWire <= 1452 {
		b.WriteString(fmt.Sprintf("mtu = %d\n", cfg.MaxWire))
	}
	if look == "quic" {
		b.WriteString("look = \"quic\"\n")
		if lookName != "" {
			b.WriteString(fmt.Sprintf("look-name = \"%s\"\n", lookName))
		}
	}
	b.WriteString("\n[fec]\n")
	if cfg.FECEnabled {
		b.WriteString("enabled = true\n")
	} else {
		b.WriteString("enabled = false\n")
	}
	b.WriteString("\n[obfs]\n")
	if look == "quic" || !cfg.ObfsEnabled {
		b.WriteString("enabled = false\n")
	} else {
		b.WriteString("enabled = true\n")
		if obfsPrefix == "none" {
			b.WriteString("prefix = \"none\"\n")
		} else {
			b.WriteString("prefix = \"tls\"\n")
		}
	}
	b.WriteString("\n[streams]\n")
	b.WriteString("tcp = true\n")
	b.WriteString("udp = true\n")
	if cfg.AllowHTTP3 {
		b.WriteString("http3 = true\n")
	} else {
		b.WriteString("http3 = false\n")
	}
	b.WriteString("\n[route]\n")
	b.WriteString("domestic = \"none\"\n")
	b.WriteString("\n[names]\n")
	b.WriteString("enabled = false\n")
	if cfg.MeshEnabled || cfg.MeshOnly {
		b.WriteString("\n[mesh]\n")
		b.WriteString("dir = \"net\"\n")
		b.WriteString("find = true\n")
	}
	return b.String()
}

func buildYamabikoMeshOnlyTOML(cfg ybStartPayload) string {
	tunAddr := strings.TrimSpace(cfg.TunAddr)
	if tunAddr == "" {
		tunAddr = "10.9.9.2/24"
	}
	tunMTU := cfg.TunMTU
	if tunMTU < 1200 || tunMTU > 1500 {
		tunMTU = 1280
	}
	var b strings.Builder
	b.WriteString("nodes = []\n")
	b.WriteString(fmt.Sprintf("tun-addr = \"%s\"\n", sanitizeTOMLString(tunAddr)))
	b.WriteString(fmt.Sprintf("tun-mtu = %d\n", tunMTU))
	b.WriteString("\n[mesh]\n")
	b.WriteString("dir = \"net\"\n")
	b.WriteString("find = true\n")
	return b.String()
}

//export yamabiko_start
func yamabiko_start(cfgJSON *C.char) *C.char {
	if cfgJSON == nil {
		return C.CString("empty config")
	}
	var cfg ybStartPayload
	if err := json.Unmarshal([]byte(C.GoString(cfgJSON)), &cfg); err != nil {
		return C.CString(err.Error())
	}
	yamabiko_stop()

	memLimit := cfg.MemLimitMB
	if memLimit <= 0 {
		if cfg.MeshOnly {
			memLimit = 16
		} else {
			memLimit = 30
		}
	}
	debug.SetGCPercent(100)
	mobile.SetMemoryLimit(memLimit)

	if !cfg.MeshOnly {
		pskBytes, err := hex.DecodeString(strings.TrimSpace(cfg.PSKHex))
		if err != nil || len(pskBytes) != 32 {
			return C.CString("psk_hex must be 32-byte hex")
		}
		keysJSON, err := json.Marshal(map[string]string{
			"__primed__": base64.StdEncoding.EncodeToString(pskBytes),
		})
		if err != nil {
			return C.CString(err.Error())
		}
		if err := mobile.PrimeKeys(string(keysJSON)); err != nil {
			return C.CString("prime keys: " + err.Error())
		}
	}

	origIP, _ := computeOriginIP(cfg.TunAddr)
	dnsIP := netip.MustParseAddr("1.1.1.1")
	if parsed, perr := netip.ParseAddr(strings.TrimSpace(cfg.RemoteDNS)); perr == nil && parsed.Is4() {
		dnsIP = parsed
	}
	tunMTU := cfg.TunMTU
	if tunMTU < 1200 || tunMTU > 1500 {
		tunMTU = 1280
	}

	ybOutMu.Lock()
	ybOutStop = false
	ybOutQueue = ybOutQueue[:0]
	ybOutMu.Unlock()

	ybEvMu.Lock()
	ybEvStop = false
	ybEvQueue = ybEvQueue[:0]
	clear(ybEvSet)
	ybEvMu.Unlock()

	ybMu.Lock()
	ybTunMTU = uint32(tunMTU)
	ybOriginIP = origIP
	ybOriginIP4 = origIP.As4()
	ybHasOriginIP.Store(true)
	ybRemoteDNSIP = dnsIP
	ybMu.Unlock()

	var tomlCfg string
	if cfg.MeshOnly {
		tomlCfg = buildYamabikoMeshOnlyTOML(cfg)
	} else {
		tomlCfg = buildYamabikoTunnelTOML(cfg)
	}
	stateDir := strings.TrimSpace(cfg.StateDir)
	if _, err := mobile.StartTunnel(tomlCfg, stateDir, ybPacketFlow{}); err != nil {
		ybHasOriginIP.Store(false)
		return C.CString(err.Error())
	}

	ybMu.Lock()
	ybActive = true
	ybMu.Unlock()
	return C.CString("")
}

//export yamabiko_control
func yamabiko_control(method *C.char, target *C.char, body *C.char) *C.char {
	m := "GET"
	if method != nil {
		m = C.GoString(method)
	}
	t := "/status"
	if target != nil {
		t = C.GoString(target)
	}
	b := ""
	if body != nil {
		b = C.GoString(body)
	}
	return C.CString(mobile.TunnelControl(m, t, b))
}

//export yamabiko_stop
func yamabiko_stop() {
	ybMu.Lock()
	ybActive = false
	ybMu.Unlock()
	ybHasOriginIP.Store(false)

	ybOutMu.Lock()
	ybOutStop = true
	for _, bp := range ybOutQueue {
		if cap(*bp) == ybMaxPktPoolBytes {
			ybPktPool.Put(bp)
		}
	}
	ybOutQueue = ybOutQueue[:0]
	ybOutCond.Broadcast()
	ybOutMu.Unlock()

	ybEvMu.Lock()
	ybEvStop = true
	ybEvQueue = ybEvQueue[:0]
	clear(ybEvSet)
	ybEvCond.Broadcast()
	ybEvMu.Unlock()

	ybConns.Range(func(k, v any) bool {
		if c, ok := v.(*ybStreamConn); ok {
			c.close()
		}
		ybConns.Delete(k)
		return true
	})

	if orig := ybOriginPtr.Swap(nil); orig != nil {
		orig.close()
	}

	mobile.StopTunnel()
	debug.FreeOSMemory()
}

//export yamabiko_tunnel_write_batch
func yamabiko_tunnel_write_batch(buf unsafe.Pointer, totalLen C.int) C.int {
	if buf == nil || totalLen < 2 {
		return 0
	}
	data := unsafe.Slice((*byte)(buf), int(totalLen))
	off := 0
	count := 0
	for off+2 <= len(data) {
		pktLen := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if pktLen <= 0 || off+pktLen > len(data) {
			break
		}
		mobile.InputPacket(data[off : off+pktLen])
		off += pktLen
		count++
	}
	return C.int(count)
}

//export yamabiko_tunnel_read_batch
func yamabiko_tunnel_read_batch(buf unsafe.Pointer, bufCap C.int, maxPkts C.int, timeoutMs C.int) C.int {
	if buf == nil || bufCap < 4 || maxPkts <= 0 {
		return -1
	}
	timedOut := false
	var timer *time.Timer
	ybOutMu.Lock()
	if !ybOutStop && len(ybOutQueue) == 0 && timeoutMs > 0 {
		timer = time.AfterFunc(time.Duration(timeoutMs)*time.Millisecond, func() {
			ybOutMu.Lock()
			timedOut = true
			ybOutCond.Broadcast()
			ybOutMu.Unlock()
		})
	}
	for !ybOutStop && len(ybOutQueue) == 0 && !timedOut {
		ybOutCond.Wait()
	}
	if timer != nil {
		timer.Stop()
	}
	if ybOutStop && len(ybOutQueue) == 0 {
		ybOutMu.Unlock()
		return -1
	}
	if len(ybOutQueue) == 0 {
		ybOutMu.Unlock()
		return 0
	}

	out := unsafe.Slice((*byte)(buf), int(bufCap))
	written := 0
	packed := 0
	consumed := 0
	for consumed < len(ybOutQueue) && packed < int(maxPkts) {
		bp := ybOutQueue[consumed]
		pkt := *bp
		need := 2 + len(pkt)
		if written+need > len(out) {
			if packed == 0 {
				// Packet larger than entire buffer: discard so queue never stalls.
				consumed++
				if cap(*bp) == ybMaxPktPoolBytes {
					ybPktPool.Put(bp)
				}
				continue
			}
			break
		}
		binary.BigEndian.PutUint16(out[written:written+2], uint16(len(pkt)))
		copy(out[written+2:written+need], pkt)
		written += need
		packed++
		consumed++
		if cap(*bp) == ybMaxPktPoolBytes {
			ybPktPool.Put(bp)
		}
	}
	rem := copy(ybOutQueue, ybOutQueue[consumed:])
	for i := rem; i < len(ybOutQueue); i++ {
		ybOutQueue[i] = nil
	}
	ybOutQueue = ybOutQueue[:rem]
	ybOutMu.Unlock()
	return C.int(written)
}

//export yamabiko_tunnel_running
func yamabiko_tunnel_running() C.int {
	if mobile.TunnelRunning() {
		return 1
	}
	return 0
}

//export yamabiko_tunnel_last_error
func yamabiko_tunnel_last_error() *C.char {
	return C.CString(mobile.TunnelLastError())
}

//export yamabiko_version
func yamabiko_version() *C.char {
	return C.CString(mobile.Version())
}

//export yamabiko_status_json
func yamabiko_status_json() *C.char {
	raw := mobile.TunnelControl("GET", "/status", "")
	if raw == "" {
		return C.CString("")
	}
	var resp struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		return C.CString("")
	}
	if resp.Status != 200 {
		return C.CString("")
	}
	return C.CString(resp.Body)
}

//export yamabiko_pop_logs
func yamabiko_pop_logs() *C.char {
	return C.CString(mobile.Logs())
}

//export yamabiko_dial_tcp
func yamabiko_dial_tcp(addrC *C.char, timeoutMs C.int) C.longlong {
	if addrC == nil {
		return -1
	}
	orig, err := ybEnsureOriginator()
	if err != nil {
		return -1
	}
	addr := strings.TrimSpace(C.GoString(addrC))
	t := time.Duration(timeoutMs) * time.Millisecond
	if t <= 0 {
		t = 12 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	conn, err := orig.dialTCP(ctx, addr)
	if err != nil {
		return -1
	}
	id := ybNextConnID.Add(1)
	sc := newYBStreamConn(id, conn)
	ybConns.Store(id, sc)
	return C.longlong(id)
}

//export yamabiko_conn_read_nb
func yamabiko_conn_read_nb(id C.longlong, buf unsafe.Pointer, maxLen C.int, outRem *C.int) C.int {
	if buf == nil || maxLen <= 0 {
		if outRem != nil {
			*outRem = 0
		}
		return -2
	}
	v, ok := ybConns.Load(int64(id))
	if !ok {
		if outRem != nil {
			*outRem = 0
		}
		return -2
	}
	c := v.(*ybStreamConn)
	out := unsafe.Slice((*byte)(buf), int(maxLen))
	_, rem, code := c.readNB(out)
	if outRem != nil {
		*outRem = C.int(rem)
	}
	return C.int(code)
}

//export yamabiko_wait_events
func yamabiko_wait_events(outIDs *C.longlong, maxIDs C.int, timeoutMs C.int) C.int {
	if outIDs == nil || maxIDs <= 0 {
		return -1
	}
	timedOut := false
	var timer *time.Timer
	ybEvMu.Lock()
	if !ybEvStop && len(ybEvQueue) == 0 && timeoutMs > 0 {
		timer = time.AfterFunc(time.Duration(timeoutMs)*time.Millisecond, func() {
			ybEvMu.Lock()
			timedOut = true
			ybEvCond.Broadcast()
			ybEvMu.Unlock()
		})
	}
	for !ybEvStop && len(ybEvQueue) == 0 && !timedOut {
		ybEvCond.Wait()
	}
	if timer != nil {
		timer.Stop()
	}
	if ybEvStop && len(ybEvQueue) == 0 {
		ybEvMu.Unlock()
		return -1
	}
	n := len(ybEvQueue)
	if n > int(maxIDs) {
		n = int(maxIDs)
	}
	dst := unsafe.Slice(outIDs, int(maxIDs))
	for i := 0; i < n; i++ {
		id := ybEvQueue[i]
		dst[i] = C.longlong(id)
		delete(ybEvSet, id)
	}
	rem := copy(ybEvQueue, ybEvQueue[n:])
	ybEvQueue = ybEvQueue[:rem]
	ybEvMu.Unlock()
	return C.int(n)
}

//export yamabiko_conn_write
func yamabiko_conn_write(id C.longlong, buf unsafe.Pointer, length C.int) C.int {
	if buf == nil || length <= 0 {
		return 0
	}
	v, ok := ybConns.Load(int64(id))
	if !ok {
		return -1
	}
	c := v.(*ybStreamConn)
	data := unsafe.Slice((*byte)(buf), int(length))
	n, err := c.conn.Write(data)
	if err != nil {
		return -1
	}
	return C.int(n)
}

//export yamabiko_conn_close_write
func yamabiko_conn_close_write(id C.longlong) {
	v, ok := ybConns.Load(int64(id))
	if !ok {
		return
	}
	c := v.(*ybStreamConn)
	if tc, ok := c.conn.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	}
}

//export yamabiko_conn_close
func yamabiko_conn_close(id C.longlong) {
	v, ok := ybConns.LoadAndDelete(int64(id))
	if !ok {
		return
	}
	if c, ok := v.(*ybStreamConn); ok {
		c.close()
	}
}

//export yamabiko_dns_query
func yamabiko_dns_query(dnsServerC *C.char, queryBuf unsafe.Pointer, queryLen C.int, respBuf unsafe.Pointer, respCap C.int, timeoutMs C.int) C.int {
	if dnsServerC == nil || queryBuf == nil || respBuf == nil || queryLen <= 0 || respCap <= 0 {
		return -1
	}
	orig, err := ybEnsureOriginator()
	if err != nil {
		return -1
	}
	t := time.Duration(timeoutMs) * time.Millisecond
	if t <= 0 {
		t = 4 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	conn, err := orig.dialTCP(ctx, strings.TrimSpace(C.GoString(dnsServerC)))
	if err != nil {
		return -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(t))

	q := unsafe.Slice((*byte)(queryBuf), int(queryLen))
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		return -1
	}
	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		return -1
	}
	respLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if respLen <= 0 || respLen > int(respCap) {
		return -1
	}
	out := unsafe.Slice((*byte)(respBuf), respLen)
	if _, err := io.ReadFull(conn, out); err != nil {
		return -1
	}
	return C.int(respLen)
}
