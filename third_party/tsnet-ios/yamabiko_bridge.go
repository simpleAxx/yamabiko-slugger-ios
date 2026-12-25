// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/AFK-in-RL/yamabiko/mobile"
)

type ybStartPayload struct {
	Name        string `json:"name"`
	Server      string `json:"server"`
	PSKHex      string `json:"psk_hex"`
	Paths       int    `json:"paths"`
	ObfsEnabled bool   `json:"obfs_enabled"`
	ObfsPrefix  string `json:"obfs_prefix"`
	Look        string `json:"look"`
	LookName    string `json:"look_name"`
	FECEnabled  bool   `json:"fec_enabled"`
	MaxWire     int    `json:"max_wire"`
}

var (
	ybMu         sync.Mutex
	ybSocksAddr  string
	ybCtrlAddr   string
	ybNextConnID atomic.Int64
	ybConns      sync.Map // int64 -> net.Conn
	ybHTTPClient = &http.Client{Timeout: 1500 * time.Millisecond}
)

func pickFreeLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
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

func buildYamabikoTOML(cfg ybStartPayload, socksAddr, ctrlAddr string) string {
	name := sanitizeExitName(cfg.Name)
	server := sanitizeTOMLString(strings.TrimSpace(cfg.Server))
	paths := cfg.Paths
	if paths < 1 {
		paths = 1
	} else if paths > 4 {
		paths = 4
	}
	look := strings.ToLower(strings.TrimSpace(cfg.Look))
	lookName := sanitizeTOMLString(strings.TrimSpace(cfg.LookName))
	obfsPrefix := strings.ToLower(strings.TrimSpace(cfg.ObfsPrefix))

	var b strings.Builder
	b.WriteString("password = \"__primed__\"\n")
	b.WriteString(fmt.Sprintf("exits = [\"%s=%s\"]\n", name, server))
	b.WriteString(fmt.Sprintf("active = \"%s\"\n", name))
	b.WriteString(fmt.Sprintf("socks-listen = \"%s\"\n", socksAddr))
	b.WriteString(fmt.Sprintf("control = \"%s\"\n", ctrlAddr))
	b.WriteString("transport = \"udp\"\n")
	b.WriteString(fmt.Sprintf("paths = %d\n", paths))
	b.WriteString("conn-window = \"4M\"\n")
	if cfg.MaxWire >= 1200 && cfg.MaxWire <= 1452 {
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
	b.WriteString("\n[route]\n")
	b.WriteString("domestic = \"none\"\n")
	return b.String()
}

func dialSocks5TCP(socksAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if socksAddr == "" {
		return nil, errors.New("yamabiko proxy not running")
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	conn, err := net.DialTimeout("tcp", socksAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// SOCKS5 no-auth greeting
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(conn, authResp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if authResp[0] != 0x05 || authResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected: %x %x", authResp[0], authResp[1])
	}

	// Build CONNECT request
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("domain too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(portNum))
	req = append(req, pb[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed: code=%d", rep[1])
	}
	var skip int
	switch rep[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip = int(lb[0]) + 2
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 unknown atyp %d", rep[3])
	}
	if skip > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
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

	pskBytes, err := hex.DecodeString(strings.TrimSpace(cfg.PSKHex))
	if err != nil || len(pskBytes) != 32 {
		return C.CString("psk_hex must be 32-byte hex")
	}
	mobile.SetMemoryLimit(24)

	keysJSON, err := json.Marshal(map[string]string{
		"__primed__": base64.StdEncoding.EncodeToString(pskBytes),
	})
	if err != nil {
		return C.CString(err.Error())
	}
	if err := mobile.PrimeKeys(string(keysJSON)); err != nil {
		return C.CString("prime keys: " + err.Error())
	}

	socksAddr, err := pickFreeLoopbackAddr()
	if err != nil {
		return C.CString("pick socks port: " + err.Error())
	}
	ctrlAddr, err := pickFreeLoopbackAddr()
	if err != nil {
		return C.CString("pick control port: " + err.Error())
	}

	tomlCfg := buildYamabikoTOML(cfg, socksAddr, ctrlAddr)
	if err := mobile.Start(tomlCfg); err != nil {
		return C.CString(err.Error())
	}

	listening := mobile.Listening()
	if listening == "" {
		listening = socksAddr
	}
	ybMu.Lock()
	ybSocksAddr = listening
	ybCtrlAddr = ctrlAddr
	ybMu.Unlock()
	return C.CString("")
}

//export yamabiko_stop
func yamabiko_stop() {
	ybMu.Lock()
	ybSocksAddr = ""
	ybCtrlAddr = ""
	ybMu.Unlock()

	ybConns.Range(func(k, v any) bool {
		if nc, ok := v.(net.Conn); ok {
			_ = nc.Close()
		}
		ybConns.Delete(k)
		return true
	})
	mobile.Stop()
}

//export yamabiko_version
func yamabiko_version() *C.char {
	return C.CString(mobile.Version())
}

//export yamabiko_status_json
func yamabiko_status_json() *C.char {
	ybMu.Lock()
	ctrl := ybCtrlAddr
	ybMu.Unlock()
	if ctrl == "" {
		return C.CString("")
	}
	resp, err := ybHTTPClient.Get("http://" + ctrl + "/status")
	if err != nil {
		return C.CString("")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return C.CString("")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return C.CString("")
	}
	return C.CString(string(b))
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
	ybMu.Lock()
	socks := ybSocksAddr
	ybMu.Unlock()
	if socks == "" {
		return -1
	}
	addr := strings.TrimSpace(C.GoString(addrC))
	t := time.Duration(timeoutMs) * time.Millisecond
	conn, err := dialSocks5TCP(socks, addr, t)
	if err != nil {
		return -1
	}
	id := ybNextConnID.Add(1)
	ybConns.Store(id, conn)
	return C.longlong(id)
}

//export yamabiko_conn_read
func yamabiko_conn_read(id C.longlong, buf unsafe.Pointer, maxLen C.int) C.int {
	v, ok := ybConns.Load(int64(id))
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
			return 0
		}
		if err == io.EOF {
			return -1
		}
		return -2
	}
	return 0
}

//export yamabiko_conn_write
func yamabiko_conn_write(id C.longlong, buf unsafe.Pointer, length C.int) C.int {
	v, ok := ybConns.Load(int64(id))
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

//export yamabiko_conn_close_write
func yamabiko_conn_close_write(id C.longlong) {
	v, ok := ybConns.Load(int64(id))
	if !ok {
		return
	}
	if tc, ok := v.(interface{ CloseWrite() error }); ok {
		_ = tc.CloseWrite()
	}
}

//export yamabiko_conn_close
func yamabiko_conn_close(id C.longlong) {
	v, ok := ybConns.LoadAndDelete(int64(id))
	if !ok {
		return
	}
	if conn, ok := v.(net.Conn); ok {
		_ = conn.Close()
	}
}

//export yamabiko_dns_query
func yamabiko_dns_query(dnsServerC *C.char, queryBuf unsafe.Pointer, queryLen C.int, respBuf unsafe.Pointer, respCap C.int, timeoutMs C.int) C.int {
	if dnsServerC == nil || queryBuf == nil || respBuf == nil || queryLen <= 0 || respCap <= 0 {
		return -1
	}
	ybMu.Lock()
	socks := ybSocksAddr
	ybMu.Unlock()
	if socks == "" {
		return -1
	}
	t := time.Duration(timeoutMs) * time.Millisecond
	if t <= 0 {
		t = 4 * time.Second
	}
	conn, err := dialSocks5TCP(socks, strings.TrimSpace(C.GoString(dnsServerC)), t)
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
