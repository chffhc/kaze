package node

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"kaze/internal/relay"
	"kaze/internal/tunnel"
)

type standaloneState struct {
	Key  string `json:"key"`
	Port int    `json:"port,omitempty"`
}

func runStandalone(ctx context.Context, opt Options) error {
	if opt.StateDir == "" {
		opt.StateDir = "."
	}
	statePath := filepath.Join(opt.StateDir, "kaze-standalone.json")
	var st standaloneState
	if b, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	transport := strings.ToLower(strings.TrimSpace(opt.StandaloneTransport))
	if transport == "" {
		transport = tunnel.TransportTLS
	}
	if !tunnel.ValidTransport(transport) {
		return errors.New("不支持的传输层: " + transport)
	}
	path := strings.TrimSpace(opt.StandalonePath)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		return errors.New("请求路径必须以 / 开头")
	}
	fixedTarget := strings.TrimSpace(opt.StandaloneTarget)
	if fixedTarget != "" {
		if _, pstr, err := net.SplitHostPort(fixedTarget); err != nil {
			return errors.New("固定转发目标格式应为 主机:端口")
		} else if p, err := strconv.Atoi(pstr); err != nil || p < 1 || p > 65535 {
			return errors.New("固定转发目标端口无效")
		}
	}

	key := strings.TrimSpace(opt.StandaloneKey)
	if key == "" {
		key = st.Key
	}
	if key == "" {
		key = tunnel.NewKey()
	}
	keys, err := tunnel.DeriveKeys(key)
	if err != nil {
		return err
	}

	sc := tunnel.ServerConfig{
		Bind:      opt.Bind,
		Port:      opt.TunnelPort,
		Transport: transport,
		Keys:      keys,
		Path:      path,
	}
	if sc.Port == 0 && st.Port > 0 {
		sc.Port = st.Port
	}
	if tunnel.TransportUsesTLS(transport) {
		cp, kp, _, err := tunnel.DeriveStandaloneCert(key)
		if err != nil {
			return err
		}
		cert, err := tunnel.ParseCert(cp, kp)
		if err != nil {
			return err
		}
		sc.Cert = &cert
	}

	dialer := relay.NewDialer(opt.StandaloneAllowPrivate)
	live := newRuleConns()
	defer live.stop()
	var sink atomic.Int64

	resolveTarget := func(req string) (string, error) {
		if fixedTarget != "" {
			return fixedTarget, nil
		}
		req = strings.TrimSpace(req)
		if req == "" {
			return "", errors.New("缺少转发目标")
		}
		host, pstr, err := net.SplitHostPort(req)
		if err != nil || host == "" {
			return "", errors.New("转发目标格式无效")
		}
		if p, err := strconv.Atoi(pstr); err != nil || p < 1 || p > 65535 {
			return "", errors.New("转发目标端口无效")
		}
		return req, nil
	}

	handleStream := func(conn net.Conn, h tunnel.StreamHeader) {
		tgt, err := resolveTarget(h.Target)
		if err != nil {
			relay.Abort(conn)
			return
		}
		if !live.track(conn) {
			return
		}
		defer live.forget(conn)
		dctx, cancel := context.WithTimeout(live.ctx, connectTimeout)
		defer cancel()
		switch h.Cmd {
		case tunnel.CmdTCP:
			tc, err := dialer.DialTCP(dctx, tgt)
			if err != nil {
				relay.Abort(conn)
				return
			}
			cancel()
			if !live.track(tc) {
				return
			}
			defer live.forget(tc)
			relay.Pipe(conn, tc, &relay.PipeOpts{Up: &sink, Down: &sink})
		case tunnel.CmdUDP:
			uc, err := dialer.DialUDP(dctx, tgt)
			if err != nil {
				relay.Abort(conn)
				return
			}
			cancel()
			if !live.track(uc) {
				return
			}
			defer live.forget(uc)
			relay.ServeUDPStream(conn, uc, 0)
		default:
			relay.Abort(conn)
		}
	}

	openUDP := func(_ netip.AddrPort, reqTarget string) (relay.Upstream, error) {
		tgt, err := resolveTarget(reqTarget)
		if err != nil {
			return nil, err
		}
		dctx, cancel := context.WithTimeout(live.ctx, connectTimeout)
		defer cancel()
		uc, err := dialer.DialUDP(dctx, tgt)
		if err != nil {
			return nil, err
		}
		if !live.track(uc) {
			return nil, net.ErrClosed
		}
		return &outUDP{Upstream: relay.UDPConnUpstream{UDPConn: uc}, release: func() { live.forget(uc) }}, nil
	}

	srv, err := tunnel.NewServer(sc, handleStream)
	if err != nil && opt.TunnelPort == 0 && sc.Port != 0 {
		sc.Port = 0
		srv, err = tunnel.NewServer(sc, handleStream)
	}
	if err != nil {
		return err
	}
	defer srv.Close()

	port := srv.Port()
	if st.Key != key || st.Port != port {
		st.Key, st.Port = key, port
		if err := os.MkdirAll(opt.StateDir, 0o700); err != nil {
			return err
		}
		if b, err := json.Marshal(&st); err == nil {
			if err := writeTrafficAtomic(statePath, b); err != nil {
				return err
			}
		}
	}

	ua := &net.UDPAddr{IP: net.ParseIP(opt.Bind), Port: port}
	udpLn, err := tunnel.ListenStandaloneUDP(ua, keys, openUDP)
	if err != nil {
		log.Printf("[独立单端] 原生 UDP 通道监听失败: %v (仍可使用 UDP over TCP)", err)
	} else {
		defer udpLn.Close()
	}

	if transport == tunnel.TransportWS || transport == tunnel.TransportWSS || transport == tunnel.TransportHTTP {
		log.Printf("[独立单端] 已启动: 监听 :%d, 传输层 %s, 路径 %s, 允许内网目标=%v", port, transport, path, opt.StandaloneAllowPrivate)
	} else {
		log.Printf("[独立单端] 已启动: 监听 :%d, 传输层 %s, 允许内网目标=%v", port, transport, opt.StandaloneAllowPrivate)
	}
	if fixedTarget != "" {
		log.Printf("[独立单端] 固定转发目标: %s", fixedTarget)
	}
	log.Printf("[独立单端] 预共享密钥: %s", key)

	<-ctx.Done()
	return nil
}
