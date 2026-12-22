package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/core"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/kcpcfg"
)

type Server struct {
	conn     *faketcp.ServerConn
	cfg      *config.Config
	handler  func(stream net.Conn)
	listener *kcp.Listener
	paced    *PacedPacketConn
	stripes  *stripeHub

	capsMu       sync.RWMutex
	hostReinject map[string]bool

	closeMu sync.Mutex
	closed  bool
}

func NewServer(conn *faketcp.ServerConn, cfg *config.Config, handler func(stream net.Conn)) (*Server, error) {
	if conn == nil || cfg == nil || handler == nil {
		return nil, errors.New("conn, cfg, and handler are required")
	}
	// Built-in kcp-go BlockCrypt is explicitly disabled (nil); AEAD runs inside faketcp.
	pktConn := WrapBrutalPacketConn(conn, cfg.KCP)
	paced, _ := pktConn.(*PacedPacketConn)
	lis, err := kcp.ServeConn(nil, cfg.KCP.DataShards, cfg.KCP.ParityShards, pktConn)
	if err != nil {
		return nil, err
	}
	return &Server{
		conn:         conn,
		cfg:          cfg,
		handler:      handler,
		listener:     lis,
		paced:        paced,
		stripes:      newStripeHub(),
		hostReinject: make(map[string]bool),
	}, nil
}

func (s *Server) setHostReinject(addr net.Addr, enable bool) {
	hk := hostKey(addr)
	s.capsMu.Lock()
	s.hostReinject[hk] = enable
	s.capsMu.Unlock()
}

func (s *Server) hostReinjectEnabled(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	hk := hostKey(addr)
	s.capsMu.RLock()
	ok := s.hostReinject[hk]
	s.capsMu.RUnlock()
	return ok
}

// SetFECLogger attaches an optional logger for adaptive FEC state transitions.
func (s *Server) SetFECLogger(fn func(string, ...any)) {
	if s.paced != nil {
		s.paced.SetLogf(fn)
	}
}

func (s *Server) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		kcpSess, err := s.listener.AcceptKCP()
		if err != nil {
			s.closeMu.Lock()
			closed := s.closed
			s.closeMu.Unlock()
			if closed || ctx.Err() != nil {
				return nil
			}
			return err
		}
		ApplyKCPConfig(kcpSess, s.cfg.KCP)
		go s.serveSession(ctx, kcpSess)
	}
}

func (s *Server) serveSession(ctx context.Context, kcpSess *kcp.UDPSession) {
	defer kcpSess.Close()
	peerAddr := kcpSess.RemoteAddr()
	if s.paced != nil && peerAddr != nil {
		s.paced.RegisterKCPSession(peerAddr, kcpSess)
		s.paced.AttachSessionOOB(peerAddr, kcpSess)
		defer s.paced.UnregisterKCPSession(peerAddr, kcpSess)
	}
	smuxSess, err := smux.Server(kcpSess, NewSmuxConfig())
	if err != nil {
		return
	}
	defer smuxSess.Close()

	go func() {
		select {
		case <-ctx.Done():
			_ = smuxSess.Close()
		case <-smuxSess.CloseChan():
		}
	}()

	var loadFn func() int
	if s.paced != nil && peerAddr != nil {
		peerKey := peerAddr.String()
		loadFn = func() int { return s.paced.InFlight(peerKey) }
	}

	for {
		stream, err := smuxSess.AcceptStream()
		if err != nil {
			return
		}
		go s.dispatchStream(stream, peerAddr, kcpSess, loadFn)
	}
}

func (s *Server) dispatchStream(stream net.Conn, peerAddr net.Addr, kcpSess *kcp.UDPSession, loadFn func() int) {
	var first [1]byte
	for {
		if _, err := io.ReadFull(stream, first[:]); err != nil {
			_ = stream.Close()
			return
		}
		if first[0] == WarmStreamMagic {
			// Acknowledge warm probe so smux v2 immediately emits cmdUPD(32 MiB)
			// without invoking s.handler until real stream magic arrives.
			if _, err := stream.Write([]byte{0x00}); err != nil {
				_ = stream.Close()
				return
			}
			continue
		}
		break
	}
	if first[0] == CtrlMagic {
		s.handleCtrlStream(stream, peerAddr, kcpSess)
		return
	}
	if first[0] == StripeMagic {
		flowID, count, idx, err := readStripePipeHeaderRest(stream)
		if err != nil {
			_ = stream.Close()
			return
		}
		if bonded := s.stripes.addPipe(flowID, count, idx, stream, loadFn); bonded != nil {
			if s.hostReinjectEnabled(peerAddr) {
				if s.paced != nil && peerAddr != nil {
					pa := peerAddr
					paced := s.paced
					bonded.SetReinjectPolicy(func() (bool, time.Duration) {
						return paced.ReinjectPolicy(pa)
					})
				}
				bonded.SetReinject(true)
			}
			s.handler(bonded)
		}
		return
	}
	s.handler(&prefixConn{Conn: stream, first: first[0]})
}

func (s *Server) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()
	if s.stripes != nil {
		s.stripes.close()
	}
	err1 := s.listener.Close()
	err2 := s.conn.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
