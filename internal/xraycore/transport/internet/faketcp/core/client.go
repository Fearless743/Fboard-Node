package faketcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/packet"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

type ClientConfig struct {
	Env               rawlink.NetEnv
	ServerIP          netip.Addr
	ServerPort        uint16
	PSK               []byte
	Cipher            string
	TLS               crypto.TLSOptions
	VerifyChecksum    bool
	KeepaliveInterval time.Duration
	HandshakeTimeout  time.Duration
	Hooks             Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

type ClientConn struct {
	cfg         ClientConfig
	writer      func([]byte) error
	batchWriter func([][]byte) (int, error)
	ownsLink    bool
	link        rawlink.RawLink
	mux         *ClientMux
	localPort   uint16
	localAddr   *PeerAddr
	remoteAddr  *PeerAddr
	pool        *packet.FramePool
	tpl         packet.HeaderTemplate

	stateMu          sync.Mutex
	phase            uint8 // 0=synSent, 1=authSent, 2=established
	phaseAtomic      atomic.Uint32
	isnC             uint32
	isnS             uint32
	sndNxt           uint32
	rcvNxtAtomic     atomic.Uint32
	authPayloadLen   uint32
	serverAuthEndSeq uint32
	establishedAt    time.Time
	handshake        *crypto.ClientHandshake
	tlsHandshake     *crypto.TLSClientHandshake
	cipher           *crypto.SessionCipher
	cipherAtomic     atomic.Pointer[crypto.SessionCipher]

	synAckCh     chan uint32
	authDoneCh   chan struct{}
	authDoneOnce sync.Once

	ipID               atomic.Uint32
	lastTxNano         atomic.Int64
	lastRxNano         atomic.Int64
	lastChallengeAckNs atomic.Int64
	stackProfile       tcpStackProfile
	winTrack           tcpWindowTracker

	rxCh     chan rxItem
	readDL   *deadlineSignal
	closeMu  sync.Mutex
	closed   bool
	closeErr error
	doneCh   chan struct{}
}

const (
	clientPhaseSynSent     = 0
	clientPhaseAuthSent    = 1
	clientPhaseEstablished = 2
)

// DialClient establishes a stateful Fake-TCP + 1-RTT X25519/PSK authenticated PacketConn
// over an exclusive RawLink.
func DialClient(ctx context.Context, link rawlink.RawLink, cfg ClientConfig) (*ClientConn, error) {
	return dialClientInternal(ctx, link, nil, cfg)
}

// DialClientOnMux establishes a stateful Fake-TCP PacketConn sharing a ClientMux.
func DialClientOnMux(ctx context.Context, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
	return dialClientInternal(ctx, nil, mux, cfg)
}

func dialClientInternal(ctx context.Context, link rawlink.RawLink, mux *ClientMux, cfg ClientConfig) (*ClientConn, error) {
	if cfg.ServerIP.IsValid() {
		cfg.ServerIP = cfg.ServerIP.Unmap()
	}
	if cfg.Env.LocalIP.IsValid() {
		cfg.Env.LocalIP = cfg.Env.LocalIP.Unmap()
	}
	if cfg.Cipher == "" {
		cfg.Cipher = crypto.CipherAuto
	}
	if cfg.TLS.Cipher == "" {
		cfg.TLS.Cipher = cfg.Cipher
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = 20 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 5 * time.Second
	}

	isnC := cryptoRandUint32()
	if cfg.InitialSeq != nil {
		isnC = *cfg.InitialSeq
	}

	pool := packet.NewFramePool()
	if mux != nil && mux.pool != nil {
		pool = mux.pool
	}

	c := &ClientConn{
		cfg:        cfg,
		link:       link,
		mux:        mux,
		remoteAddr: NewPeerAddr(cfg.ServerIP, cfg.ServerPort),
		pool:       pool,
		isnC:       isnC,
		synAckCh:   make(chan uint32, 1),
		authDoneCh: make(chan struct{}),
		rxCh:       make(chan rxItem, 4096),
		readDL:     newDeadlineSignal(),
		doneCh:     make(chan struct{}),
	}
	c.ipID.Store(cryptoRandUint32() & 0xFFFF)

	if mux != nil {
		port, err := mux.allocatePortOwned(c.handleFrame, c.handleFrameOwned)
		if err != nil {
			return nil, err
		}
		c.localPort = port
		c.writer = mux.WritePacketData
		c.batchWriter = mux.WritePacketBatch
	} else {
		c.localPort = randomEphemeralPort()
		c.ownsLink = false
		c.writer = link.WritePacketData
		if bw, ok := link.(rawlink.BatchWriter); ok {
			c.batchWriter = bw.WritePacketBatch
		}
	}

	c.localAddr = NewPeerAddr(cfg.Env.LocalIP, c.localPort)
	c.stackProfile = clientStackProfile(cfg.TLS.Fingerprint)
	c.tpl = packet.NewHeaderTemplate(
		net.HardwareAddr(cfg.Env.LocalMAC[:]),
		net.HardwareAddr(cfg.Env.GatewayMAC[:]),
		cfg.Env.LocalIP,
		cfg.ServerIP,
		c.localPort,
		cfg.ServerPort,
	)
	c.tpl.SetTTL(c.stackProfile.ttl)
	c.winTrack.init(c.stackProfile.initWindow(c.tpl.IsIPv6()), c.stackProfile.maxWin, c.stackProfile.wscale)

	if mux == nil {
		go c.directReadLoop()
	}

	hsCtx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()

	if err := c.performHandshake(hsCtx); err != nil {
		_ = c.Close()
		return nil, err
	}

	now := time.Now().UnixNano()
	c.lastTxNano.Store(now)
	c.lastRxNano.Store(now)
	go c.keepaliveLoop()
	return c, nil
}

func (c *ClientConn) directReadLoop() {
	var parsed packet.ParsedFrame
	for {
		raw, err := c.link.ZeroCopyReadPacketData()
		if err != nil {
			c.fail(err)
			return
		}
		if err := packet.ParseFrameDataFast(raw, c.cfg.VerifyChecksum, &parsed); err != nil {
			continue
		}
		c.handleFrame(&parsed)
	}
}

func (c *ClientConn) performHandshake(ctx context.Context) error {
	// Phase 1: TCP 3-way handshake (SYN -> SYN-ACK -> ACK)
	backoff := 200 * time.Millisecond
	var isnS uint32
	for {
		if err := c.sendSYN(); err != nil {
			return fmt.Errorf("%w: send SYN: %v", ErrHandshakeFail, err)
		}
		timer := time.NewTimer(backoff)
		select {
		case isnS = <-c.synAckCh:
			timer.Stop()
			goto synDone
		case <-c.doneCh:
			timer.Stop()
			return ErrConnClosed
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: SYN-ACK timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			backoff += 100 * time.Millisecond
			if backoff > 400*time.Millisecond {
				backoff = 400 * time.Millisecond
			}
		}
	}

synDone:
	var ch *crypto.ClientHandshake
	var tlsCH *crypto.TLSClientHandshake
	var clientAuth []byte
	var err error
	if c.cfg.TLS.Enabled {
		tlsCH, clientAuth, err = crypto.NewTLSClientHandshake(c.cfg.PSK, c.isnC, isnS, c.cfg.TLS)
	} else {
		ch, clientAuth, err = crypto.NewClientHandshake(c.cfg.PSK, c.isnC, isnS)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandshakeFail, err)
	}

	c.stateMu.Lock()
	c.isnS = isnS
	c.sndNxt = c.isnC + 1
	c.rcvNxtAtomic.Store(isnS + 1)
	c.authPayloadLen = uint32(len(clientAuth))
	c.handshake = ch
	c.tlsHandshake = tlsCH
	c.phase = clientPhaseAuthSent
	c.phaseAtomic.Store(clientPhaseAuthSent)
	authSeq := c.sndNxt
	ackNum := c.rcvNxtAtomic.Load()
	c.stateMu.Unlock()

	// Complete TCP 3WHS with ACK
	if err := c.sendACK(authSeq, ackNum); err != nil {
		return fmt.Errorf("%w: send ACK: %v", ErrHandshakeFail, err)
	}

	// Phase 2: Immediately send 1-RTT ClientAuth with fixed authSeq on retry.
	backoff = 200 * time.Millisecond
	for {
		if err := c.sendRawPayload(clientAuth, authSeq, ackNum); err != nil {
			return fmt.Errorf("%w: send ClientAuth: %v", ErrHandshakeFail, err)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-c.authDoneCh:
			timer.Stop()
			// ACK ServerAuth and (in TLS mode) send realistic TLS 1.3 CCS + Finished flight.
			if c.cfg.TLS.Enabled {
				finFlight := crypto.BuildTLSClientFinishedFlight()
				c.stateMu.Lock()
				s := c.sndNxt
				c.sndNxt += uint32(len(finFlight))
				c.stateMu.Unlock()
				_ = c.sendRawPayload(finFlight, s, c.rcvNxtAtomic.Load())
			} else {
				c.stateMu.Lock()
				s := c.sndNxt
				c.stateMu.Unlock()
				_ = c.sendACK(s, c.rcvNxtAtomic.Load())
			}
			return nil
		case <-c.doneCh:
			timer.Stop()
			return ErrConnClosed
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: ServerAuth timeout: %v", ErrHandshakeFail, ctx.Err())
		case <-timer.C:
			backoff += 100 * time.Millisecond
			if backoff > 400*time.Millisecond {
				backoff = 400 * time.Millisecond
			}
		}
	}
}

func (c *ClientConn) nextIPID() uint16 {
	return uint16(c.ipID.Add(1))
}

func (c *ClientConn) sendSYN() error {
	buf := c.pool.Get()
	opts := buildClientSYNOptions(c.stackProfile, c.tpl.IsIPv6())
	n := c.tpl.BuildSYNWithOpts(buf[:], c.isnC, c.stackProfile.synWindow(c.tpl.IsIPv6()), opts[:], c.nextIPID())
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

func dynamicTCPWindow(rxLen, rxCap int, seq uint32) uint16 {
	// Vary window naturally like a real OS socket receive buffer (never frozen at 65535).
	base := uint32(packet.DefaultWindow)
	if rxCap > 0 && rxLen > 0 {
		used := (uint32(rxLen) * 16384) / uint32(rxCap)
		if used < base-8192 {
			base -= used
		}
	}
	// Add gentle low-order jitter (~0..2048) tied to sequence progression.
	jitter := ((seq >> 4) ^ (seq >> 12)) & 0x07FF
	if base > 4096+jitter {
		base -= jitter
	}
	return uint16(base)
}

const challengeAckMinInterval = 20 * time.Millisecond

func (c *ClientConn) sendACK(seq, ack uint32) error {
	buf := c.pool.Get()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	n := c.tpl.BuildACKWithWindow(buf[:], seq, ack, win, c.nextIPID())
	err := c.writer(buf[:n])
	c.pool.Put(buf)
	if err == nil {
		c.lastTxNano.Store(time.Now().UnixNano())
	}
	return err
}

// sendChallengeACK emits a rate-limited RFC 5961 Section 3.2/7 Challenge ACK
// in response to an in-window non-exact RST segment without closing the connection.
func (c *ClientConn) sendChallengeACK(rcvNxt uint32) {
	nowNs := time.Now().UnixNano()
	prev := c.lastChallengeAckNs.Load()
	if prev != 0 && nowNs-prev < int64(challengeAckMinInterval) {
		return
	}
	if !c.lastChallengeAckNs.CompareAndSwap(prev, nowNs) {
		return
	}
	c.stateMu.Lock()
	s := c.sndNxt
	c.stateMu.Unlock()
	_ = c.sendACK(s, rcvNxt)
}

func (c *ClientConn) sendFIN() {
	c.stateMu.Lock()
	s := c.sndNxt
	phase := c.phase
	c.stateMu.Unlock()
	if phase == clientPhaseSynSent {
		return
	}
	buf := c.pool.Get()
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), s)
	n, err := c.tpl.BuildDataFrameWithOpts(buf[:], 0, s, c.rcvNxtAtomic.Load(), packet.FlagFIN|packet.FlagACK, win, c.nextIPID())
	if err == nil {
		_ = c.writer(buf[:n])
	}
	c.pool.Put(buf)
}

func (c *ClientConn) sendRawPayload(payload []byte, seq, ack uint32) error {
	const maxSeg = 1360
	hdrLen := c.tpl.HeaderLen()
	for off := 0; off < len(payload) || (len(payload) == 0 && off == 0); {
		end := off + maxSeg
		if end > len(payload) {
			end = len(payload)
		}
		seg := payload[off:end]
		flags := uint8(packet.FlagACK)
		if end == len(payload) {
			flags = packet.FlagPSH | packet.FlagACK
		}
		buf := c.pool.Get()
		copy(buf[hdrLen:], seg)
		win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq+uint32(off))
		n, err := c.tpl.BuildDataFrameWithOpts(buf[:], len(seg), seq+uint32(off), ack, flags, win, c.nextIPID())
		if err != nil {
			c.pool.Put(buf)
			return err
		}
		err = c.writer(buf[:n])
		c.pool.Put(buf)
		if err != nil {
			return err
		}
		c.lastTxNano.Store(time.Now().UnixNano())
		if len(payload) == 0 {
			break
		}
		off = end
	}
	return nil
}

func (c *ClientConn) handleFrame(pkt *packet.ParsedFrame) {
	c.handleFrameInternal(pkt, nil)
}

func (c *ClientConn) handleFrameOwned(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	c.handleFrameInternal(pkt, ownedBuf)
}

func (c *ClientConn) handleFrameInternal(pkt *packet.ParsedFrame, ownedBuf *[packet.MaxFrameSize]byte) {
	if pkt.SrcIP != c.cfg.ServerIP || pkt.SrcPort != c.cfg.ServerPort || pkt.DstPort != c.localPort {
		if ownedBuf != nil {
			c.pool.Put(ownedBuf)
		}
		return
	}

	// Lock-free hot path for established data frames (no stateMu, in-place AEAD decrypt when ownedBuf != nil).
	if c.phaseAtomic.Load() == clientPhaseEstablished && (pkt.Flags&packet.FlagRST) == 0 {
		if len(pkt.Payload) == 0 {
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
			return
		}
		cipher := c.cipherAtomic.Load()
		if cipher == nil {
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}
		if c.cfg.TLS.Enabled {
			if pkt.Payload[0] == crypto.TLSRecordChangeCipherSpec {
				c.winTrack.onRecv(uint32(len(pkt.Payload)))
				advanceSeqAtomic(&c.rcvNxtAtomic, pkt.Seq+uint32(len(pkt.Payload)))
				if ownedBuf != nil {
					c.pool.Put(ownedBuf)
				}
				return
			}
		} else if pkt.Payload[0] != crypto.FrameData {
			if ownedBuf != nil {
				c.pool.Put(ownedBuf)
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}

		var outBuf *[packet.MaxFrameSize]byte
		var outOff, outLen int
		var err error
		if ownedBuf != nil {
			outOff, outLen, err = cipher.OpenInPlace(pkt.Payload)
			outBuf = ownedBuf
		} else {
			outBuf = c.pool.Get()
			var plain []byte
			plain, err = cipher.OpenInto(outBuf[:], pkt.Payload)
			outLen = len(plain)
		}
		if err != nil {
			firstByte := pkt.Payload[0]
			payloadLen := uint32(len(pkt.Payload))
			c.pool.Put(outBuf)
			if c.cfg.TLS.Enabled && firstByte == crypto.TLSRecordAppData {
				endSeq := pkt.Seq + payloadLen
				c.stateMu.Lock()
				isTrailingCert := !c.establishedAt.IsZero() && time.Since(c.establishedAt) < 3*time.Second &&
					(pkt.Seq-c.serverAuthEndSeq) < 12288
				c.stateMu.Unlock()
				if isTrailingCert {
					advanceSeqAtomic(&c.rcvNxtAtomic, endSeq)
					return
				}
			}
			if c.cfg.Hooks.OnAuthDrop != nil {
				c.cfg.Hooks.OnAuthDrop()
			}
			return
		}

		c.winTrack.onRecv(uint32(len(pkt.Payload)))
		advanceSeqAtomic(&c.rcvNxtAtomic, pkt.Seq+uint32(len(pkt.Payload)))
		if c.cfg.Hooks.OnRx != nil {
			c.cfg.Hooks.OnRx(outLen)
		}
		select {
		case c.rxCh <- rxItem{buf: outBuf, off: outOff, n: outLen, addr: c.remoteAddr}:
		default:
			c.pool.Put(outBuf)
		}
		return
	}

	if ownedBuf != nil {
		defer c.pool.Put(ownedBuf)
	}

	c.stateMu.Lock()
	phase := c.phase
	rcvNxt := c.rcvNxtAtomic.Load()
	hs := c.handshake
	tlsHS := c.tlsHandshake
	c.stateMu.Unlock()

	if phase == clientPhaseSynSent {
		if (pkt.Flags & packet.FlagRST) != 0 {
			// RFC 793 / RFC 5961: in SYN-SENT a RST is acceptable iff ACK matches ISN+1.
			if (pkt.Flags&packet.FlagACK) != 0 && pkt.Ack == c.isnC+1 {
				c.fail(ErrPeerReset)
			}
			return
		}
		if (pkt.Flags&(packet.FlagSYN|packet.FlagACK)) == (packet.FlagSYN|packet.FlagACK) && pkt.Ack == c.isnC+1 {
			offer := packet.ParseTCPOptions(pkt.Options)
			c.winTrack.setNegotiatedScale(c.stackProfile.wscale, offer.Scale)
			select {
			case c.synAckCh <- pkt.Seq:
			default:
			}
		}
		return
	}

	// RFC 5961 Section 3.2 strict RST validation:
	// - Exact match (SEG.SEQ == RCV.NXT): genuine reset -> tear down connection.
	// - In-window non-exact (RCV.NXT < SEG.SEQ < RCV.NXT + RCV.WND): do NOT reset;
	//   reply with a rate-limited Challenge ACK so spoofed/injected RSTs cannot kill the flow.
	// - Outside window: silently drop.
	if (pkt.Flags & packet.FlagRST) != 0 {
		if pkt.Seq == rcvNxt {
			c.fail(ErrPeerReset)
		} else if uint32(pkt.Seq-rcvNxt) < c.winTrack.windowBytes() {
			c.sendChallengeACK(rcvNxt)
		}
		return
	}

	if phase == clientPhaseAuthSent {
		var sessCipher *crypto.SessionCipher
		var err error
		matched := false
		if c.cfg.TLS.Enabled {
			if len(pkt.Payload) > 5 && pkt.Payload[0] == crypto.TLSRecordHandshake && tlsHS != nil {
				matched = true
				sessCipher, err = tlsHS.Complete(pkt.Payload, c.cfg.Cipher)
			}
		} else {
			if len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameServerAuth && hs != nil {
				matched = true
				sessCipher, err = hs.Complete(pkt.Payload, c.cfg.Cipher)
			}
		}
		if matched {
			if err != nil {
				if c.cfg.Hooks.OnAuthDrop != nil {
					c.cfg.Hooks.OnAuthDrop()
				}
				return
			}
			c.stateMu.Lock()
			if c.phase == clientPhaseAuthSent {
				c.cipher = sessCipher
				c.cipherAtomic.Store(sessCipher)
				c.handshake = nil
				c.tlsHandshake = nil
				c.sndNxt = c.isnC + 1 + c.authPayloadLen
				endSeq := pkt.Seq + uint32(len(pkt.Payload))
				advanceSeqAtomic(&c.rcvNxtAtomic, endSeq)
				c.serverAuthEndSeq = endSeq
				c.establishedAt = time.Now()
				c.phase = clientPhaseEstablished
				c.phaseAtomic.Store(clientPhaseEstablished)
			}
			c.stateMu.Unlock()
			if c.cfg.Hooks.OnCipher != nil {
				c.cfg.Hooks.OnCipher(c.cfg.Cipher, sessCipher.Name())
			}
			c.authDoneOnce.Do(func() { close(c.authDoneCh) })
		}
		return
	}
}

func (c *ClientConn) keepaliveLoop() {
	base := c.cfg.KeepaliveInterval
	nextWait := func() time.Duration {
		// Randomize heartbeat interval in [0.75x, 1.50x] to eliminate fixed periodic spikes.
		jitterPct := 75 + int(cryptoRandUint32()%76)
		d := time.Duration(int64(base) * int64(jitterPct) / 100)
		if d < time.Second {
			d = time.Second
		}
		return d
	}
	timer := time.NewTimer(nextWait())
	defer timer.Stop()
	for {
		select {
		case <-c.doneCh:
			return
		case <-timer.C:
			lastTx := time.Unix(0, c.lastTxNano.Load())
			if time.Since(lastTx) >= base {
				c.stateMu.Lock()
				s := c.sndNxt
				c.stateMu.Unlock()
				_ = c.sendACK(s, c.rcvNxtAtomic.Load())
			}
			timer.Reset(nextWait())
		}
	}
}

func (c *ClientConn) fail(err error) {
	c.closeMu.Lock()
	first := !c.closed
	if first {
		c.closed = true
		c.closeErr = err
		close(c.doneCh)
		if c.mux != nil {
			c.mux.ReleasePort(c.localPort)
		}
	}
	c.closeMu.Unlock()
	if first && c.cfg.Hooks.OnClose != nil {
		c.cfg.Hooks.OnClose(err)
	}
}

// Done returns a channel closed when the Fake-TCP connection is closed or reset.
func (c *ClientConn) Done() <-chan struct{} {
	return c.doneCh
}

// NegotiatedCipher returns the active AEAD cipher name selected during handshake.
func (c *ClientConn) NegotiatedCipher() string {
	if sc := c.cipherAtomic.Load(); sc != nil {
		return sc.Name()
	}
	return c.cfg.Cipher
}

func (c *ClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-c.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		c.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-c.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		c.pool.Put(item.buf)
		return n, item.addr, nil
	case <-c.readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-c.doneCh:
		c.closeMu.Lock()
		err := c.closeErr
		c.closeMu.Unlock()
		if err == nil {
			err = ErrConnClosed
		}
		return 0, nil, err
	}
}

func (c *ClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.doneCh:
		c.closeMu.Lock()
		err := c.closeErr
		c.closeMu.Unlock()
		if err == nil {
			err = ErrConnClosed
		}
		return 0, err
	default:
	}

	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return 0, ErrConnClosed
	}
	if len(p) > maxPlaintextForTemplate(&c.tpl, cipher) {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := c.pool.Get()
	hdrLen := c.tpl.HeaderLen()
	sealedLen, err := cipher.SealInto(frame[hdrLen:], p)
	if err != nil {
		c.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			c.fail(err)
		}
		return 0, err
	}

	c.stateMu.Lock()
	seq := c.sndNxt
	c.sndNxt += uint32(sealedLen)
	c.stateMu.Unlock()
	ack := c.rcvNxtAtomic.Load()

	nowNs := time.Now().UnixNano()
	prevTx := c.lastTxNano.Load()
	flags := packet.FlagACK
	if sealedLen < 1200 || nowNs-prevTx > int64(2*time.Millisecond) {
		flags = packet.FlagPSH | packet.FlagACK
	}
	win := c.winTrack.advertise(len(c.rxCh), cap(c.rxCh), seq)
	frameLen, err := c.tpl.BuildDataFrameWithOpts(frame[:], sealedLen, seq, ack, flags, win, c.nextIPID())
	if err != nil {
		c.pool.Put(frame)
		return 0, err
	}
	err = c.writer(frame[:frameLen])
	c.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	c.lastTxNano.Store(nowNs)
	if c.cfg.Hooks.OnTx != nil {
		c.cfg.Hooks.OnTx(len(p))
	}
	return len(p), nil
}

func (c *ClientConn) Close() error {
	c.sendFIN()
	c.fail(ErrConnClosed)
	// Drain any pooled buffers waiting in rxCh.
	for {
		select {
		case item := <-c.rxCh:
			c.pool.Put(item.buf)
		default:
			return nil
		}
	}
}

func (c *ClientConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *ClientConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *ClientConn) SetDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *ClientConn) SetReadDeadline(t time.Time) error {
	c.readDL.Set(t)
	return nil
}

func (c *ClientConn) SetWriteDeadline(t time.Time) error {
	return nil
}
