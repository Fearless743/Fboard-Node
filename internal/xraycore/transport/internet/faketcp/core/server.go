package faketcp

import (
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/packet"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

type ServerConfig struct {
	Env            rawlink.NetEnv
	ListenPort     uint16
	DualStack      bool // accept both IPv4 and IPv6 clients on ListenPort and reply from pkt.DstIP
	PSK            []byte
	Cipher         string
	TLS            crypto.TLSOptions
	FallbackAddr   string // optional real HTTPS fallback target for unauthenticated active probes
	VerifyChecksum bool
	PendingLimit   int
	PendingTimeout time.Duration
	SessionTimeout time.Duration
	Hooks          Hooks
	// Optional deterministic ISN for testing 32-bit sequence wrap-around.
	InitialSeq *uint32
}

const (
	maxPendingTLSClientHello = 4096
	maxPendingTLSOOO         = 4
)

type pendingEntry struct {
	mu            sync.Mutex
	srcMAC        [6]byte
	tpl           packet.HeaderTemplate
	peerOffer     packet.TCPOffer
	isnC          uint32
	isnS          uint32
	createdAt     time.Time
	chStarted     bool
	chExpectedLen int
	chRcvNxt      uint32
	chBuf         []byte
	chOOO         map[uint32][]byte
}

type activePeer struct {
	mu               sync.Mutex
	key              PeerKey
	addr             net.Addr // pre-boxed net.Addr to avoid RX heap allocs
	srcMAC           [6]byte
	tpl              packet.HeaderTemplate
	cipher           *crypto.SessionCipher
	sndNxt           uint32
	rcvNxtAtomic     atomic.Uint32
	authSeq          uint32
	cachedServerAuth []byte
	hasCachedAuth    atomic.Bool
	lastSeen         atomic.Int64
	lastTxNano       atomic.Int64
	ipID             atomic.Uint32
	winTrack         tcpWindowTracker
}

type rxDecryptJob struct {
	peer  *activePeer
	seq   uint32
	buf   *[packet.MaxFrameSize]byte
	n     int
	nowNs int64
}

type ServerConn struct {
	cfg       ServerConfig
	link      rawlink.RawLink
	linkBatch rawlink.BatchWriter
	localAddr *PeerAddr
	pool      *packet.FramePool

	mu            sync.RWMutex
	pending       map[PeerKey]*pendingEntry
	active        map[PeerKey]*activePeer
	activeSnap    atomic.Pointer[map[PeerKey]*activePeer]
	fallbacks     map[PeerKey]*fallbackPeer
	fallbackCount atomic.Int32
	coarseNowNs   atomic.Int64

	rxWorkers []chan rxDecryptJob
	rxCh      chan rxItem
	readDL    *deadlineSignal
	closeMu   sync.Mutex
	closed    bool
	doneCh    chan struct{}
}

func ListenServer(link rawlink.RawLink, cfg ServerConfig) (*ServerConn, error) {
	if cfg.Env.LocalIP.IsValid() {
		cfg.Env.LocalIP = cfg.Env.LocalIP.Unmap()
	}
	if cfg.Cipher == "" {
		cfg.Cipher = crypto.CipherAuto
	}
	if cfg.TLS.Cipher == "" {
		cfg.TLS.Cipher = cfg.Cipher
	}
	if cfg.PendingLimit <= 0 {
		cfg.PendingLimit = 4096
	}
	if cfg.PendingTimeout <= 0 {
		cfg.PendingTimeout = 5 * time.Second
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = 90 * time.Second
	}
	if cfg.TLS.Enabled && cfg.TLS.Flights == nil {
		cfg.TLS.Flights = crypto.NewTLSFlightStore()
	}

	nWorkers := runtime.NumCPU()
	if nWorkers < 2 {
		nWorkers = 0
	} else if nWorkers > 4 {
		nWorkers = 4
	}
	var workers []chan rxDecryptJob
	if nWorkers > 0 {
		workers = make([]chan rxDecryptJob, nWorkers)
		for i := range workers {
			workers[i] = make(chan rxDecryptJob, 4096)
		}
	}

	bw, _ := link.(rawlink.BatchWriter)
	initActive := make(map[PeerKey]*activePeer)
	s := &ServerConn{
		cfg:       cfg,
		link:      link,
		linkBatch: bw,
		localAddr: NewPeerAddr(cfg.Env.LocalIP, cfg.ListenPort),
		pool:      packet.NewFramePool(),
		pending:   make(map[PeerKey]*pendingEntry),
		active:    make(map[PeerKey]*activePeer),
		fallbacks: make(map[PeerKey]*fallbackPeer),
		rxWorkers: workers,
		rxCh:      make(chan rxItem, 8192),
		readDL:    newDeadlineSignal(),
		doneCh:    make(chan struct{}),
	}
	s.activeSnap.Store(&initActive)
	s.coarseNowNs.Store(time.Now().UnixNano())
	for _, ch := range s.rxWorkers {
		go s.rxWorkerLoop(ch)
	}
	go s.readLoop()
	go s.gcLoop()
	return s, nil
}

func (s *ServerConn) PendingCount() int {
	s.mu.RLock()
	n := len(s.pending)
	s.mu.RUnlock()
	return n
}

func (s *ServerConn) ActiveCount() int {
	s.mu.RLock()
	n := len(s.active)
	s.mu.RUnlock()
	return n
}

// SetTLSFlights atomically updates the sampled real-site TLS 1.3 ServerHello flight
// shapes used when answering authenticated TLS-camouflaged clients.
func (s *ServerConn) SetTLSFlights(profiles []crypto.TLSFlightProfile) {
	if s.cfg.TLS.Flights != nil {
		s.cfg.TLS.Flights.Set(profiles)
	}
}

// TLSFlightCount returns the number of active sampled ServerHello flight profiles.
func (s *ServerConn) TLSFlightCount() int {
	if s.cfg.TLS.Flights == nil {
		return 0
	}
	return s.cfg.TLS.Flights.Count()
}

func (s *ServerConn) PeerMAC(key PeerKey) ([6]byte, bool) {
	s.mu.RLock()
	p, ok := s.active[key]
	s.mu.RUnlock()
	if !ok {
		return [6]byte{}, false
	}
	return p.srcMAC, true
}

func (s *ServerConn) publishActiveLocked() {
	snap := make(map[PeerKey]*activePeer, len(s.active))
	for k, v := range s.active {
		snap[k] = v
	}
	s.activeSnap.Store(&snap)
}

func (s *ServerConn) lookupActive(key PeerKey) *activePeer {
	snap := s.activeSnap.Load()
	return (*snap)[key]
}

func (s *ServerConn) readLoop() {
	var parsed packet.ParsedFrame
	var pktCount uint32
	nowNs := time.Now().UnixNano()
	s.coarseNowNs.Store(nowNs)
	for {
		raw, err := s.link.ZeroCopyReadPacketData()
		if err != nil {
			_ = s.Close()
			return
		}
		if err := packet.ParseFrameDataFast(raw, s.cfg.VerifyChecksum, &parsed); err != nil {
			continue
		}
		if parsed.DstPort != s.cfg.ListenPort {
			continue
		}
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() {
			if s.cfg.Env.LocalIP.IsUnspecified() {
				if parsed.DstIP.Is6() != s.cfg.Env.LocalIP.Is6() {
					continue
				}
			} else if parsed.DstIP != s.cfg.Env.LocalIP {
				continue
			}
		}
		pktCount++
		if (pktCount & 63) == 0 {
			nowNs = time.Now().UnixNano()
			s.coarseNowNs.Store(nowNs)
		}
		s.handleFrame(&parsed, nowNs)
	}
}

func (s *ServerConn) handleFrame(pkt *packet.ParsedFrame, nowNs int64) {
	key := PeerKey{IP: pkt.SrcIP, Port: pkt.SrcPort}

	// 1. SYN (without ACK): register in bounded Pending Table and reply SYN-ACK.
	if (pkt.Flags&packet.FlagSYN) != 0 && (pkt.Flags&packet.FlagACK) == 0 {
		s.handleSYN(key, pkt, time.Now())
		return
	}

	// Check active fallback probe relay before normal packet handling (lock-free skip when empty).
	if s.fallbackCount.Load() > 0 {
		s.mu.RLock()
		fp := s.fallbacks[key]
		s.mu.RUnlock()
		if fp != nil {
			s.handleFallbackFrame(fp, pkt)
			return
		}
	}

	// Ignore RST/FIN on server without emitting anything.
	if (pkt.Flags & packet.FlagRST) != 0 {
		return
	}

	if len(pkt.Payload) == 0 {
		// Pure ACK: refresh active peer lastSeen if known.
		if ap := s.lookupActive(key); ap != nil {
			ap.lastSeen.Store(nowNs)
		}
		return
	}

	if s.cfg.TLS.Enabled {
		// Lock-free active peer lookup so virtual multi-segment TLS continuation
		// packets (arbitrary high-entropy first byte) decrypt directly on the fast path.
		if ap := s.lookupActive(key); ap != nil {
			if pkt.Payload[0] == crypto.TLSRecordChangeCipherSpec {
				advanceSeqAtomic(&ap.rcvNxtAtomic, pkt.Seq+uint32(len(pkt.Payload)))
				ap.lastSeen.Store(nowNs)
				return
			}
			if pkt.Payload[0] == crypto.TLSRecordHandshake && ap.hasCachedAuth.Load() {
				s.handleClientAuth(key, pkt, time.Now())
				return
			}
			// Ignore late retransmitted ClientHello continuation segments after promotion.
			if ap.hasCachedAuth.Load() && !SeqAfter(pkt.Seq+uint32(len(pkt.Payload)), ap.rcvNxtAtomic.Load()) {
				return
			}
			s.handleDataPeer(key, ap, pkt, nowNs)
			return
		}
		// Unauthenticated peer: attempt TLS ClientHello auth (or fallback in Step 4).
		s.handleClientAuth(key, pkt, time.Now())
		return
	}

	switch pkt.Payload[0] {
	case crypto.FrameClientAuth:
		s.handleClientAuth(key, pkt, time.Now())
	case crypto.FrameData:
		if ap := s.lookupActive(key); ap != nil {
			s.handleDataPeer(key, ap, pkt, nowNs)
		} else if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
	default:
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
	}
}

func (s *ServerConn) handleSYN(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	s.mu.Lock()
	pe, exists := s.pending[key]
	if !exists {
		if len(s.pending) >= s.cfg.PendingLimit {
			// Evict expired pending entries first.
			for k, v := range s.pending {
				if now.Sub(v.createdAt) >= s.cfg.PendingTimeout {
					delete(s.pending, k)
				}
			}
			if len(s.pending) >= s.cfg.PendingLimit {
				s.mu.Unlock()
				if s.cfg.Hooks.OnAuthDrop != nil {
					s.cfg.Hooks.OnAuthDrop()
				}
				return
			}
		}
		isnS := cryptoRandUint32()
		if s.cfg.InitialSeq != nil {
			isnS = *s.cfg.InitialSeq
		}
		dstIP := pkt.DstIP
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() && !s.cfg.Env.LocalIP.IsUnspecified() {
			dstIP = s.cfg.Env.LocalIP
		}
		pe = &pendingEntry{
			srcMAC: pkt.SrcMAC,
			tpl: packet.NewHeaderTemplate(
				net.HardwareAddr(s.cfg.Env.LocalMAC[:]),
				net.HardwareAddr(pkt.SrcMAC[:]),
				dstIP,
				pkt.SrcIP,
				s.cfg.ListenPort,
				pkt.SrcPort,
			),
			peerOffer: packet.ParseTCPOptions(pkt.Options),
			isnC:      pkt.Seq,
			isnS:      isnS,
			createdAt: now,
		}
		pe.tpl.SetTTL(serverProfileLinux.ttl)
		s.pending[key] = pe
	} else {
		pe.isnC = pkt.Seq
		pe.srcMAC = pkt.SrcMAC
		pe.peerOffer = packet.ParseTCPOptions(pkt.Options)
		pe.createdAt = now
	}
	tpl := pe.tpl
	peerOffer := pe.peerOffer
	isnS := pe.isnS
	ackNum := pe.isnC + 1
	s.mu.Unlock()

	buf := s.pool.Get()
	var optBuf [12]byte
	synOpts := buildServerSYNACKOptions(optBuf[:], peerOffer, tpl.IsIPv6())
	synWin := serverProfileLinux.synWindow(tpl.IsIPv6())
	// Authentic Linux server SYN-ACKs emit IPv4 Identification = 0 (DF=1).
	n := tpl.BuildSYNACKWithOpts(buf[:], isnS, ackNum, synWin, synOpts, 0)
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) handleClientAuth(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	// Idempotent re-reply if client already promoted but missed ServerAuth.
	s.mu.RLock()
	ap := s.active[key]
	s.mu.RUnlock()
	if ap != nil {
		ap.mu.Lock()
		cached := ap.cachedServerAuth
		authSeq := ap.authSeq
		rcvNxt := ap.rcvNxtAtomic.Load()
		tpl := ap.tpl
		ap.mu.Unlock()
		if len(cached) > 0 {
			ap.lastSeen.Store(now.UnixNano())
			s.sendAuthFlight(&tpl, cached, authSeq, rcvNxt, &ap.ipID, &ap.winTrack)
		} else if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	s.mu.RLock()
	pe := s.pending[key]
	s.mu.RUnlock()
	if pe == nil || now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	var serverAuth []byte
	var sessCipher *crypto.SessionCipher
	var err error
	authPayload := pkt.Payload
	authStartSeq := pkt.Seq
	if s.cfg.TLS.Enabled {
		// Reassemble multi-segment / out-of-order TLS ClientHello (e.g. Chrome 155 ~1955B).
		var needMore bool
		var ackNum uint32
		var extraOOO map[uint32][]byte
		authPayload, authStartSeq, needMore, ackNum, extraOOO = pe.ingestTLSClientHello(pkt.Seq, pkt.Payload)
		if needMore {
			// Immediately ACK contiguous received bytes like real Linux TCP.
			buf := s.pool.Get()
			win := serverProfileLinux.initWindow(pe.tpl.IsIPv6()) >> serverProfileLinux.wscale
			n := pe.tpl.BuildACKWithWindow(buf[:], pe.isnS+1, ackNum, uint16(win), uint16(cryptoRandUint32()&0xFFFF))
			_ = s.link.WritePacketData(buf[:n])
			s.pool.Put(buf)
			return
		}
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, pe.isnC, pe.isnS, authPayload, s.cfg.Cipher, s.cfg.TLS)
		if err != nil {
			if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
			if s.cfg.FallbackAddr != "" {
				fbPkt := *pkt
				fbPkt.Seq = authStartSeq
				fbPkt.Payload = authPayload
				s.startFallback(key, pe, &fbPkt)
				if len(extraOOO) > 0 {
					s.mu.RLock()
					fp := s.fallbacks[key]
					s.mu.RUnlock()
					if fp != nil {
						for oSeq, oData := range extraOOO {
							op := *pkt
							op.Seq = oSeq
							op.Payload = oData
							s.handleFallbackFrame(fp, &op)
						}
					}
				}
			}
			return
		}
	} else {
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, pe.isnC, pe.isnS, pkt.Payload, s.cfg.Cipher)
		if err != nil {
			if s.cfg.Hooks.OnAuthDrop != nil {
				s.cfg.Hooks.OnAuthDrop()
			}
			return
		}
	}

	rcvNxt := pe.isnC + 1
	endSeq := authStartSeq + uint32(len(authPayload))
	if SeqAfter(endSeq, rcvNxt) {
		rcvNxt = endSeq
	}
	authSeq := pe.isnS + 1
	peer := &activePeer{
		key:              key,
		addr:             NewPeerAddr(pkt.SrcIP, pkt.SrcPort),
		srcMAC:           pe.srcMAC,
		tpl:              pe.tpl,
		cipher:           sessCipher,
		sndNxt:           authSeq + uint32(len(serverAuth)),
		authSeq:          authSeq,
		cachedServerAuth: serverAuth,
	}
	peer.rcvNxtAtomic.Store(rcvNxt)
	peer.hasCachedAuth.Store(len(serverAuth) > 0)
	peer.ipID.Store(cryptoRandUint32() & 0xFFFF)
	peer.lastSeen.Store(now.UnixNano())
	peer.lastTxNano.Store(now.UnixNano())
	peer.winTrack.init(serverProfileLinux.initWindow(pe.tpl.IsIPv6()), serverProfileLinux.maxWin, serverProfileLinux.wscale)
	peer.winTrack.setNegotiatedScale(serverProfileLinux.wscale, pe.peerOffer.Scale)
	peer.winTrack.onRecv(uint32(len(authPayload)))

	s.mu.Lock()
	delete(s.pending, key)
	s.active[key] = peer
	s.publishActiveLocked()
	s.mu.Unlock()

	s.sendAuthFlight(&peer.tpl, serverAuth, authSeq, rcvNxt, &peer.ipID, &peer.winTrack)
}

func isTLSClientHelloStart(payload []byte) (int, bool) {
	if len(payload) < 5 || payload[0] != crypto.TLSRecordHandshake {
		return 0, false
	}
	ver := binary.BigEndian.Uint16(payload[1:3])
	if ver != crypto.TLSVersion10 && ver != crypto.TLSVersion12 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	total := 5 + recLen
	if recLen < 4 || total > maxPendingTLSClientHello {
		return 0, false
	}
	return total, true
}

// ingestTLSClientHello reassembles multi-segment and out-of-order TLS ClientHello
// records (such as Chrome 155 ~1955B with X25519MLKEM768) while keeping single-segment
// handshakes on a zero-allocation fast path.
func (pe *pendingEntry) ingestTLSClientHello(seq uint32, payload []byte) (out []byte, startSeq uint32, needMore bool, ackNum uint32, extraOOO map[uint32][]byte) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	isnStart := pe.isnC + 1
	if !pe.chStarted {
		if seq == isnStart {
			total, ok := isTLSClientHelloStart(payload)
			if !ok {
				extra := pe.chOOO
				pe.chOOO = nil
				return payload, seq, false, 0, extra
			}
			if len(payload) >= total {
				return payload, seq, false, 0, nil
			}
			pe.chStarted = true
			pe.chExpectedLen = total
			pe.chRcvNxt = isnStart
			pe.chBuf = make([]byte, 0, total)
		} else if len(payload) > 0 && SeqAfter(seq, isnStart) {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxPendingTLSClientHello && len(pe.chOOO) < maxPendingTLSOOO {
				if pe.chOOO == nil {
					pe.chOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := pe.chOOO[seq]; !exists || len(payload) > len(prev) {
					pe.chOOO[seq] = append([]byte(nil), payload...)
				}
				return nil, isnStart, true, isnStart, nil
			}
			return payload, seq, false, 0, nil
		} else {
			return payload, seq, false, 0, nil
		}
	}

	if len(payload) > 0 {
		endSeq := seq + uint32(len(payload))
		if !SeqAfter(seq, pe.chRcvNxt) {
			if SeqAfter(endSeq, pe.chRcvNxt) {
				skip := int(pe.chRcvNxt - seq)
				need := pe.chExpectedLen - len(pe.chBuf)
				chunk := payload[skip:]
				if len(chunk) > need {
					chunk = chunk[:need]
				}
				pe.chBuf = append(pe.chBuf, chunk...)
				pe.chRcvNxt += uint32(len(chunk))
			}
		} else if len(pe.chOOO) < maxPendingTLSOOO {
			rel := uint32(seq - isnStart)
			if int(rel)+len(payload) <= maxPendingTLSClientHello {
				if pe.chOOO == nil {
					pe.chOOO = make(map[uint32][]byte, 2)
				}
				if prev, exists := pe.chOOO[seq]; !exists || len(payload) > len(prev) {
					pe.chOOO[seq] = append([]byte(nil), payload...)
				}
			}
		}
	}

	for len(pe.chOOO) > 0 && len(pe.chBuf) < pe.chExpectedLen {
		progressed := false
		for oSeq, oData := range pe.chOOO {
			oEnd := oSeq + uint32(len(oData))
			if !SeqAfter(oSeq, pe.chRcvNxt) {
				delete(pe.chOOO, oSeq)
				if SeqAfter(oEnd, pe.chRcvNxt) {
					skip := int(pe.chRcvNxt - oSeq)
					need := pe.chExpectedLen - len(pe.chBuf)
					chunk := oData[skip:]
					if len(chunk) > need {
						chunk = chunk[:need]
					}
					pe.chBuf = append(pe.chBuf, chunk...)
					pe.chRcvNxt += uint32(len(chunk))
					progressed = true
				}
			}
		}
		if !progressed {
			break
		}
	}

	if len(pe.chBuf) >= pe.chExpectedLen {
		full := pe.chBuf[:pe.chExpectedLen]
		pe.chBuf = nil
		pe.chOOO = nil
		pe.chStarted = false
		return full, isnStart, false, 0, nil
	}
	return nil, isnStart, true, pe.chRcvNxt, nil
}

func (s *ServerConn) sendAuthFlight(tpl *packet.HeaderTemplate, payload []byte, seq, ack uint32, ipID *atomic.Uint32, winTrack *tcpWindowTracker) {
	segs := crypto.SplitTLSRecordsForTCP(payload, 1360)
	curSeq := seq
	hdrLen := tpl.HeaderLen()
	for i, seg := range segs {
		buf := s.pool.Get()
		copy(buf[hdrLen:], seg)
		flags := packet.FlagACK
		if i == len(segs)-1 {
			flags = packet.FlagPSH | packet.FlagACK
		}
		win := winTrack.advertise(len(s.rxCh), cap(s.rxCh), curSeq)
		n, err := tpl.BuildDataFrameWithOpts(buf[:], len(seg), curSeq, ack, flags, win, uint16(ipID.Add(1)))
		if err == nil {
			_ = s.link.WritePacketData(buf[:n])
		}
		s.pool.Put(buf)
		curSeq += uint32(len(seg))
	}
}

func (s *ServerConn) rxWorkerLoop(ch chan rxDecryptJob) {
	for {
		select {
		case <-s.doneCh:
			for {
				select {
				case job := <-ch:
					s.pool.Put(job.buf)
				default:
					return
				}
			}
		case job := <-ch:
			s.decryptAndDeliverOwned(job.peer, job.seq, job.buf, job.n, job.nowNs)
		}
	}
}

func (s *ServerConn) finishDeliver(peer *activePeer, endSeq uint32, wireLen int, outBuf *[packet.MaxFrameSize]byte, outOff, outLen int, nowNs int64) {
	peer.winTrack.onRecv(uint32(wireLen))
	advanceSeqAtomic(&peer.rcvNxtAtomic, endSeq)
	if peer.hasCachedAuth.Load() {
		peer.mu.Lock()
		peer.cachedServerAuth = nil
		peer.hasCachedAuth.Store(false)
		peer.mu.Unlock()
	}
	peer.lastSeen.Store(nowNs)

	if s.cfg.Hooks.OnRx != nil {
		s.cfg.Hooks.OnRx(outLen)
	}

	select {
	case s.rxCh <- rxItem{buf: outBuf, off: outOff, n: outLen, addr: peer.addr}:
	default:
		s.pool.Put(outBuf)
	}
}

func (s *ServerConn) decryptAndDeliverOwned(peer *activePeer, seq uint32, cipherBuf *[packet.MaxFrameSize]byte, payloadLen int, nowNs int64) {
	off, n, err := peer.cipher.OpenInPlace(cipherBuf[:payloadLen])
	if err != nil {
		s.pool.Put(cipherBuf)
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	s.finishDeliver(peer, seq+uint32(payloadLen), payloadLen, cipherBuf, off, n, nowNs)
}

func (s *ServerConn) decryptAndDeliver(peer *activePeer, seq uint32, payload []byte, nowNs int64) {
	plainBuf := s.pool.Get()
	plain, err := peer.cipher.OpenInto(plainBuf[:], payload)
	if err != nil {
		s.pool.Put(plainBuf)
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	s.finishDeliver(peer, seq+uint32(len(payload)), len(payload), plainBuf, 0, len(plain), nowNs)
}

func (s *ServerConn) handleDataPeer(key PeerKey, peer *activePeer, pkt *packet.ParsedFrame, nowNs int64) {
	// Dispatch non-empty data frames from authenticated peers to per-session sharded
	// multi-core AEAD decrypt workers on >=2 CPUs, preserving strict FIFO order per flow.
	// When the shard queue is empty, small packets (<=256B, e.g. KCP ACKs on download
	// servers) decrypt inline to avoid unnecessary copy + channel futex wakeups.
	if nWorkers := len(s.rxWorkers); nWorkers > 0 && len(pkt.Payload) > 0 && len(pkt.Payload) <= packet.MaxFrameSize {
		shard := peerKeyShard(key, nWorkers)
		ch := s.rxWorkers[shard]
		if len(pkt.Payload) <= rxInlineFastPathMaxBytes && len(ch) == 0 {
			s.decryptAndDeliver(peer, pkt.Seq, pkt.Payload, nowNs)
			return
		}
		cipherBuf := s.pool.Get()
		copy(cipherBuf[:], pkt.Payload)
		select {
		case ch <- rxDecryptJob{
			peer:  peer,
			seq:   pkt.Seq,
			buf:   cipherBuf,
			n:     len(pkt.Payload),
			nowNs: nowNs,
		}:
		default:
			s.pool.Put(cipherBuf)
		}
		return
	}

	s.decryptAndDeliver(peer, pkt.Seq, pkt.Payload, nowNs)
}

func (s *ServerConn) gcLoop() {
	interval := s.cfg.PendingTimeout / 2
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	if interval > time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.doneCh:
			return
		case now := <-ticker.C:
			s.coarseNowNs.Store(now.UnixNano())
			s.mu.Lock()
			for k, pe := range s.pending {
				if now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
					delete(s.pending, k)
				}
			}
			activeChanged := false
			for k, ap := range s.active {
				last := time.Unix(0, ap.lastSeen.Load())
				if now.Sub(last) >= s.cfg.SessionTimeout {
					delete(s.active, k)
					activeChanged = true
				}
			}
			if activeChanged {
				s.publishActiveLocked()
			}
			s.mu.Unlock()
		}
	}
}

func (s *ServerConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if s.readDL.IsExpired() {
		return 0, nil, ErrDeadlineExceed
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	default:
	}
	select {
	case item := <-s.rxCh:
		n := copy(p, item.buf[item.off:item.off+item.n])
		s.pool.Put(item.buf)
		return n, item.addr, nil
	case <-s.readDL.Chan():
		return 0, nil, ErrDeadlineExceed
	case <-s.doneCh:
		return 0, nil, ErrConnClosed
	}
}

func (s *ServerConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-s.doneCh:
		return 0, ErrConnClosed
	default:
	}
	pa, ok := addr.(*PeerAddr)
	if !ok {
		return 0, ErrUnknownPeer
	}

	peer := s.lookupActive(pa.Key())
	if peer == nil {
		return 0, ErrUnknownPeer
	}
	if len(p) > maxPlaintextForTemplate(&peer.tpl, peer.cipher) {
		return 0, packet.ErrPayloadTooLarge
	}

	frame := s.pool.Get()
	hdrLen := peer.tpl.HeaderLen()
	sealedLen, err := peer.cipher.SealInto(frame[hdrLen:], p)
	if err != nil {
		s.pool.Put(frame)
		if errors.Is(err, crypto.ErrCounterExhausted) {
			s.mu.Lock()
			delete(s.active, pa.Key())
			s.publishActiveLocked()
			s.mu.Unlock()
		}
		return 0, err
	}

	peer.mu.Lock()
	seq := peer.sndNxt
	peer.sndNxt += uint32(sealedLen)
	peer.mu.Unlock()
	ack := peer.rcvNxtAtomic.Load()

	nowNs := time.Now().UnixNano()
	prevTx := peer.lastTxNano.Load()
	flags := packet.FlagACK
	if sealedLen < 1200 || nowNs-prevTx > int64(2*time.Millisecond) {
		flags = packet.FlagPSH | packet.FlagACK
	}
	win := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), seq)
	frameLen, err := peer.tpl.BuildDataFrameWithOpts(frame[:], sealedLen, seq, ack, flags, win, uint16(peer.ipID.Add(1)))
	if err != nil {
		s.pool.Put(frame)
		return 0, err
	}
	err = s.link.WritePacketData(frame[:frameLen])
	s.pool.Put(frame)
	if err != nil {
		return 0, err
	}
	peer.lastTxNano.Store(nowNs)
	if s.cfg.Hooks.OnTx != nil {
		s.cfg.Hooks.OnTx(len(p))
	}
	return len(p), nil
}

func (s *ServerConn) Close() error {
	s.closeMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.doneCh)
		s.mu.Lock()
		for _, fp := range s.fallbacks {
			fp.close()
		}
		s.mu.Unlock()
	}
	s.closeMu.Unlock()
	for {
		select {
		case item := <-s.rxCh:
			s.pool.Put(item.buf)
		default:
			return nil
		}
	}
}

func (s *ServerConn) LocalAddr() net.Addr { return s.localAddr }

func (s *ServerConn) SetDeadline(t time.Time) error {
	s.readDL.Set(t)
	return nil
}

func (s *ServerConn) SetReadDeadline(t time.Time) error {
	s.readDL.Set(t)
	return nil
}

func (s *ServerConn) SetWriteDeadline(t time.Time) error {
	return nil
}
