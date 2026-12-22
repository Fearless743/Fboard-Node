package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// StripeMagic is the leading byte on a smux stream identifying a striped pipe.
	// Standard un-striped streams begin with socks5.ProtoVer (0x01), preserving full backwards compatibility.
	StripeMagic byte = 0x02

	stripeHeaderLen    = 11        // 1B magic + 8B flowID + 1B count + 1B pipeIdx
	stripeChunkHdrLen  = 8         // 4B seq + 4B payload len (0 = FIN)
	stripeChunkSize    = 64 * 1024 // 1:1 aligned with socks5/vless 64 KiB relay buffer
	stripeFrameBufSize = stripeChunkHdrLen + stripeChunkSize
	stripeMaxChunkSize = 256 * 1024
	stripePipeQueueLen = 16               // 16 * 64 KiB = 1 MiB queued per pipe
	stripeMaxReorderB  = 32 * 1024 * 1024 // 32 MiB out-of-order reassembly cap
	stripeMaxPipes     = 8
	stripeOrphanTTL    = 10 * time.Second

	stripeReinjectMinInFlight = 256
	stripeReinjectStallAge    = 120 * time.Millisecond
)

var (
	errStripeClosed = errors.New("striped connection closed")
	errStripeProto  = errors.New("invalid striped chunk header")
)

type stripeChunk struct {
	frame      []byte // [4B seq][4B len][payload...]; len==0 means FIN
	fin        bool
	reinjected bool
	ref        *stripeFrameRef
}

type stripeFrameRef struct {
	frame      []byte
	sentAtNs   int64
	reinjected atomic.Bool
	refs       atomic.Int32
}

func newStripeFrameRef(frame []byte) *stripeFrameRef {
	r := &stripeFrameRef{frame: frame}
	r.refs.Store(1)
	return r
}

func (r *stripeFrameRef) retain() {
	r.refs.Add(1)
}

func (r *stripeFrameRef) release() {
	if r != nil && r.refs.Add(-1) == 0 {
		putStripeFrame(r.frame)
	}
}

var stripeFramePool = sync.Pool{
	New: func() any {
		b := make([]byte, stripeFrameBufSize)
		return &b
	},
}

var stripeRxPool = sync.Pool{
	New: func() any {
		b := make([]byte, stripeChunkSize)
		return &b
	},
}

func getStripeFrame(payloadLen int) []byte {
	total := stripeChunkHdrLen + payloadLen
	if total <= stripeFrameBufSize {
		bp := stripeFramePool.Get().(*[]byte)
		return (*bp)[:total]
	}
	return make([]byte, total)
}

func putStripeFrame(b []byte) {
	if cap(b) == stripeFrameBufSize {
		full := b[:stripeFrameBufSize]
		stripeFramePool.Put(&full)
	}
}

func getStripeRxBuf(n int) []byte {
	if n <= stripeChunkSize {
		bp := stripeRxPool.Get().(*[]byte)
		return (*bp)[:n]
	}
	return make([]byte, n)
}

func putStripeRxBuf(b []byte) {
	if cap(b) == stripeChunkSize {
		full := b[:stripeChunkSize]
		stripeRxPool.Put(&full)
	}
}

func writeStripePipeHeader(w io.Writer, flowID uint64, count, idx uint8) error {
	var hdr [stripeHeaderLen]byte
	hdr[0] = StripeMagic
	binary.BigEndian.PutUint64(hdr[1:9], flowID)
	hdr[9] = count
	hdr[10] = idx
	_, err := w.Write(hdr[:])
	return err
}

func readStripePipeHeaderRest(r io.Reader) (flowID uint64, count, idx uint8, err error) {
	var rest [stripeHeaderLen - 1]byte
	if _, err = io.ReadFull(r, rest[:]); err != nil {
		return 0, 0, 0, err
	}
	flowID = binary.BigEndian.Uint64(rest[0:8])
	count = rest[8]
	idx = rest[9]
	if count < 2 || count > stripeMaxPipes || idx >= count {
		return 0, 0, 0, fmt.Errorf("invalid stripe header count=%d idx=%d", count, idx)
	}
	return flowID, count, idx, nil
}

func randomFlowID() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

// StripedConn bonds N independent net.Conn pipes (typically N smux streams on N
// separate FakeTCP+KCP sessions) into a single ordered, reliable net.Conn.
// This multiplies single-thread TCP throughput on high-loss links by eliminating
// single-KCP-session Head-of-Line stalls.
type StripedConn struct {
	pipes          []net.Conn
	loadFns        []func() int
	txChs          []chan stripeChunk
	txReady        chan struct{}
	reinject       atomic.Bool
	reinjectPolicy atomic.Pointer[func() (bool, time.Duration)]

	headMu     sync.Mutex
	pipeHeads  []*stripeFrameRef // latest non-FIN chunk dispatched on each pipe (for MPTCP-style stall reinject)
	lastChkNs  atomic.Int64
	reinjCount atomic.Uint64

	writeMu  sync.Mutex
	txSeq    uint32
	txClosed bool
	rrCursor int

	txFlushMu   sync.Mutex
	txFlushCond *sync.Cond
	txPending   int
	txAborted   bool

	rxMu          sync.Mutex
	rxCond        *sync.Cond
	rxMap         map[uint32][]byte
	rxBuffered    int
	rxNext        uint32
	rxCur         []byte
	rxCurPool     []byte
	rxHasEOF      bool
	rxEOFSeq      uint32
	rxErr         error
	rxClosed      bool
	activeReaders int

	closeMu sync.Mutex
	closed  bool
	doneCh  chan struct{}
}

func NewStripedConn(pipes []net.Conn) *StripedConn {
	return NewStripedConnWithLoad(pipes, nil)
}

func NewStripedConnWithLoad(pipes []net.Conn, loadFns []func() int) *StripedConn {
	n := len(pipes)
	sc := &StripedConn{
		pipes:         pipes,
		loadFns:       loadFns,
		txChs:         make([]chan stripeChunk, n),
		txReady:       make(chan struct{}, n),
		pipeHeads:     make([]*stripeFrameRef, n),
		rxMap:         make(map[uint32][]byte, 64),
		activeReaders: n,
		doneCh:        make(chan struct{}),
	}
	sc.rxCond = sync.NewCond(&sc.rxMu)
	sc.txFlushCond = sync.NewCond(&sc.txFlushMu)

	for i := 0; i < n; i++ {
		sc.txChs[i] = make(chan stripeChunk, stripePipeQueueLen)
		go sc.writePipeLoop(i, pipes[i], sc.txChs[i])
		go sc.readPipeLoop(pipes[i])
	}
	return sc
}

// SetReinject enables or disables MPTCP-style opportunistic head-of-line chunk
// reinjection across healthy sibling pipes when one pipe stalls under burst loss.
// Only enable when the remote peer supports stale-duplicate seq discard.
func (sc *StripedConn) SetReinject(enable bool) {
	sc.reinject.Store(enable)
}

// SetReinjectPolicy attaches an optional dynamic gate returning whether
// opportunistic reinjection is allowed right now and the RTT-scaled minimum stall age.
func (sc *StripedConn) SetReinjectPolicy(fn func() (allow bool, minStallAge time.Duration)) {
	if fn == nil {
		sc.reinjectPolicy.Store(nil)
		return
	}
	sc.reinjectPolicy.Store(&fn)
}

// ReinjectCount returns how many stalled chunks were opportunistically reinjected.
func (sc *StripedConn) ReinjectCount() uint64 {
	return sc.reinjCount.Load()
}

func (sc *StripedConn) decTxPending() {
	sc.txFlushMu.Lock()
	sc.txPending--
	if sc.txPending <= 0 {
		sc.txFlushCond.Broadcast()
	}
	sc.txFlushMu.Unlock()
}

func (sc *StripedConn) writePipeLoop(pipeIdx int, pipe net.Conn, ch chan stripeChunk) {
	for {
		select {
		case <-sc.doneCh:
			return
		case chunk, ok := <-ch:
			if !ok {
				return
			}
			// Notify writers a queue slot opened up.
			select {
			case sc.txReady <- struct{}{}:
			default:
			}
			// Track latest non-FIN chunk on this pipe for zero-copy stall reinjection.
			if !chunk.fin && !chunk.reinjected && chunk.ref != nil && sc.reinject.Load() {
				chunk.ref.sentAtNs = time.Now().UnixNano()
				chunk.ref.retain()
				sc.headMu.Lock()
				old := sc.pipeHeads[pipeIdx]
				sc.pipeHeads[pipeIdx] = chunk.ref
				sc.headMu.Unlock()
				old.release()
			}
			_, err := pipe.Write(chunk.frame)
			if chunk.ref != nil {
				chunk.ref.release()
			} else {
				putStripeFrame(chunk.frame)
			}
			sc.decTxPending()
			if err != nil {
				sc.fail(err)
				return
			}
		}
	}
}

func (sc *StripedConn) readPipeLoop(pipe net.Conn) {
	var hdr [stripeChunkHdrLen]byte
	for {
		if _, err := io.ReadFull(pipe, hdr[:]); err != nil {
			sc.onPipeReadExit(err)
			return
		}
		seq := binary.BigEndian.Uint32(hdr[0:4])
		plen := binary.BigEndian.Uint32(hdr[4:8])
		if plen > stripeMaxChunkSize {
			sc.onPipeReadExit(errStripeProto)
			return
		}
		if plen == 0 {
			sc.rxMu.Lock()
			if !sc.rxHasEOF || seq < sc.rxEOFSeq {
				sc.rxHasEOF = true
				sc.rxEOFSeq = seq
			}
			sc.rxCond.Broadcast()
			sc.rxMu.Unlock()
			continue
		}

		buf := getStripeRxBuf(int(plen))
		if _, err := io.ReadFull(pipe, buf); err != nil {
			putStripeRxBuf(buf)
			sc.onPipeReadExit(err)
			return
		}

		sc.rxMu.Lock()
		// Backpressure out-of-order future chunks while NEVER blocking rxNext (deadlock-free).
		for sc.rxBuffered >= stripeMaxReorderB && seq != sc.rxNext && !sc.rxClosed && sc.rxErr == nil {
			sc.rxCond.Wait()
		}
		if sc.rxClosed || sc.rxErr != nil {
			sc.rxMu.Unlock()
			putStripeRxBuf(buf)
			return
		}
		if int32(seq-sc.rxNext) < 0 {
			// Stale duplicate already delivered via a faster sibling pipe (opportunistic reinject).
			putStripeRxBuf(buf)
		} else if _, dup := sc.rxMap[seq]; !dup {
			sc.rxMap[seq] = buf
			sc.rxBuffered += len(buf)
		} else {
			putStripeRxBuf(buf)
		}
		sc.rxCond.Broadcast()
		sc.rxMu.Unlock()
	}
}

func (sc *StripedConn) maybeReinjectStalledPipe(bestIdx int, bestInFlight int) {
	if !sc.reinject.Load() || sc.loadFns == nil || len(sc.pipes) < 2 {
		return
	}
	stallAge := stripeReinjectStallAge
	if fnPtr := sc.reinjectPolicy.Load(); fnPtr != nil && *fnPtr != nil {
		allow, minAge := (*fnPtr)()
		if !allow {
			return
		}
		if minAge > stallAge {
			stallAge = minAge
		}
	}
	if len(sc.txChs[bestIdx]) >= stripePipeQueueLen/2 {
		return
	}
	nowNs := time.Now().UnixNano()
	prevChk := sc.lastChkNs.Load()
	if nowNs-prevChk < int64(40*time.Millisecond) {
		return
	}
	if !sc.lastChkNs.CompareAndSwap(prevChk, nowNs) {
		return
	}

	// Find any sibling pipe whose KCP in-flight backlog has spiked sharply above the
	// healthiest pipe while its head chunk has remained un-advanced for >= stallAge.
	for i := range sc.pipes {
		if i == bestIdx || i >= len(sc.loadFns) || sc.loadFns[i] == nil {
			continue
		}
		inFlight := sc.loadFns[i]()
		if inFlight < stripeReinjectMinInFlight || inFlight < bestInFlight*3+128 {
			continue
		}
		sc.headMu.Lock()
		ref := sc.pipeHeads[i]
		if ref != nil && !ref.reinjected.Load() && (nowNs-ref.sentAtNs) >= int64(stallAge) {
			if ref.reinjected.CompareAndSwap(false, true) {
				// Transfer pipeHeads[i]'s ownership reference directly to txChs[bestIdx].
				sc.pipeHeads[i] = nil
				sc.headMu.Unlock()
				// Hand off a duplicate onto the healthiest sibling pipe (non-blocking).
				sc.txFlushMu.Lock()
				if sc.txAborted {
					sc.txFlushMu.Unlock()
					ref.release()
					return
				}
				sc.txPending++
				sc.txFlushMu.Unlock()
				select {
				case sc.txChs[bestIdx] <- stripeChunk{frame: ref.frame, reinjected: true, ref: ref}:
					sc.reinjCount.Add(1)
				default:
					ref.release()
					sc.decTxPending()
				}
				return
			}
		}
		sc.headMu.Unlock()
	}
}

func (sc *StripedConn) pickLeastLoadedPipe() int {
	bestIdx := -1
	bestScore := int(^uint(0) >> 1)
	bestInFlight := 0
	n := len(sc.txChs)
	for step := 0; step < n; step++ {
		i := (sc.rrCursor + step) % n
		l := len(sc.txChs[i])
		if l >= stripePipeQueueLen {
			continue
		}
		// Weight each queued 64 KiB chunk as ~48 KCP segments plus real-time KCP in-flight packets.
		inFlight := 0
		if sc.loadFns != nil && i < len(sc.loadFns) && sc.loadFns[i] != nil {
			inFlight = sc.loadFns[i]()
		}
		score := l*48 + inFlight
		if score < bestScore {
			bestScore = score
			bestIdx = i
			bestInFlight = inFlight
			if score == 0 {
				break
			}
		}
	}
	if bestIdx >= 0 {
		sc.rrCursor = (bestIdx + 1) % n
		sc.maybeReinjectStalledPipe(bestIdx, bestInFlight)
	}
	return bestIdx
}

func (sc *StripedConn) releaseChunk(chunk stripeChunk) {
	if chunk.ref != nil {
		chunk.ref.release()
	} else {
		putStripeFrame(chunk.frame)
	}
}

func (sc *StripedConn) enqueueChunk(chunk stripeChunk) error {
	sc.txFlushMu.Lock()
	if sc.txAborted {
		sc.txFlushMu.Unlock()
		sc.releaseChunk(chunk)
		return errStripeClosed
	}
	sc.txPending++
	sc.txFlushMu.Unlock()

	for {
		select {
		case <-sc.doneCh:
			sc.releaseChunk(chunk)
			sc.decTxPending()
			return errStripeClosed
		default:
		}
		idx := sc.pickLeastLoadedPipe()
		if idx >= 0 {
			select {
			case sc.txChs[idx] <- chunk:
				return nil
			case <-sc.doneCh:
				sc.releaseChunk(chunk)
				sc.decTxPending()
				return errStripeClosed
			default:
			}
		}
		select {
		case <-sc.txReady:
		case <-sc.doneCh:
			sc.releaseChunk(chunk)
			sc.decTxPending()
			return errStripeClosed
		}
	}
}

func (sc *StripedConn) Write(p []byte) (int, error) {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if sc.txClosed {
		return 0, errStripeClosed
	}
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > stripeChunkSize {
			n = stripeChunkSize
		}
		frame := getStripeFrame(n)
		seq := sc.txSeq
		sc.txSeq++
		binary.BigEndian.PutUint32(frame[0:4], seq)
		binary.BigEndian.PutUint32(frame[4:8], uint32(n))
		copy(frame[stripeChunkHdrLen:], p[:n])
		var ref *stripeFrameRef
		if sc.reinject.Load() && sc.loadFns != nil && len(sc.pipes) >= 2 {
			ref = newStripeFrameRef(frame)
		}
		if err := sc.enqueueChunk(stripeChunk{frame: frame, ref: ref}); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseWrite sends an ordered EOF marker and waits for all queued chunks and
// the FIN frame to be handed to the underlying pipes, without closing reads.
func (sc *StripedConn) CloseWrite() error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	if sc.txClosed {
		return nil
	}
	sc.txClosed = true
	seq := sc.txSeq
	sc.txSeq++
	frame := getStripeFrame(0)
	binary.BigEndian.PutUint32(frame[0:4], seq)
	binary.BigEndian.PutUint32(frame[4:8], 0)
	if err := sc.enqueueChunk(stripeChunk{frame: frame, fin: true}); err != nil {
		return err
	}
	// Wait until all queued chunks + FIN are flushed to the underlying pipes (or Close() aborts).
	sc.txFlushMu.Lock()
	for sc.txPending > 0 && !sc.txAborted {
		sc.txFlushCond.Wait()
	}
	sc.txFlushMu.Unlock()
	return nil
}

func (sc *StripedConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	sc.rxMu.Lock()
	defer sc.rxMu.Unlock()

	for {
		if len(sc.rxCur) > 0 {
			n := copy(p, sc.rxCur)
			sc.rxCur = sc.rxCur[n:]
			if len(sc.rxCur) == 0 && sc.rxCurPool != nil {
				putStripeRxBuf(sc.rxCurPool)
				sc.rxCurPool = nil
			}
			return n, nil
		}
		if chunk, ok := sc.rxMap[sc.rxNext]; ok {
			delete(sc.rxMap, sc.rxNext)
			sc.rxBuffered -= len(chunk)
			sc.rxNext++
			sc.rxCond.Broadcast()
			n := copy(p, chunk)
			if n < len(chunk) {
				sc.rxCur = chunk[n:]
				sc.rxCurPool = chunk
			} else {
				putStripeRxBuf(chunk)
			}
			return n, nil
		}
		if sc.rxHasEOF && sc.rxNext == sc.rxEOFSeq {
			return 0, io.EOF
		}
		if sc.rxErr != nil {
			return 0, sc.rxErr
		}
		if sc.rxClosed {
			return 0, io.EOF
		}
		sc.rxCond.Wait()
	}
}

func (sc *StripedConn) onPipeReadExit(err error) {
	sc.rxMu.Lock()
	sc.activeReaders--
	if sc.rxErr == nil {
		if errors.Is(err, io.EOF) {
			// A single pipe hitting EOF must NOT abort chunks still in flight on sibling pipes.
			// Only signal EOF when every pipe has exited and no explicit FIN was received.
			if sc.activeReaders <= 0 && !sc.rxHasEOF {
				sc.rxErr = io.EOF
			}
		} else if !sc.rxClosed {
			sc.rxErr = err
		}
	}
	sc.rxCond.Broadcast()
	sc.rxMu.Unlock()
}

func (sc *StripedConn) failRead(err error) {
	sc.rxMu.Lock()
	if sc.rxErr == nil && !sc.rxClosed {
		sc.rxErr = err
	}
	sc.rxCond.Broadcast()
	sc.rxMu.Unlock()
}

func (sc *StripedConn) fail(err error) {
	sc.failRead(err)
	_ = sc.Close()
}

func (sc *StripedConn) Close() error {
	sc.closeMu.Lock()
	first := !sc.closed
	sc.closed = true
	if first {
		close(sc.doneCh)
	}
	sc.closeMu.Unlock()

	if first {
		sc.txFlushMu.Lock()
		sc.txAborted = true
		sc.txFlushCond.Broadcast()
		sc.txFlushMu.Unlock()

		for _, p := range sc.pipes {
			_ = p.Close()
		}
		sc.headMu.Lock()
		for i, ref := range sc.pipeHeads {
			if ref != nil {
				ref.release()
				sc.pipeHeads[i] = nil
			}
		}
		sc.headMu.Unlock()
		sc.rxMu.Lock()
		sc.rxClosed = true
		for k, b := range sc.rxMap {
			putStripeRxBuf(b)
			delete(sc.rxMap, k)
		}
		sc.rxBuffered = 0
		if sc.rxCurPool != nil {
			putStripeRxBuf(sc.rxCurPool)
			sc.rxCurPool = nil
			sc.rxCur = nil
		}
		sc.rxCond.Broadcast()
		sc.rxMu.Unlock()
	}
	return nil
}

func (sc *StripedConn) LocalAddr() net.Addr  { return sc.pipes[0].LocalAddr() }
func (sc *StripedConn) RemoteAddr() net.Addr { return sc.pipes[0].RemoteAddr() }
func (sc *StripedConn) SetDeadline(t time.Time) error {
	for _, p := range sc.pipes {
		_ = p.SetDeadline(t)
	}
	return nil
}
func (sc *StripedConn) SetReadDeadline(t time.Time) error {
	for _, p := range sc.pipes {
		_ = p.SetReadDeadline(t)
	}
	return nil
}
func (sc *StripedConn) SetWriteDeadline(t time.Time) error {
	for _, p := range sc.pipes {
		_ = p.SetWriteDeadline(t)
	}
	return nil
}

// --- Server-side pipe rendezvous hub ---

type pendingStripe struct {
	pipes     []net.Conn
	loadFns   []func() int
	received  int
	createdAt time.Time
}

type stripeHub struct {
	mu      sync.Mutex
	pending map[uint64]*pendingStripe
	doneCh  chan struct{}
}

func newStripeHub() *stripeHub {
	h := &stripeHub{
		pending: make(map[uint64]*pendingStripe),
		doneCh:  make(chan struct{}),
	}
	go h.gcLoop()
	return h
}

func (h *stripeHub) gcLoop() {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-h.doneCh:
			return
		case now := <-t.C:
			h.mu.Lock()
			for id, ps := range h.pending {
				if now.Sub(ps.createdAt) >= stripeOrphanTTL {
					for _, p := range ps.pipes {
						if p != nil {
							_ = p.Close()
						}
					}
					delete(h.pending, id)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *stripeHub) close() {
	close(h.doneCh)
	h.mu.Lock()
	for id, ps := range h.pending {
		for _, p := range ps.pipes {
			if p != nil {
				_ = p.Close()
			}
		}
		delete(h.pending, id)
	}
	h.mu.Unlock()
}

// addPipe registers an incoming striped pipe and returns a ready *StripedConn once all N pipes arrive.
func (h *stripeHub) addPipe(flowID uint64, count, idx uint8, pipe net.Conn, loadFn func() int) *StripedConn {
	h.mu.Lock()
	defer h.mu.Unlock()

	ps, ok := h.pending[flowID]
	if !ok {
		ps = &pendingStripe{
			pipes:     make([]net.Conn, count),
			loadFns:   make([]func() int, count),
			createdAt: time.Now(),
		}
		h.pending[flowID] = ps
	}
	if len(ps.pipes) != int(count) || ps.pipes[idx] != nil {
		_ = pipe.Close()
		return nil
	}
	ps.pipes[idx] = pipe
	ps.loadFns[idx] = loadFn
	ps.received++
	if ps.received == int(count) {
		delete(h.pending, flowID)
		return NewStripedConnWithLoad(ps.pipes, ps.loadFns)
	}
	return nil
}

// prefixConn replays a single peeked byte before delegating reads to the underlying net.Conn.
type prefixConn struct {
	net.Conn
	first byte
	used  bool
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if !c.used && len(p) > 0 {
		p[0] = c.first
		c.used = true
		return 1, nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) WriteTo(w io.Writer) (int64, error) {
	var written int64
	if !c.used {
		c.used = true
		var b [1]byte
		b[0] = c.first
		nw, err := w.Write(b[:])
		written += int64(nw)
		if err != nil {
			return written, err
		}
		if nw != 1 {
			return written, io.ErrShortWrite
		}
	}
	n, err := io.Copy(w, c.Conn)
	return written + n, err
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
