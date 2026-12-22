package faketcp

import (
	"errors"
	"sync"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/crypto"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/packet"
)

const maxFakeTCPBatch = 64

type fakeTCPBatchState struct {
	frames     [maxFakeTCPBatch]*[packet.MaxFrameSize]byte
	dstSlices  [maxFakeTCPBatch][]byte
	plainSlice [maxFakeTCPBatch][]byte
	sealedLens [maxFakeTCPBatch]int
	wireSlices [maxFakeTCPBatch][]byte
	scratch    [maxFakeTCPBatch][packet.MaxTCPPayload]byte
}

var batchStatePool = sync.Pool{
	New: func() any { return new(fakeTCPBatchState) },
}

func getBatchState() *fakeTCPBatchState {
	return batchStatePool.Get().(*fakeTCPBatchState)
}

func putBatchState(st *fakeTCPBatchState, clearFrames int) {
	for i := 0; i < clearFrames; i++ {
		st.frames[i] = nil
		st.dstSlices[i] = nil
		st.plainSlice[i] = nil
		st.wireSlices[i] = nil
	}
	batchStatePool.Put(st)
}

func readBatchFromCh(
	rxCh <-chan rxItem,
	pool *packet.FramePool,
	readDL *deadlineSignal,
	doneCh <-chan struct{},
	closedErr func() error,
	ms []ipv4.Message,
) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	if readDL.IsExpired() {
		return 0, ErrDeadlineExceed
	}

	var first rxItem
	select {
	case first = <-rxCh:
	default:
		select {
		case first = <-rxCh:
		case <-readDL.Chan():
			return 0, ErrDeadlineExceed
		case <-doneCh:
			return 0, closedErr()
		}
	}

	copyMsg := func(dst *ipv4.Message, item rxItem) {
		n := 0
		if len(dst.Buffers) > 0 {
			n = copy(dst.Buffers[0], item.buf[item.off:item.off+item.n])
		}
		pool.Put(item.buf)
		dst.N = n
		dst.Addr = item.addr
	}

	copyMsg(&ms[0], first)
	count := 1
	limit := len(ms)
	if limit > maxFakeTCPBatch {
		limit = maxFakeTCPBatch
	}
	for count < limit {
		select {
		case item := <-rxCh:
			copyMsg(&ms[count], item)
			count++
		default:
			return count, nil
		}
	}
	return count, nil
}

func flattenMsgPayload(msg *ipv4.Message, scratch *[packet.MaxTCPPayload]byte, maxPlain int) ([]byte, error) {
	if len(msg.Buffers) == 0 {
		return nil, nil
	}
	if len(msg.Buffers) == 1 {
		p := msg.Buffers[0]
		if len(p) > maxPlain {
			return nil, packet.ErrPayloadTooLarge
		}
		return p, nil
	}
	total := 0
	for _, b := range msg.Buffers {
		if total+len(b) > maxPlain {
			return nil, packet.ErrPayloadTooLarge
		}
		copy(scratch[total:], b)
		total += len(b)
	}
	return scratch[:total], nil
}

func (c *ClientConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	return readBatchFromCh(c.rxCh, c.pool, c.readDL, c.doneCh, c.getClosedErr, ms)
}

func (c *ClientConn) getClosedErr() error {
	c.closeMu.Lock()
	err := c.closeErr
	c.closeMu.Unlock()
	if err == nil {
		return ErrConnClosed
	}
	return err
}

func (c *ClientConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	select {
	case <-c.doneCh:
		return 0, c.getClosedErr()
	default:
	}

	cipher := c.cipherAtomic.Load()
	if cipher == nil {
		return 0, ErrConnClosed
	}

	st := getBatchState()
	maxUsed := 0
	defer func() { putBatchState(st, maxUsed) }()

	maxPlain := maxPlaintextForTemplate(&c.tpl, cipher)
	hdrLen := c.tpl.HeaderLen()
	sentTotal := 0
	for off := 0; off < len(ms); {
		end := off + maxFakeTCPBatch
		if end > len(ms) {
			end = len(ms)
		}
		chunk := ms[off:end]
		k := len(chunk)
		if k > maxUsed {
			maxUsed = k
		}

		releaseFrames := func(n int) {
			for i := 0; i < n; i++ {
				if st.frames[i] != nil {
					c.pool.Put(st.frames[i])
					st.frames[i] = nil
				}
			}
		}

		totalPlain := 0
		for i := 0; i < k; i++ {
			p, err := flattenMsgPayload(&chunk[i], &st.scratch[i], maxPlain)
			if err != nil {
				releaseFrames(i)
				return sentTotal, err
			}
			frame := c.pool.Get()
			st.frames[i] = frame
			st.dstSlices[i] = frame[hdrLen:]
			st.plainSlice[i] = p
			totalPlain += len(p)
		}

		if _, err := cipher.SealBatchInto(st.dstSlices[:k], st.plainSlice[:k], st.sealedLens[:k]); err != nil {
			releaseFrames(k)
			if errors.Is(err, crypto.ErrCounterExhausted) {
				c.fail(err)
			}
			return sentTotal, err
		}

		var sumSealed uint32
		for i := 0; i < k; i++ {
			sumSealed += uint32(st.sealedLens[i])
		}
		c.stateMu.Lock()
		baseSeq := c.sndNxt
		c.sndNxt += sumSealed
		c.stateMu.Unlock()
		ack := c.rcvNxtAtomic.Load()

		nowNs := time.Now().UnixNano()
		prevTx := c.lastTxNano.Load()
		rxLen, rxCap := len(c.rxCh), cap(c.rxCh)
		baseIPID := c.ipID.Add(uint32(k)) - uint32(k) + 1
		seq := baseSeq
		for i := 0; i < k; i++ {
			sl := st.sealedLens[i]
			flags := packet.FlagACK
			if i == k-1 || sl < 1200 || nowNs-prevTx > int64(2*time.Millisecond) {
				flags = packet.FlagPSH | packet.FlagACK
			}
			win := c.winTrack.advertise(rxLen, rxCap, seq)
			frameLen, err := c.tpl.BuildDataFrameWithOpts(st.frames[i][:], sl, seq, ack, flags, win, uint16(baseIPID+uint32(i)))
			if err != nil {
				releaseFrames(k)
				return sentTotal, err
			}
			st.wireSlices[i] = st.frames[i][:frameLen]
			seq += uint32(sl)
		}

		var writeErr error
		if c.batchWriter != nil {
			_, writeErr = c.batchWriter(st.wireSlices[:k])
		} else {
			for i := 0; i < k; i++ {
				if writeErr = c.writer(st.wireSlices[i]); writeErr != nil {
					break
				}
			}
		}
		releaseFrames(k)
		if writeErr != nil {
			return sentTotal, writeErr
		}
		c.lastTxNano.Store(nowNs)
		if c.cfg.Hooks.OnTx != nil && totalPlain > 0 {
			c.cfg.Hooks.OnTx(totalPlain)
		}
		sentTotal += k
		off = end
	}
	return sentTotal, nil
}

func (s *ServerConn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	return readBatchFromCh(s.rxCh, s.pool, s.readDL, s.doneCh, func() error { return ErrConnClosed }, ms)
}

func (s *ServerConn) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if len(ms) == 0 {
		return 0, nil
	}
	select {
	case <-s.doneCh:
		return 0, ErrConnClosed
	default:
	}

	st := getBatchState()
	maxUsed := 0
	defer func() { putBatchState(st, maxUsed) }()

	snap := s.activeSnap.Load()
	sentTotal := 0
	for off := 0; off < len(ms); {
		end := off + maxFakeTCPBatch
		if end > len(ms) {
			end = len(ms)
		}
		chunk := ms[off:end]
		k := len(chunk)
		if k > maxUsed {
			maxUsed = k
		}

		releaseFrames := func(n int) {
			for i := 0; i < n; i++ {
				if st.frames[i] != nil {
					s.pool.Put(st.frames[i])
					st.frames[i] = nil
				}
			}
		}

		nowNs := time.Now().UnixNano()
		rxLen, rxCap := len(s.rxCh), cap(s.rxCh)
		totalPlain := 0

		// Process contiguous runs belonging to the same peer so we acquire cipher.txMu,
		// peer.mu, and ipID atomic once per run (typically 1 run = entire batch).
		for runStart := 0; runStart < k; {
			pa, ok := chunk[runStart].Addr.(*PeerAddr)
			if !ok {
				releaseFrames(runStart)
				return sentTotal, ErrUnknownPeer
			}
			key := pa.Key()
			peer := (*snap)[key]
			if peer == nil {
				releaseFrames(runStart)
				return sentTotal, ErrUnknownPeer
			}
			runEnd := runStart + 1
			for runEnd < k {
				if npa, ok := chunk[runEnd].Addr.(*PeerAddr); ok && npa.Key() == key {
					runEnd++
				} else {
					break
				}
			}
			runLen := runEnd - runStart
			maxPlain := maxPlaintextForTemplate(&peer.tpl, peer.cipher)
			hdrLen := peer.tpl.HeaderLen()

			for i := runStart; i < runEnd; i++ {
				p, err := flattenMsgPayload(&chunk[i], &st.scratch[i], maxPlain)
				if err != nil {
					releaseFrames(i)
					return sentTotal, err
				}
				frame := s.pool.Get()
				st.frames[i] = frame
				st.dstSlices[i] = frame[hdrLen:]
				st.plainSlice[i] = p
				totalPlain += len(p)
			}

			if _, err := peer.cipher.SealBatchInto(
				st.dstSlices[runStart:runEnd],
				st.plainSlice[runStart:runEnd],
				st.sealedLens[runStart:runEnd],
			); err != nil {
				releaseFrames(runEnd)
				if errors.Is(err, crypto.ErrCounterExhausted) {
					s.mu.Lock()
					delete(s.active, key)
					s.publishActiveLocked()
					s.mu.Unlock()
				}
				return sentTotal, err
			}

			var sumSealed uint32
			for i := runStart; i < runEnd; i++ {
				sumSealed += uint32(st.sealedLens[i])
			}
			peer.mu.Lock()
			seq := peer.sndNxt
			peer.sndNxt += sumSealed
			peer.mu.Unlock()
			ack := peer.rcvNxtAtomic.Load()
			prevTx := peer.lastTxNano.Load()
			baseIPID := peer.ipID.Add(uint32(runLen)) - uint32(runLen) + 1

			for i := runStart; i < runEnd; i++ {
				sl := st.sealedLens[i]
				flags := packet.FlagACK
				if i == runEnd-1 || sl < 1200 || nowNs-prevTx > int64(2*time.Millisecond) {
					flags = packet.FlagPSH | packet.FlagACK
				}
				win := peer.winTrack.advertise(rxLen, rxCap, seq)
				frameLen, err := peer.tpl.BuildDataFrameWithOpts(
					st.frames[i][:], sl, seq, ack, flags, win, uint16(baseIPID+uint32(i-runStart)),
				)
				if err != nil {
					releaseFrames(runEnd)
					return sentTotal, err
				}
				st.wireSlices[i] = st.frames[i][:frameLen]
				seq += uint32(sl)
			}
			peer.lastTxNano.Store(nowNs)
			runStart = runEnd
		}

		var writeErr error
		if s.linkBatch != nil {
			_, writeErr = s.linkBatch.WritePacketBatch(st.wireSlices[:k])
		} else {
			for i := 0; i < k; i++ {
				if writeErr = s.link.WritePacketData(st.wireSlices[i]); writeErr != nil {
					break
				}
			}
		}
		releaseFrames(k)
		if writeErr != nil {
			return sentTotal, writeErr
		}
		if s.cfg.Hooks.OnTx != nil && totalPlain > 0 {
			s.cfg.Hooks.OnTx(totalPlain)
		}
		sentTotal += k
		off = end
	}
	return sentTotal, nil
}
