package faketcp

import (
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/packet"
	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/rawlink"
)

const rxInlineFastPathMaxBytes = 256

type muxPortHandler struct {
	onFrame      func(*packet.ParsedFrame)
	onOwnedFrame func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte)
}

type muxRXJob struct {
	onFrame func(*packet.ParsedFrame)
	onOwned func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte)
	parsed  packet.ParsedFrame
	buf     *[packet.MaxFrameSize]byte
}

// ClientMux demultiplexes a single shared RawLink across multiple client Fake-TCP
// connections (supporting conn_num > 1 and ephemeral port rotation on reconnect
// without reopening libpcap/Npcap handles).
type ClientMux struct {
	link           rawlink.RawLink
	linkBatch      rawlink.BatchWriter
	verifyChecksum bool
	pool           *packet.FramePool
	rxWorkers      []chan muxRXJob
	workerWG       sync.WaitGroup

	mu           sync.Mutex
	handlers     map[uint16]muxPortHandler
	handlersSnap atomic.Pointer[map[uint16]muxPortHandler]
	closed       bool
	done         chan struct{}
}

func NewClientMux(link rawlink.RawLink, verifyChecksum bool) *ClientMux {
	nWorkers := runtime.NumCPU()
	if nWorkers < 2 {
		nWorkers = 0
	} else if nWorkers > 4 {
		nWorkers = 4
	}
	var workers []chan muxRXJob
	if nWorkers > 0 {
		workers = make([]chan muxRXJob, nWorkers)
		for i := range workers {
			workers[i] = make(chan muxRXJob, 4096)
		}
	}

	bw, _ := link.(rawlink.BatchWriter)
	initMap := make(map[uint16]muxPortHandler)
	m := &ClientMux{
		link:           link,
		linkBatch:      bw,
		verifyChecksum: verifyChecksum,
		pool:           packet.NewFramePool(),
		rxWorkers:      workers,
		handlers:       make(map[uint16]muxPortHandler),
		done:           make(chan struct{}),
	}
	m.handlersSnap.Store(&initMap)
	for _, ch := range m.rxWorkers {
		m.workerWG.Add(1)
		go m.rxWorkerLoop(ch)
	}
	go m.readLoop()
	return m
}

func (m *ClientMux) publishHandlersLocked() {
	snap := make(map[uint16]muxPortHandler, len(m.handlers))
	for k, v := range m.handlers {
		snap[k] = v
	}
	m.handlersSnap.Store(&snap)
}

func (m *ClientMux) rxWorkerLoop(ch chan muxRXJob) {
	defer m.workerWG.Done()
	var parsed packet.ParsedFrame
	for job := range ch {
		parsed = job.parsed
		if job.onOwned != nil {
			job.onOwned(&parsed, job.buf)
		} else {
			job.onFrame(&parsed)
			m.pool.Put(job.buf)
		}
	}
}

func (m *ClientMux) readLoop() {
	defer func() {
		for _, ch := range m.rxWorkers {
			close(ch)
		}
		m.workerWG.Wait()
		close(m.done)
	}()
	var parsed packet.ParsedFrame
	for {
		raw, err := m.link.ZeroCopyReadPacketData()
		if err != nil {
			return
		}
		if err := packet.ParseFrameDataFast(raw, m.verifyChecksum, &parsed); err != nil {
			continue
		}
		snap := m.handlersSnap.Load()
		h, ok := (*snap)[parsed.DstPort]
		if !ok || h.onFrame == nil {
			continue
		}
		// Offload non-empty non-SYN/RST data payloads to per-port sharded workers so
		// striped KCP pipes decrypt concurrently across CPU cores while preserving strict FIFO
		// ordering per flow. When the shard queue is empty, tiny packets (e.g. KCP ACKs <=256B)
		// run inline to avoid unnecessary copy + channel futex wakeups.
		if nWorkers := len(m.rxWorkers); nWorkers > 0 &&
			len(parsed.Payload) > 0 && len(parsed.Payload) <= packet.MaxFrameSize &&
			(parsed.Flags&(packet.FlagSYN|packet.FlagRST)) == 0 {
			shard := int(parsed.DstPort) % nWorkers
			ch := m.rxWorkers[shard]
			if len(parsed.Payload) <= rxInlineFastPathMaxBytes && len(ch) == 0 {
				h.onFrame(&parsed)
				continue
			}
			buf := m.pool.Get()
			n := copy(buf[:], parsed.Payload)
			job := muxRXJob{
				onFrame: h.onFrame,
				onOwned: h.onOwnedFrame,
				parsed:  parsed,
				buf:     buf,
			}
			job.parsed.Payload = buf[:n]
			select {
			case ch <- job:
			default:
				m.pool.Put(buf)
			}
			continue
		}
		h.onFrame(&parsed)
	}
}

func (m *ClientMux) AllocatePort(handler func(*packet.ParsedFrame)) (uint16, error) {
	return m.allocatePortHandlers(muxPortHandler{onFrame: handler})
}

func (m *ClientMux) allocatePortOwned(onFrame func(*packet.ParsedFrame), onOwned func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte)) (uint16, error) {
	return m.allocatePortHandlers(muxPortHandler{onFrame: onFrame, onOwnedFrame: onOwned})
}

func (m *ClientMux) allocatePortHandlers(h muxPortHandler) (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, ErrConnClosed
	}
	for i := 0; i < 64; i++ {
		p := randomEphemeralPort()
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = h
			m.publishHandlersLocked()
			return p, nil
		}
	}
	for p := uint16(32768); p <= 60999; p++ {
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = h
			m.publishHandlersLocked()
			return p, nil
		}
	}
	return 0, ErrHandshakeFail
}

func (m *ClientMux) ReleasePort(port uint16) {
	m.mu.Lock()
	if _, exists := m.handlers[port]; exists {
		delete(m.handlers, port)
		m.publishHandlersLocked()
	}
	m.mu.Unlock()
}

func (m *ClientMux) WritePacketData(data []byte) error {
	return m.link.WritePacketData(data)
}

func (m *ClientMux) WritePacketBatch(frames [][]byte) (int, error) {
	if m.linkBatch != nil {
		return m.linkBatch.WritePacketBatch(frames)
	}
	for i, f := range frames {
		if err := m.link.WritePacketData(f); err != nil {
			return i, err
		}
	}
	return len(frames), nil
}

func (m *ClientMux) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	err := m.link.Close()
	<-m.done
	return err
}
