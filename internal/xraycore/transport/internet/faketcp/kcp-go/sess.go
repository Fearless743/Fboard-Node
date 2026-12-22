// The MIT License (MIT)
//
// Copyright (c) 2015 xtaci
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// [THE GENERALIZED DATA PIPELINE FOR KCP-GO]
//
// Outgoing Data Pipeline:                        Incoming Data Pipeline:
// Stream          (Input Data)                   Packet Network  (Network Interface Card)
//   |                                               |
//   v                                               v
// KCP Output      (Reliable Transport Layer)     Reader/Listener (Reception Queue)
//   |                                               |
//   v                                               v
// FEC Encoding    (Forward Error Correction)     Decryption/authentication
//   |                                               |
//   v                                               v
// CFB: CRC32      (Error Detection)              CFB: CRC32 verification
// AEAD: authentication                           AEAD: authentication
//   |                                               |
//   v                                               v
// Encryption      (CFB or AEAD)                  FEC Decoding    (Forward Error Correction)
//   |                                               |
//   v                                               v
// TxQueue         (Transmission Queue)           KCP Input       (Reliable Transport Layer)
//   |                                               |
//   v                                               v
// Packet Network  (Network Transmission)         Stream          (Input Data)

package kcp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/juju/ratelimit"
	"github.com/pion/transport/v5/deadline"
	"github.com/pkg/errors"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/xtaci/kcp-go/v5/internal/cmsg"
	"github.com/xtaci/xlib-go/net/netio/batch"
	libnetip "github.com/xtaci/xlib-go/net/netip"
	libsync "github.com/xtaci/xlib-go/sync"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Session-layer constants
const (
	// 16-byte nonce for each packet using a legacy block cipher
	nonceSize = 16

	// 4-byte CRC32 checksum per packet using a legacy block cipher
	crcSize = 4

	// legacy block-cipher header size: nonce + CRC32
	cryptHeaderSize = nonceSize + crcSize

	// fecPacketHeaderSize is the size of the packet header with FEC.
	fecPacketHeaderSize = fecHeaderSize + 2 // FEC header + 2B payload size field

	// conversation ID field size (bytes)
	convSize = 4

	// oobHeaderSize is the size of the header for out-of-band (OOB) packets.
	// Layout: FEC Packet Header | conv (4B) | OOB payload |
	oobHeaderSize = fecPacketHeaderSize + convSize

	// maximum packet size (IPv4)
	maxPacketSize = 1472

	// minimum plaintext size for a KCP packet
	minPlaintext = min(IKCP_OVERHEAD, oobHeaderSize)

	// cmsg packet size
	cmsgPacketSize = 64

	// accept backlog: max pending connections for Listener
	acceptBacklog = 128

	// devBacklog: maximum queued requests in the post-processing pipeline
	devBacklog = 2048

	// Maximum interval between consecutive FEC data packets (ms) for parity
	// generation. If the interval meets or exceeds this, parity is skipped.
	maxFECEncodeLatency = 500

	// max number of packets batched in a single sendmmsg/writev call
	maxBatchSize = 64
)

var (
	errInvalidOperation = errors.New("invalid operation")
	errTimeout          = timeoutError{}
	errNotOwner         = errors.New("not the owner of this connection")
)

// timeoutError implements net.Error
type timeoutError struct{}

func (timeoutError) Error() string   { return "timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// sendRequest holds a write request before encoding and transmission.
type sendRequest struct {
	buffer     []byte
	oob        bool
	harqRepair bool
	enqMs      uint32
}

// OOB callback function
type OOBCallBackType func([]byte)

type (
	// UDPSession is a KCP session over UDP.
	UDPSession struct {
		conn      net.PacketConn // the underlying packet connection
		batchConn batch.Conn     // the underlying batch connection, if available
		ownConn   bool           // true if we created conn internally, false if provided by caller
		kcp       *KCP           // KCP ARQ protocol
		l         *Listener      // pointing to the Listener object if it's been accepted by a Listener
		block     BlockCrypt     // block encryption object

		updateFn func() // s.update, made once so rescheduling does not allocate

		// kcp receiving is based on packets
		// recvbuf turns packets into stream
		recvbuf []byte
		input   bytes.Reader

		// control message for sending
		cmsg *[]byte

		// FEC codec
		fecDecoder      *fecDecoder
		fecTierDecoders [maxDynamicFECTier + 1]*fecDecoder // lazily allocated fixed-geometry decoders for tiers 1..N
		fecEncoder      *fecEncoder

		// settings
		laddr                       libnetip.AddrInterface
		localAddr, remoteAddr       net.Addr
		readDeadline, writeDeadline *deadline.Deadline
		readNotify                  atomic.Pointer[func()] // see SetReadNotify
		headerSize                  int                    // the header size additional to a KCP frame
		ackNoDelay                  bool                   // send ACKs immediately for each incoming packet (testing only)
		writeDelay                  bool                   // delay kcp.flush() for Write() for bulk transfer
		dup                         atomic.Int64           // duplicate UDP packets (testing only)

		// notifications
		readEvent  chan struct{} // notify Read() can be called without blocking
		writeEvent chan struct{} // notify Write() can be called without blocking

		// socket error handling
		readError, writeError     atomic.Pointer[error]
		readErrorCh, writeErrorCh chan struct{}

		// outgoing packet sender
		sender sender

		// 2ms silent tail-closing FEC timer state
		tailFlushDue     atomic.Int64
		tailFlushPending atomic.Bool
		tailTimerMu      sync.Mutex
		tailTimer        *time.Timer

		// Type-II RS-HARQ (optional, negotiated via capHARQ)
		harqEnabled atomic.Bool
		harqBuf     [4]harqNackReq
		harqStats   harqCacheStats

		// updaterSuspended reports whether the periodic update() loop is suspended because
		// there are no outstanding KCP segments, the remote window is open, and
		// no probes or ACKs are pending. resumeUpdate() clears the flag and schedules
		// the loop when a KCP operation requires another update. The idle check and
		// Store are performed under mutex; resumeUpdate() uses an atomic compare-and-swap.
		updaterSuspended atomic.Bool

		// ratelimit buckets
		bucket         atomic.Pointer[ratelimit.Bucket]
		senderQueueCap atomic.Int32 // optional max queued packets before Write blocks (0 = unlimited)
		queueWaitMs    atomic.Int32 // smoothed local sender.queue + pacing wait (ms)

		mutex     sync.Mutex    // protects KCP and related session state
		shutdown  chan struct{} // signals session shutdown
		writeGate chan struct{} // serializes non-empty writes
		closeGate chan struct{} // serializes closure and signals its completion

		// callbackForOOB is an optional callback for handling received out-of-band (OOB) data.
		//
		// OOB data bypasses the KCP reliable data path and is delivered unreliably.
		// The callback is invoked synchronously from the KCP input processing path.
		callbackForOOB atomic.Pointer[OOBCallBackType]
	}

	setReadBuffer interface {
		SetReadBuffer(bytes int) error
	}

	setWriteBuffer interface {
		SetWriteBuffer(bytes int) error
	}

	setDSCP interface {
		SetDSCP(int) error
	}
)

// output queues a copy of a KCP packet for the asynchronous sender.
func (s *UDPSession) output(buf []byte, size int) {
	// A basic check for the minimum packet size
	if size < IKCP_OVERHEAD {
		return
	}

	// make a copy
	bts := defaultBufferPool.Get()[:size+s.headerSize]

	// copy the data to a new buffer, and reserve header space
	copy(bts[s.headerSize:], buf)

	if s.sender.queue.push(sendRequest{buffer: bts, oob: false, enqMs: currentMs()}) {
		s.kickSender()
		return
	}

	// drop and recycle to avoid blocking; KCP will retransmit if needed
	defaultBufferPool.Put(bts)
}

// newUDPSession creates a new UDP session for a client or server.
func newUDPSession(conv uint32, dataShards, parityShards int, l *Listener, conn net.PacketConn, ownConn bool, laddr libnetip.AddrInterface, localAddr, remoteAddr net.Addr, block BlockCrypt) *UDPSession {
	sess := new(UDPSession)
	sess.writeGate = make(chan struct{}, 1)
	sess.writeGate <- struct{}{}
	sess.closeGate = make(chan struct{}, 1)
	sess.closeGate <- struct{}{}
	sess.shutdown = make(chan struct{})
	sess.readEvent = make(chan struct{}, 1)
	sess.writeEvent = make(chan struct{}, 1)
	sess.readErrorCh = make(chan struct{})
	sess.writeErrorCh = make(chan struct{})
	sess.sender.postProcessCalls = libsync.NewQuit()
	sess.laddr = laddr
	sess.localAddr = localAddr
	sess.remoteAddr = remoteAddr
	sess.conn = conn
	sess.ownConn = ownConn
	sess.l = l
	sess.block = block
	sess.recvbuf = make([]byte, maxPacketSize)

	sess.readDeadline = deadline.New()
	sess.writeDeadline = deadline.New()

	// If localAddr not nil, create a control message for sending packets with the specified source address.
	if localAddr != nil {
		sess.cmsg = acquireControlMessage(laddr)
	}

	// Stop pending timers if the session becomes unreachable without being closed.
	runtime.AddCleanup(sess, freeDeadline, sess.readDeadline)
	runtime.AddCleanup(sess, freeDeadline, sess.writeDeadline)

	// calculate additional header size introduced by encryption
	switch block := sess.block.(type) {
	case nil:
		sess.headerSize = 0
	case *aeadCrypt:
		sess.headerSize = block.NonceSize()
	default:
		sess.headerSize = cryptHeaderSize
	}

	// FEC codec initialization
	sess.fecDecoder = newFECDecoder(dataShards, parityShards)
	sess.fecEncoder = newFECEncoder(dataShards, parityShards, sess.headerSize)

	// calculate additional header size introduced by FEC
	if sess.fecEncoder != nil {
		sess.headerSize += fecPacketHeaderSize
	}

	sess.kcp = NewKCP(conv, sess.output)

	// Set Default MTU
	if !sess.SetMtu(IKCP_MTU_DEF) {
		panic("Overhead too large")
	}

	switch sess.l {
	case nil:
		// it's a client connection
		sess.batchConn = newBatchConn(conn)
		DefaultSnmp.increaseActiveOpens()

		if pp, ok := conn.(PacketPusher); ok {
			pp.SetPacketReceiver(sess.pushedPacket)
			break
		}
		go sess.readLoop()
	default:
		// it's a accepted connection
		// The listener reads and accepted sessions write through this shared
		// batch connection, using the same build-tag and platform selection.
		sess.batchConn = l.batchConn
		DefaultSnmp.increasePassiveOpens()
	}

	// start per-session updater
	sess.updateFn = sess.update
	SystemTimedSched.Put(sess.updateFn, time.Now())

	DefaultSnmp.increaseCurrEstab()

	return sess
}

// readLocked copies data that is ready into b and reports whether there was
// any. It must be called with s.mutex held.
func (s *UDPSession) readLocked(b []byte) (int, bool) {
	// input points to the current position in recvbuf. If the previous read's
	// buffer was too small, the remaining data is saved in input for the next
	// read.
	if s.input.Len() > 0 {
		n, _ := s.input.Read(b)
		s.notifyReadIfAvailableLocked()
		return n, true
	}

	size := s.kcp.PeekSize() // peek data size from kcp
	if size <= 0 {
		return 0, false
	}
	// Recv can schedule a window update; resume after either KCP read path.
	ackOnly := !s.ackNoDelay && s.kcp.WaitSnd() == 0
	var iv uint32
	if ackOnly {
		iv = s.kcp.interval
	}
	defer s.resumeUpdateMode(ackOnly, iv)

	// If b is large enough, read directly from KCP into b without an
	// intermediate buffer.
	if len(b) >= size {
		s.kcp.Recv(b)
		s.notifyReadIfAvailableLocked()
		return size, true
	}

	// Otherwise, read into recvbuf first, then copy to b. Grow recvbuf to fit
	// the packet when necessary.
	if cap(s.recvbuf) < size {
		// recvbuf is usually sized to the maximum packet size
		s.recvbuf = make([]byte, size)
	}

	// resize the length of recvbuf to match the data size
	s.recvbuf = s.recvbuf[:size]
	s.kcp.Recv(s.recvbuf)    // read data to recvbuf first
	s.input.Reset(s.recvbuf) // pointer update

	n, _ := s.input.Read(b) // copy to b
	s.notifyReadIfAvailableLocked()
	return n, true
}

func (s *UDPSession) read(b []byte) (n int, ok bool) {
	s.mutex.Lock()
	n, ok = s.readLocked(b)
	s.mutex.Unlock()

	if !ok {
		return
	}

	DefaultSnmp.addBytesReceived(n)
	return
}

// checkReadState inspects buffered data, shutdown state, and recorded read errors
// under s.mutex. It returns nil if data is available or the session is still open
// without a recorded read error; otherwise it returns io.ErrClosedPipe (when
// closed and drained) or the stored readError.
func (s *UDPSession) checkReadState() error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Drain buffered input or KCP receive queue first, even after close or read error.
	if s.input.Len() > 0 || s.kcp.PeekSize() > 0 {
		return nil
	}

	// Holding s.mutex guarantees no in-flight kcpInput() can enqueue more data after close.
	if s.isClosed() {
		return errors.WithStack(io.ErrClosedPipe)
	}

	// If readError is set, no further kcpInput() can be in flight, so returning it is safe.
	if err := s.readError.Load(); err != nil {
		return *err
	}

	// Session is still open with no buffered data or recorded read error yet.
	return nil
}

// Read implements net.Conn.
//
// Buffered data is drained before reporting a closed session or socket read error.
func (s *UDPSession) Read(b []byte) (n int, err error) {
	for {
		if err = s.checkReadState(); err != nil {
			return 0, err
		}

		// Enforce the read deadline before attempting to read.
		if s.readDeadline.Err() != nil {
			return 0, errors.WithStack(errTimeout)
		}

		if n, ok := s.read(b); ok {
			return n, nil
		}

		select {
		case <-s.shutdown:
		case <-s.readErrorCh:
		case <-s.readDeadline.Done():
		case <-s.readEvent:
		}
	}
}

func (s *UDPSession) writeBuffersLocked(v [][]byte) (int, bool) {
	if s.isClosed() {
		return 0, false
	}

	// make sure write do not overflow the max sliding window on both side
	waitsnd := s.kcp.WaitSnd()
	if waitsnd >= int(s.kcp.snd_wnd) {
		return 0, false
	}
	if qcap := int(s.senderQueueCap.Load()); qcap > 0 && s.sender.queue.len() >= qcap {
		return 0, false
	}

	var n int
	// Transmit data sequentially, keeping each packet within mss.
	for _, b := range v {
		n += len(b)
		// handle each slice for packet splitting
		for {
			if len(b) <= int(s.kcp.mss) {
				s.kcp.Send(b)
				break
			}

			s.kcp.Send(b[:s.kcp.mss])
			b = b[s.kcp.mss:]
		}
	}

	waitsnd = s.kcp.WaitSnd()
	if waitsnd >= int(s.kcp.snd_wnd) || !s.writeDelay {
		// Put newly queued segments on wire immediately in O(newSegs) without
		// re-scanning all already-inflight segments in snd_buf (RTO/retransmit
		// scans remain driven by periodic update() and fastack Input()).
		s.kcp.flush(IKCP_FLUSH_NEW)
	}
	return n, true
}

func (s *UDPSession) writeBuffers(v [][]byte) (n int, ok bool) {
	s.mutex.Lock()
	n, ok = s.writeBuffersLocked(v)
	s.mutex.Unlock()

	if !ok {
		return
	}

	// Data is now queued in KCP; restart the suspended update loop so
	// retransmission timers run until everything is acknowledged.
	s.resumeUpdate()
	DefaultSnmp.addBytesSent(n)
	s.writeWait(n)
	return
}

// WriteBuffers writes a vector of byte slices to the underlying connection.
func (s *UDPSession) WriteBuffers(v [][]byte) (n int, err error) {
	// An empty write only reports the conn's state. It used to run a full
	// flush, which callers that probe with Write(nil) paid on every frame.
	if buffersEmpty(v) {
		if s.isClosed() {
			return 0, errors.WithStack(io.ErrClosedPipe)
		}

		if err := s.writeError.Load(); err != nil {
			return 0, *err
		}

		if s.writeDeadline.Err() != nil {
			return 0, errors.WithStack(errTimeout)
		}

		return 0, nil
	}
	err = s.acquireWriteGate()
	if err != nil {
		return 0, err
	}
	defer s.releaseWriteGate()

	for {
		// check for connection close, socket error and deadline
		if s.isClosed() {
			return 0, errors.WithStack(io.ErrClosedPipe)
		}

		if err := s.writeError.Load(); err != nil {
			return 0, *err
		}

		if s.writeDeadline.Err() != nil {
			return 0, errors.WithStack(errTimeout)
		}

		n, ok := s.writeBuffers(v)
		if ok {
			return n, nil
		}

		select {
		case <-s.shutdown:
		case <-s.writeErrorCh:
		case <-s.writeDeadline.Done():
		case <-s.writeEvent:
		}
	}
}

// Write implements net.Conn
func (s *UDPSession) Write(b []byte) (n int, err error) { return s.WriteBuffers([][]byte{b}) }

// writeWait paces outgoing bytes against the configured rate bucket.
// The data is already in KCP and accounted for when this runs; only the
// wait is left.
func (s *UDPSession) writeWait(n int) {
	bucket := s.bucket.Load()
	if bucket == nil {
		return
	}

	bucket.Wait(int64(n))
}

// acquireWriteGate serializes non-empty writes while allowing a blocked caller
// to observe its deadline, socket errors, and session closure.
func (s *UDPSession) acquireWriteGate() error {
	select {
	case <-s.writeGate:
		return nil
	default:
	}

	return s.waitWriteGate()
}

// waitWriteGate handles the contended gate path, including deadline updates
// signaled through writeEvent.
func (s *UDPSession) waitWriteGate() error {
	for {
		if s.isClosed() {
			return errors.WithStack(io.ErrClosedPipe)
		}

		if err := s.writeError.Load(); err != nil {
			return *err
		}

		if s.writeDeadline.Err() != nil {
			return errors.WithStack(errTimeout)
		}

		select {
		case <-s.shutdown:
		case <-s.writeErrorCh:
		case <-s.writeDeadline.Done():
		case <-s.writeEvent:
		case <-s.writeGate:
			return nil
		}
	}
}

// releaseWriteGate makes the session available to the next waiting writer.
func (s *UDPSession) releaseWriteGate() {
	s.writeGate <- struct{}{}
}

func (s *UDPSession) isClosed() bool {
	select {
	case <-s.shutdown:
		return true
	default:
		return false
	}
}

// doClose stops producers and senders, then discards queued packets.
func (s *UDPSession) doClose() {
	close(s.shutdown)
	s.tailTimerMu.Lock()
	if s.tailTimer != nil {
		s.tailTimer.Stop()
		s.tailTimer = nil
	}
	s.tailTimerMu.Unlock()
	s.tailFlushDue.Store(0)
	s.tailFlushPending.Store(false)
	freeDeadline(s.readDeadline)
	freeDeadline(s.writeDeadline)

	// A producer may have checked the close signal while holding this mutex
	// before shutdown began, and may still enqueue packets. Acquiring the mutex
	// waits for it to finish. Later producers check the close signal under the
	// same mutex and cannot enqueue. After active senders finish below, the
	// queue can be safely discarded.
	s.mutex.Lock()
	s.mutex.Unlock()

	s.sender.postProcessCalls.Wait()
	s.discardSender()

	DefaultSnmp.decreaseCurrEstab()
	s.callReadNotify()
}

// release closes the session without unregistering it from its Listener.
// closeSession handles the unregistration separately. Runs once.
func (s *UDPSession) release() error {
	_, ok := <-s.closeGate
	if !ok {
		return errors.WithStack(io.ErrClosedPipe)
	}
	defer close(s.closeGate)

	s.doClose()
	return nil
}

// Close discards unsent data, clears deadlines, and closes the connection
// without waiting for acknowledgments. It waits for active send processing.
func (s *UDPSession) Close() error {
	if s.l != nil {
		// notify the listener that this session is closed
		s.l.closeSession(s)
		return s.release()
	}

	_, ok := <-s.closeGate
	if !ok {
		return errors.WithStack(io.ErrClosedPipe)
	}
	defer close(s.closeGate)

	s.doClose()

	if pp, ok := s.conn.(PacketPusher); ok {
		pp.SetPacketReceiver(nil)
	}

	// client socket close
	if s.ownConn {
		return s.conn.Close()
	}

	return nil
}

// LocalAddr returns the local network address. The Addr returned is shared by all invocations of LocalAddr, so do not modify it.
func (s *UDPSession) LocalAddr() net.Addr {
	if s.localAddr != nil {
		return s.localAddr
	}

	return s.conn.LocalAddr()
}

// RemoteAddr returns the remote network address. The Addr returned is shared by all invocations of RemoteAddr, so do not modify it.
func (s *UDPSession) RemoteAddr() net.Addr {
	return s.remoteAddr
}

// SetDeadline sets the session's read and write deadlines. A zero time value
// disables the deadlines.
func (s *UDPSession) SetDeadline(t time.Time) error {
	s.SetReadDeadline(t)
	s.SetWriteDeadline(t)
	return nil
}

// SetReadDeadline implements the Conn SetReadDeadline method.
func (s *UDPSession) SetReadDeadline(t time.Time) error {
	s.readDeadline.Set(t)
	return nil
}

// SetWriteDeadline implements the Conn SetWriteDeadline method.
func (s *UDPSession) SetWriteDeadline(t time.Time) error {
	s.writeDeadline.Set(t)
	return nil
}

// SetWriteDelay delays writes during bulk transfer until the next update interval.
func (s *UDPSession) SetWriteDelay(delay bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.writeDelay = delay
}

// SetWindowSize sets the maximum window sizes.
func (s *UDPSession) SetWindowSize(sndwnd, rcvwnd int) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.kcp.WndSize(sndwnd, rcvwnd)
}

// SetMtu sets the maximum transmission unit, excluding the UDP header.
func (s *UDPSession) SetMtu(mtu int) bool {
	mtu = min(maxPacketSize, mtu)

	mtu -= s.headerSize
	if aead, ok := s.block.(*aeadCrypt); ok {
		mtu -= aead.Overhead()
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	ret := s.kcp.SetMtu(mtu) // kcp mtu is not including udp header
	return ret == 0
}

// Deprecated: toggles the stream mode on/off
func (s *UDPSession) SetStreamMode(enable bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	switch enable {
	case true:
		s.kcp.stream = 1
	default:
		s.kcp.stream = 0
	}
}

// SetACKNoDelay controls ACK flushing. When true, ACKs are flushed immediately.
func (s *UDPSession) SetACKNoDelay(nodelay bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.ackNoDelay = nodelay
}

// (deprecated)
//
// SetDUP duplicates UDP packets sent by KCP.
func (s *UDPSession) SetDUP(dup int) {
	s.dup.Store(int64(dup))
}

// SetFECParitySkip instructs the FEC encoder to skip Reed-Solomon parity computation
// at shard group boundaries while keeping data shard sequence IDs wire-compatible.
func (s *UDPSession) SetFECParitySkip(skip bool) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetParitySkip(skip)
	}
}

// SetFECBypassMarker enables explicit 0x03f1 tagging for 0% FEC data packets so a
// dynamic-FEC-capable peer can bypass fecDecoder copying on the receive hot path.
func (s *UDPSession) SetFECBypassMarker(enable bool) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetBypassMarker(enable)
	}
}

// SetFECIdleReset configures the idle duration after which a skipped FEC encoder
// automatically re-enables full Reed-Solomon parity for the first burst after idle.
func (s *UDPSession) SetFECIdleReset(d time.Duration) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetIdleReset(d)
	}
}

// SetDynamicFECTier switches the outgoing FEC encoder between tier 0 (base configured
// shards, e.g. 10/3), 1 (20/8), 2 (20/12), and 4..7 (40/10, 40/18, 40/28, 40/38) cleanly
// at the next shard-group boundary. Only call with tier > 0 when the peer supports it.
func (s *UDPSession) SetDynamicFECTier(tier uint8) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetTier(tier)
	}
}

// SetFECTailFlush enables 2ms silent tail-closing shortened-RS parity emission.
func (s *UDPSession) SetFECTailFlush(enable bool) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetTailFlush(enable)
	}
}

// SetFECTailLossPermille sets the estimated physical loss (0..750 permille) for tail parity sizing.
func (s *UDPSession) SetFECTailLossPermille(permille uint32) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetTailLossPermille(permille)
	}
}

type harqCacheStats struct {
	nacksSent     atomic.Uint64
	nacksReceived atomic.Uint64
}

// SetHARQEnabled toggles Type-II RS-HARQ (bounded parity cache + OOB NACK repair).
// Only enable after negotiating capability with the peer.
func (s *UDPSession) SetHARQEnabled(enable bool) {
	s.mutex.Lock()
	s.harqEnabled.Store(enable)
	if s.fecEncoder != nil {
		s.fecEncoder.SetHARQEnabled(enable)
	}
	s.mutex.Unlock()
}

// SetHARQSentParityHint updates how many leading parity shards are expected to be
// emitted by the wire pacer so HARQ repairs prefer unsent/pruned shards first.
func (s *UDPSession) SetHARQSentParityHint(n int) {
	if s.fecEncoder != nil {
		s.fecEncoder.SetHARQSentParityHint(n)
	}
}

// HARQStats returns a snapshot of per-session RS-HARQ counters.
func (s *UDPSession) HARQStats() HARQStats {
	st := HARQStats{
		NacksSent:     s.harqStats.nacksSent.Load(),
		NacksReceived: s.harqStats.nacksReceived.Load(),
	}
	s.mutex.Lock()
	if s.fecEncoder != nil {
		if hc := s.fecEncoder.harq.Load(); hc != nil {
			st.SavedGroups = hc.savedGroups.Load()
			st.RepairedPkts = hc.repairedPkts.Load()
		}
	}
	s.mutex.Unlock()
	return st
}

// HandleHARQNack enqueues up to `missing` (capped at harqMaxPerNack) cached RS parity
// repair packets for (tier, shardID). Returns the number of queued repair packets.
func (s *UDPSession) HandleHARQNack(tier uint8, shardID uint32, missing uint16) int {
	if !s.harqEnabled.Load() || s.fecEncoder == nil {
		return 0
	}
	s.harqStats.nacksReceived.Add(1)
	s.mutex.Lock()
	if s.isClosed() {
		s.mutex.Unlock()
		return 0
	}
	repairs := s.fecEncoder.harqTakeRepairs(tier, shardID, int(missing))
	s.mutex.Unlock()
	if len(repairs) == 0 {
		return 0
	}
	queued := 0
	for _, buf := range repairs {
		if s.sender.queue.push(sendRequest{buffer: buf, harqRepair: true, enqMs: currentMs()}) {
			queued++
		} else {
			defaultBufferPool.Put(buf)
		}
	}
	if queued > 0 {
		s.kickSender()
	}
	return queued
}

func (s *UDPSession) hasPendingHARQGroupsLocked() bool {
	check := func(dec *fecDecoder) bool {
		if dec == nil || dec.activeCount == 0 {
			return false
		}
		for i := range dec.slots {
			slot := &dec.slots[i]
			if slot.active && slot.group != nil && !slot.group.tailDone && slot.group.harqRequested < harqMaxRounds {
				need := dec.dataShards
				if slot.group.tailData > 0 {
					need = slot.group.tailData
				}
				if l := slot.group.Len(); l > 0 && l < need {
					return true
				}
			}
		}
		return false
	}
	if check(s.fecDecoder) {
		return true
	}
	for t := 1; t <= maxDynamicFECTier; t++ {
		if check(s.fecTierDecoders[t]) {
			return true
		}
	}
	return false
}

func (s *UDPSession) collectAndSendHARQNacksLocked(includeNewest bool) {
	if !s.harqEnabled.Load() || s.fecEncoder == nil {
		return
	}
	nowMs := currentMs()
	srtt := uint32(0)
	if s.kcp.rx_srtt > 0 {
		srtt = uint32(s.kcp.rx_srtt)
	}
	reqs := s.harqBuf[:0]
	if s.fecDecoder != nil {
		reqs = s.fecDecoder.collectHARQNacks(0, nowMs, srtt, includeNewest, reqs)
	}
	for t := 1; t <= maxDynamicFECTier; t++ {
		if dec := s.fecTierDecoders[t]; dec != nil {
			reqs = dec.collectHARQNacks(uint8(t), nowMs, srtt, includeNewest, reqs)
		}
	}
	for _, rq := range reqs {
		pkt := EncodeHARQNackOOB(rq.tier, rq.shardID, rq.missing)
		if s.sendOOBLocked(pkt[:]) == nil {
			s.harqStats.nacksSent.Add(1)
		}
	}
}

func (s *UDPSession) armTailTimer(d time.Duration) {
	if d <= 0 {
		d = 2 * time.Millisecond
	}
	s.tailTimerMu.Lock()
	if s.isClosed() {
		s.tailTimerMu.Unlock()
		return
	}
	if s.tailTimer == nil {
		s.tailTimer = time.AfterFunc(d, s.onTailTimer)
	} else {
		s.tailTimer.Reset(d)
	}
	s.tailTimerMu.Unlock()
}

func (s *UDPSession) onTailTimer() {
	if s.isClosed() {
		return
	}
	due := s.tailFlushDue.Load()
	if due <= 0 {
		return
	}
	nowNs := time.Now().UnixNano()
	if nowNs < due {
		s.armTailTimer(time.Duration(due - nowNs))
		return
	}
	s.tailFlushPending.Store(true)
	s.kickSender()
}

func (s *UDPSession) encryptECC(ecc [][]byte) {
	switch block := s.block.(type) {
	case nil:
	case *aeadCrypt:
		nonceSize := block.NonceSize()
		for k := range ecc {
			dst := ecc[k][:nonceSize]
			nonce := ecc[k][:nonceSize]
			plaintext := ecc[k][nonceSize:]
			fillRand(nonce)
			ecc[k] = block.Seal(dst, nonce, plaintext, nil)
		}
	default:
		for k := range ecc {
			fillRand(ecc[k][:nonceSize])
			checksum := crc32.ChecksumIEEE(ecc[k][cryptHeaderSize:])
			binary.LittleEndian.PutUint32(ecc[k][nonceSize:], checksum)
			block.Encrypt(ecc[k], ecc[k])
		}
	}
}

// DynamicFECTier returns the currently requested dynamic FEC tier ID (0..2).
func (s *UDPSession) DynamicFECTier() uint8 {
	if s.fecEncoder == nil {
		return 0
	}
	return s.fecEncoder.ActiveTier()
}

// SetNoDelay sets the KCP no-delay options.
// https://github.com/skywind3000/kcp/blob/master/README.en.md#protocol-configuration
func (s *UDPSession) SetNoDelay(nodelay, interval, resend, nc int) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.kcp.NoDelay(nodelay, interval, resend, nc)
}

// SetDSCP sets the 6-bit DSCP field in the IPv4 header or the 6-bit Traffic
// Class field in the IPv6 header.
//
// If the underlying connection implements `SetDSCP(int) error`, SetDSCP invokes
// that method instead.
//
// It has no effect if it's accepted from Listener.
func (s *UDPSession) SetDSCP(dscp int) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.l != nil {
		return errInvalidOperation
	}

	// interface enabled
	if ts, ok := s.conn.(setDSCP); ok {
		return ts.SetDSCP(dscp)
	}

	if nc, ok := s.conn.(net.Conn); ok {
		val := dscp << 2

		var succeed bool
		if err := ipv4.NewConn(nc).SetTOS(val); err == nil {
			succeed = true
		}
		if err := ipv6.NewConn(nc).SetTrafficClass(val); err == nil {
			succeed = true
		}

		if succeed {
			return nil
		}
	}
	return errInvalidOperation
}

// SetReadBuffer sets the socket read buffer, no effect if it's accepted from Listener
func (s *UDPSession) SetReadBuffer(bytes int) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.l != nil {
		return errInvalidOperation
	}

	if nc, ok := s.conn.(setReadBuffer); ok {
		return nc.SetReadBuffer(bytes)
	}

	return errInvalidOperation
}

// SetWriteBuffer sets the socket write buffer, no effect if it's accepted from Listener
func (s *UDPSession) SetWriteBuffer(bytes int) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.l != nil {
		return errInvalidOperation
	}

	if nc, ok := s.conn.(setWriteBuffer); ok {
		return nc.SetWriteBuffer(bytes)
	}

	return errInvalidOperation
}

// SetRateLimit limits the rate at which Write and WriteBuffers accept
// application bytes. Protocol overhead, retransmissions, and SendOOB traffic
// are not counted. A value of 0 disables rate limiting.
func (s *UDPSession) SetRateLimit(bps uint32) {
	var bucket *ratelimit.Bucket
	if bps > 0 {
		bucket = ratelimit.NewBucketWithRate(float64(bps), int64(bps))
	}

	s.bucket.Store(bucket)
}

// SetBucket limits the rate at which Write and WriteBuffers accept
// application bytes. Protocol overhead, retransmissions, and SendOOB traffic
// are not counted. A value of nil disables rate limiting.
func (s *UDPSession) SetBucket(bucket *ratelimit.Bucket) {
	s.bucket.Store(bucket)
}

// SetLogger configures the kcp trace logger
func (s *UDPSession) SetLogger(mask KCPLogType, logger logoutput_callback) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.kcp.SetLogger(mask, logger)
}

// Control applies a function to the underlying packet connection.
// CAUTION: BE VERY CAREFUL TO USE THIS FUNCTION, YOU MAY BREAK THE PROTOCOL.
func (s *UDPSession) Control(f func(conn net.PacketConn) error) error {
	if !s.ownConn {
		return errNotOwner
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()
	return f(s.conn)
}

// postProcess runs the outgoing packet pipeline for s on a shared worker.
// It runs the following stages sequentially for each packet:
//  1. FEC encoding   — generate parity shards (Reed-Solomon)
//  2. Encryption     — AEAD (e.g. AES-GCM) or CFB mode with CRC32
//  3. TX batching    — accumulate packets and flush via sendmmsg/writev
//
// Pipeline: KCP output -> sender.queue -> [FEC] -> [Encrypt] -> TxQueue -> Network
//
// It returns once the queue is empty or after senderBudget packets.
func (s *UDPSession) postProcess(w *txWorker) (more bool) {
	bytesToSend := 0
	var batchEnqMs uint32
	processedAny := false
	recordBatchWait := func() {
		if batchEnqMs == 0 {
			return
		}
		wait := int32(currentMs() - batchEnqMs)
		batchEnqMs = 0
		if wait < 0 {
			wait = 0
		} else if wait > 2000 {
			wait = 2000
		}
		prev := s.queueWaitMs.Load()
		var next int32
		if wait > prev {
			next = prev + (wait-prev+3)/4 // fast rise when local queue builds
		} else {
			next = prev + (wait-prev)/8 // matches kcp.rx_srtt 1/8 decay
		}
		s.queueWaitMs.Store(next)
	}
	for range senderBudget {
		if s.isClosed() {
			w.recycle()
			return false
		}
		req, ok := s.sender.queue.pop()
		if !ok {
			if qcap := int(s.senderQueueCap.Load()); qcap > 0 && s.sender.queue.len() < qcap {
				s.notifyWriteEvent()
			}
			if s.fecEncoder != nil {
				flushedTail := false
				if s.tailFlushPending.Swap(false) && s.fecEncoder.HasPendingTail() {
					if due := s.tailFlushDue.Load(); due > 0 && time.Now().UnixNano() >= due {
						s.tailFlushDue.Store(0)
						flushedTail = true
						maxOut := maxPacketSize
						if ac, ok := s.block.(*aeadCrypt); ok {
							maxOut -= ac.Overhead()
						}
						if ecc := s.fecEncoder.flushTail(maxOut); len(ecc) > 0 {
							s.encryptECC(ecc)
							for k := range ecc {
								bts := defaultBufferPool.Get()[:len(ecc[k])]
								copy(bts, ecc[k])
								var msg ipv4.Message
								msg.Addr = s.remoteAddr
								if s.cmsg != nil {
									msg.OOB = *s.cmsg
								}
								msg.Buffers = w.append(bts)
								bytesToSend += len(bts)
								w.txqueue = append(w.txqueue, msg)
							}
							s.sendTx(w, bytesToSend)
							bytesToSend = 0
						}
					}
				}
				if !flushedTail {
					if processedAny && s.fecEncoder.TailFlushEnabled() && s.fecEncoder.HasPendingTail() {
						nowNs := time.Now().UnixNano()
						newDue := nowNs + int64(2*time.Millisecond)
						oldDue := s.tailFlushDue.Load()
						s.tailFlushDue.Store(newDue)
						if oldDue == 0 || newDue-oldDue > 500_000 {
							s.armTailTimer(2 * time.Millisecond)
						}
					} else if !s.fecEncoder.HasPendingTail() {
						s.tailFlushDue.Store(0)
					} else if due := s.tailFlushDue.Load(); due > 0 {
						if rem := time.Duration(due - time.Now().UnixNano()); rem > 0 {
							s.armTailTimer(rem)
						}
					}
				}
			}
			return false
		}
		processedAny = true
		buf := req.buffer
		oob := req.oob
		harqRepair := req.harqRepair
		if !oob && batchEnqMs == 0 && req.enqMs != 0 {
			batchEnqMs = req.enqMs
		}

		var ecc [][]byte

		// --- Stage 1: FEC encoding ---
		if s.fecEncoder != nil && !harqRepair {
			if !oob {
				ecc = s.fecEncoder.encode(buf, maxFECEncodeLatency)
			} else {
				s.fecEncoder.encodeOOB(buf)
			}
		}

		// --- Stage 2: Encryption ---
		// Two modes supported:
		//   - AEAD (e.g. AES-GCM): nonce + authenticated ciphertext, no separate CRC
		//   - CFB (legacy block ciphers): random nonce + CRC32 checksum + CFB encryption
		switch block := s.block.(type) {
		case nil:
		case *aeadCrypt: // AEAD mode
			nonceSize := block.NonceSize()

			dst := buf[:nonceSize]
			nonce := buf[:nonceSize]
			plaintext := buf[nonceSize:]

			fillRand(nonce)
			buf = block.Seal(dst, nonce, plaintext, nil)
		default: // Cipher Feedback (CFB) mode
			fillRand(buf[:nonceSize])
			checksum := crc32.ChecksumIEEE(buf[cryptHeaderSize:])
			binary.LittleEndian.PutUint32(buf[nonceSize:], checksum)
			block.Encrypt(buf, buf)
		}
		if len(ecc) > 0 {
			s.encryptECC(ecc)
		}

		// --- Stage 3: TX batching ---
		var msg ipv4.Message
		msg.Addr = s.remoteAddr
		if s.cmsg != nil {
			// Ask the socket to send the reply from the local destination
			// address (and interface, where supported) that received this
			// packet. This is unrelated to UDPSession's SendOOB payload.
			msg.OOB = *s.cmsg
		}

		// original copy, move buf to txqueue directly
		msg.Buffers = w.append(buf)
		bytesToSend += len(buf)
		w.txqueue = append(w.txqueue, msg)

		// dup copies for testing if set
		for range int(s.dup.Load()) {
			bts := defaultBufferPool.Get()[:len(buf)]
			copy(bts, buf)
			msg.Buffers = w.append(bts)
			bytesToSend += len(bts)
			w.txqueue = append(w.txqueue, msg)
		}

		// parity
		for k := range ecc {
			bts := defaultBufferPool.Get()[:len(ecc[k])]
			copy(bts, ecc[k])
			msg.Buffers = w.append(bts)
			bytesToSend += len(bts)
			w.txqueue = append(w.txqueue, msg)
		}

		// transmit when sender.queue is empty or we've reached max batch size
		if s.sender.queue.len() == 0 || len(w.txqueue) >= maxBatchSize {
			s.sendTx(w, bytesToSend)
			recordBatchWait()
			bytesToSend = 0
			if qcap := int(s.senderQueueCap.Load()); qcap > 0 && s.sender.queue.len() < qcap {
				s.notifyWriteEvent()
			}
		}
	}
	if len(w.txqueue) > 0 {
		s.sendTx(w, bytesToSend)
		recordBatchWait()
		if qcap := int(s.senderQueueCap.Load()); qcap > 0 && s.sender.queue.len() < qcap {
			s.notifyWriteEvent()
		}
	}
	return s.sender.queue.len() > 0
}

// update advances the KCP protocol state.
func (s *UDPSession) update() {
	select {
	case <-s.shutdown:
	default:
		s.mutex.Lock()
		if s.isClosed() {
			s.mutex.Unlock()
			return
		}
		qcap := int(s.senderQueueCap.Load())
		var interval uint32
		if qcap > 0 && s.sender.queue.len() >= max(qcap*2, 64) {
			s.kcp.flush(IKCP_FLUSH_ACKONLY)
			interval = s.kcp.interval
		} else {
			interval = s.kcp.flush(IKCP_FLUSH_FULL)
			s.collectAndSendHARQNacksLocked(true)
			waitsnd := s.kcp.WaitSnd()
			if waitsnd < int(s.kcp.snd_wnd) && (qcap == 0 || s.sender.queue.len() < qcap) {
				s.notifyWriteEvent()
			}
			// A full flush clears pending ACKs and probes. Keep updating when the
			// remote window is closed or HARQ has incomplete FEC groups awaiting tail NACK.
			if waitsnd == 0 && s.kcp.rmt_wnd > 0 && !(s.harqEnabled.Load() && s.hasPendingHARQGroupsLocked()) {
				s.updaterSuspended.Store(true)
				s.mutex.Unlock()
				return
			}
		}
		s.mutex.Unlock()
		// self-synchronized timed scheduling
		fn := s.updateFn
		if fn == nil {
			fn = s.update
		}
		SystemTimedSched.Put(fn, time.Now().Add(time.Duration(interval)*time.Millisecond))
	}
}

// resumeUpdate re-arms the periodic update loop immediately if it is suspended.
func (s *UDPSession) resumeUpdate() {
	s.resumeUpdateMode(false, 0)
}

// resumeUpdateMode re-arms the periodic update loop if it is suspended.
// When ackOnly is true (no pending outbound data and !ackNoDelay), delay wakeup
// by min(max(iv, 5), 10)ms so pure ACK receivers coalesce ~50 ACKs per
// packet instead of emitting one 38B ACK packet per received data packet.
func (s *UDPSession) resumeUpdateMode(ackOnly bool, iv uint32) {
	if s.updaterSuspended.CompareAndSwap(true, false) {
		fn := s.updateFn
		if fn == nil {
			fn = s.update
		}
		when := time.Now()
		if ackOnly {
			when = when.Add(5 * time.Millisecond)
		}
		SystemTimedSched.Put(fn, when)
	}
}

// GetConv returns the session's conversation ID.
func (s *UDPSession) GetConv() uint32 { return s.kcp.conv }

// GetRTO returns the session's current RTO.
func (s *UDPSession) GetRTO() uint32 {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	return s.kcp.rx_rto
}

// GetSRTT returns the session's current smoothed RTT.
func (s *UDPSession) GetSRTT() int32 {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.kcp.rx_srtt
}

// GetSRTTVar returns the session's current RTT variance.
func (s *UDPSession) GetSRTTVar() int32 {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.kcp.rx_rttvar
}

// SessionTelemetry is a point-in-time snapshot of per-session KCP delivery,
// retransmission breakdown, and RTT state.
type SessionTelemetry struct {
	SRTTMs           int32
	RTTVarMs         int32
	AckedSegs        uint64
	AckedBytes       uint64
	LostSegs         uint64
	FastRetransSegs  uint64
	EarlyRetransSegs uint64
	InFlight         int
	SenderQueueLen   int
	QueueWaitMs      int32
}

// GetTelemetry returns a consistent snapshot of the session's KCP telemetry.
func (s *UDPSession) GetTelemetry() SessionTelemetry {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return SessionTelemetry{
		SRTTMs:           s.kcp.rx_srtt,
		RTTVarMs:         s.kcp.rx_rttvar,
		AckedSegs:        s.kcp.ackedSegs,
		AckedBytes:       s.kcp.ackedBytes,
		LostSegs:         s.kcp.lostSegs,
		FastRetransSegs:  s.kcp.fastRetransSegs,
		EarlyRetransSegs: s.kcp.earlyRetransSegs,
		InFlight:         s.kcp.snd_buf.Len(),
		SenderQueueLen:   s.sender.queue.len(),
		QueueWaitMs:      s.queueWaitMs.Load(),
	}
}

// SetSenderQueueCap limits the number of packets buffered in sender.queue before
// Write/WriteBuffers applies backpressure. Passing <= 0 disables the cap.
func (s *UDPSession) SetSenderQueueCap(cap int) {
	if cap < 0 {
		cap = 0
	}
	s.senderQueueCap.Store(int32(cap))
	if cap == 0 {
		s.notifyWriteEvent()
	}
}

// SetFastAckMaxStep caps the per-ACK-packet increment applied to seg.fastack in
// parse_fastack_batch. Passing 0 restores unlimited counting.
func (s *UDPSession) SetFastAckMaxStep(step uint32) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.kcp.fastAckMaxStep = step
}

// SetMinRTOMarginPct enforces a minimum RTO headroom percentage over SRTT
// (with a 30ms floor) so small transient queues do not trigger mass RTO storms.
func (s *UDPSession) SetMinRTOMarginPct(pct uint32) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.kcp.rtoMinMarginPct = pct
}

// SetOOBHandler registers a callback for receiving out-of-band (OOB) data.
//
// OOB data is delivered unreliably and bypasses the KCP reliable data path.
// The callback is invoked synchronously from the KCP input processing path.
//
// The callback MUST return quickly and MUST NOT perform any blocking operations.
// Blocking inside the callback will stall processing of all other KCP packets.
//
// Passing a nil callback unregisters the current OOB callback.
//
// OOB support requires FEC to be enabled, as the OOB packet format
// reuses the FEC header layout for demultiplexing.
func (s *UDPSession) SetOOBHandler(callback OOBCallBackType) error {
	if s.fecEncoder == nil {
		return errors.New("OOB requires FEC to be enabled")
	}
	if callback == nil {
		s.callbackForOOB.Store(nil)
		return nil
	}
	s.callbackForOOB.Store(&callback)
	return nil
}

// GetOOBMaxSize returns the maximum payload size for an OOB packet.
//
// The returned value is the maximum number of bytes that can be carried as
// OOB data in a single packet, based on the current MTU and protocol layout.
//
// If FEC is not enabled, OOB is unsupported and this function returns 0.
func (s *UDPSession) GetOOBMaxSize() int {
	if s.fecEncoder == nil {
		return 0
	}
	// Packet layout: | conv (4B) | OOB payload |
	s.mutex.Lock()
	size := int(s.kcp.mtu) - convSize
	s.mutex.Unlock()
	return size
}

// SendOOB sends an out-of-band (OOB) data packet.
//
// OOB packets:
//   - Are unreliable: they are NOT retransmitted if lost.
//   - Are unordered: delivery order is not guaranteed.
//   - Are unacknowledged: no ACKs are generated.
//   - Bypass the KCP reliable data path.
//   - Reuse the FEC header layout for demultiplexing, but are NOT protected by FEC.
//
// The OOB payload MUST fit into a single packet.
// If the payload is too large, an error is returned.
//
// If the internal send queue is full, the OOB packet is dropped silently.
func (s *UDPSession) SendOOB(data []byte) error {
	if s.fecEncoder == nil {
		return errors.New("OOB requires FEC to be enabled")
	}

	// lock the session during OOB packet construction
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.sendOOBLocked(data)
}

func (s *UDPSession) sendOOBLocked(data []byte) error {
	// Packet layout: | conv (4B) | OOB payload |
	size := convSize + len(data)
	if size > int(s.kcp.mtu) {
		return errors.New("OOB payload too large")
	}

	// Allocate buffer with reserved header space.
	// s.headerSize includes the space needed by the FEC encoder.
	buf := defaultBufferPool.Get()[:s.headerSize+size]
	// Encode conversation ID.
	binary.LittleEndian.PutUint32(buf[s.headerSize:], s.kcp.conv)

	// Copy OOB payload immediately after the conversation ID.
	copy(buf[s.headerSize+convSize:], data)

	// Enqueue the packet for post-processing.
	// Performs OOB framing, encryption, and transmission, bypassing FEC and KCP.
	select {
	case <-s.shutdown:
		// Session is closing.
		defaultBufferPool.Put(buf)
		return errors.WithStack(io.ErrClosedPipe)
	default:
	}

	if s.sender.queue.push(sendRequest{buffer: buf, oob: true}) {
		s.kickSender()
		return nil
	}

	// Drop silently to avoid blocking the sender.
	// OOB delivery is best-effort by design.
	defaultBufferPool.Put(buf)
	return nil
}

func (s *UDPSession) notifyReadEvent() {
	select {
	case s.readEvent <- struct{}{}:
	default:
	}
	s.callReadNotify()
}

func (s *UDPSession) notifyWriteEvent() {
	select {
	case s.writeEvent <- struct{}{}:
	default:
	}
}

// The first socket error is retained; closing the channel wakes waiters once.
func (s *UDPSession) notifyReadError(err error) {
	defer s.callReadNotify()

	if !s.readError.CompareAndSwap(nil, &err) {
		return
	}
	close(s.readErrorCh)
}

func (s *UDPSession) notifyWriteError(err error) {
	if !s.writeError.CompareAndSwap(nil, &err) {
		return
	}
	close(s.writeErrorCh)
}

// -----------------------------------------------------------------------
// Packet input pipeline (decryption -> integrity check -> FEC -> KCP)
// -----------------------------------------------------------------------

// dispatch is the entry point for incoming packets.
// It handles decryption and integrity verification before passing data to
// kcpInput. CFB mode uses CRC32; AEAD mode verifies its authentication tag.
//
// Pipeline: Network -> [Decrypt and verify] -> kcpInput
func (s *UDPSession) dispatch(data []byte) {
	switch block := s.block.(type) {
	case nil:
	case *aeadCrypt:
		nonceSize := block.NonceSize()
		if len(data) < nonceSize+block.Overhead() {
			return
		}

		nonce := data[:nonceSize]
		ciphertext := data[nonceSize:]

		plaintext, err := block.Open(ciphertext[:0], nonce, ciphertext, nil)
		if err != nil {
			DefaultSnmp.increaseInCsumErrors()
			return
		}

		data = plaintext
	default:
		// decryption and crc32 check
		if len(data) < cryptHeaderSize {
			return
		}

		block.Decrypt(data, data)
		data = data[nonceSize:]

		checksum := crc32.ChecksumIEEE(data[crcSize:])
		if checksum != binary.LittleEndian.Uint32(data) {
			DefaultSnmp.increaseInCsumErrors()
			return
		}

		data = data[crcSize:]
	}

	// basic check for minimum packet size
	if len(data) < minPlaintext {
		DefaultSnmp.addKCPInErrors(1)
		return
	}

	s.kcpInput(data)
}

// kcpInput routes a decrypted packet into the KCP state machine,
// handling FEC decoding and OOB delivery.
//
// Packet demultiplexing uses the 16-bit field at offset 4:
//   - 0xf1 (typeData) / 0xf2 (typeParity): FEC-encoded packet
//   - 0xf3 (typeOOB): out-of-band packet (unreliable, bypasses KCP)
//   - other values: raw KCP packet (no FEC)
//
// Note: KCP cmd values [81-84] with frg [0-255] do not collide with
// FEC type markers 0x00f1/0x00f2/0x00f3 in little-endian.
func (s *UDPSession) kcpInput(data []byte) {
	DefaultSnmp.increaseInPkts()
	DefaultSnmp.addInBytes(len(data))

	// The 16-bit KCP cmd/frg field (cmd 81-84, frg 0-255) cannot match the FEC
	// type markers 0x00f1-0x00f3.
	fecFlag := binary.LittleEndian.Uint16(data[4:])
	baseType, tier, isFEC := parseFECFlag(fecFlag)

	if isFEC && baseType == typeOOB {
		DefaultSnmp.increaseOOBPackets()
		payload := data[oobHeaderSize:]
		if s.harqEnabled.Load() {
			if tier, shardID, missing, ok := DecodeHARQNackOOB(payload); ok {
				s.HandleHARQNack(tier, shardID, missing)
				return
			}
		}
		if callback := s.callbackForOOB.Load(); callback != nil {
			// Data layout: | FEC header (fecPacketHeaderSize) | conv (4B) | OOB payload |
			(*callback)(payload)
		}
		return
	}
	if isFEC && (baseType == typeData || baseType == typeParity || baseType == typeTailParity || baseType == typeHARQParity || baseType == typeHARQTailParity) && len(data) < fecPacketHeaderSize {
		DefaultSnmp.increaseInErrs()
		return
	}

	// Unlock before waking the updater.
	s.mutex.Lock()
	if s.isClosed() {
		s.mutex.Unlock()
		return
	}
	ackOnly := !s.ackNoDelay && s.kcp.WaitSnd() == 0
	var iv uint32
	if ackOnly {
		iv = s.kcp.interval
	}
	defer s.resumeUpdateMode(ackOnly, iv)
	defer s.mutex.Unlock()

	if isFEC && (baseType == typeData || baseType == typeParity || baseType == typeTailParity || baseType == typeHARQParity || baseType == typeHARQTailParity) {
		// Explicit 0% FEC bypass packet (0x03f1): feed directly into KCP without
		// touching fecDecoder (zero buffer-pool copy and zero ring-slot churn).
		if baseType == typeData && tier == fecTierBypass {
			if ret := s.kcp.Input(data[fecPacketHeaderSize:], IKCP_PACKET_REGULAR, s.ackNoDelay); ret != 0 {
				DefaultSnmp.addKCPInErrors(1)
			}
		} else {
			var kcpInErrors uint64
			f := fecPacket(data)

			var dec *fecDecoder
			if tier == 0 {
				// if fecDecoder is not initialized, create one with default parameter
				// lazy initialization
				if s.fecDecoder == nil {
					s.fecDecoder = newFECDecoder(1, 1)
				}
				dec = s.fecDecoder
			} else {
				dec = s.fecTierDecoders[tier]
				if dec == nil {
					if ds, ps, ok := DynamicFECTierShards(tier); ok {
						dec = newFECDecoderFixed(ds, ps)
						s.fecTierDecoders[tier] = dec
					}
				}
			}

			// KCP input for data packets
			// only data packets are fed into kcp directly
			// parity packets are only used for recovery
			if baseType == typeData {
				if ret := s.kcp.Input(data[fecPacketHeaderSize:], IKCP_PACKET_REGULAR, s.ackNoDelay); ret != 0 {
					kcpInErrors++
				}
			}

			// FEC decoding
			// If any packets were recovered by FEC, feed them into KCP.
			if dec != nil {
				recovers := dec.decode(f)
				for _, r := range recovers {
					if len(r) >= 2 { // Must be at least 2 bytes.
						sz := binary.LittleEndian.Uint16(r)
						if int(sz) <= len(r) && sz >= 2 {
							if ret := s.kcp.Input(r[2:sz], IKCP_PACKET_FEC, s.ackNoDelay); ret != 0 {
								kcpInErrors++
							}
						}
					}
					// recycle the buffer
					defaultBufferPool.Put(r)
				}
			}

			if kcpInErrors > 0 {
				DefaultSnmp.addKCPInErrors(kcpInErrors)
			}
			if s.harqEnabled.Load() {
				s.collectAndSendHARQNacksLocked(false)
			}
		}
	} else {
		// packet without FEC
		if ret := s.kcp.Input(data, IKCP_PACKET_REGULAR, s.ackNoDelay); ret != 0 {
			DefaultSnmp.addKCPInErrors(1)
		}
	}

	if s.kcp.PeekSize() > 0 {
		s.notifyReadEvent()
	}
	if s.kcp.WaitSnd() < int(s.kcp.snd_wnd) {
		s.notifyWriteEvent()
	}
}

// ResetRTO resets the retransmission timers for all pending segments.
//
// This method does not trigger a synchronous flush. Retransmission will
// naturally occur at the next background update tick, governed by the
// `interval` configured via SetNoDelay (default 100ms).
//
// It is intended for cases where the application knows connectivity
// has been restored and wants to resume data delivery without waiting
// for existing retransmission timers to expire.
func (s *UDPSession) ResetRTO() {
	s.mutex.Lock()
	s.kcp.ResetRTO()
	s.mutex.Unlock()
}

// -----------------------------------------------------------------------
// Listener: server-side session multiplexer
// -----------------------------------------------------------------------

type (
	// udpConn is an interface implemented by net.UDPConn.
	// It can be used for interface assertions to check if a net.Conn is a UDP connection.
	udpConn interface {
		SyscallConn() (syscall.RawConn, error)
		ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
		ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
		WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
	}

	// Listener accepts incoming connections.
	Listener struct {
		block        BlockCrypt     // block encryption
		dataShards   int            // number of FEC data shards
		parityShards int            // number of FEC parity shards
		conn         net.PacketConn // the underlying packet connection
		batchConn    batch.Conn
		localPort    uint16 // the local UDP port, if applicable
		ownConn      bool   // true if we created conn internally, false if provided by caller

		sessions connManagerImpl // all sessions accepted by this Listener
		acceptCh chan *UDPSession
		shutdown *libsync.Quit // signals closure and tracks active dispatch calls

		// socket error handling
		readError atomic.Pointer[error]
		readDone  chan struct{}

		acceptDeadline *deadline.Deadline
	}
)

// getConn finds or atomically creates the session for an incoming packet.
func (l *Listener) getConn(laddr libnetip.AddrInterface, localAddr, remoteAddr net.Addr, hasConv bool, conv, sn uint32) (*UDPSession, bool) {
	sess, loaded := l.sessions.Load(laddr, remoteAddr)
	if loaded && (!hasConv || conv == sess.kcp.conv) {
		return sess, false
	}

	var created bool
	// Compute serializes replacement with other operations on the same session key.
	sess, _ = l.sessions.Compute(laddr, remoteAddr, func(sess *UDPSession, ok bool) (*UDPSession, xsync.ComputeOp) {
		if ok {
			// If we have a valid conversation id or we cannot get conversation id from the packet,
			// just feed the data into the existing session.
			if !hasConv || conv == sess.kcp.conv {
				return sess, xsync.CancelOp
			}

			// conversation id mismatched, only accept reset packet with sn == 0
			if sn != 0 {
				return nil, xsync.CancelOp
			}

			// release the existing session, so we can create a new session with the same addr and replace it below.
			sess.release()
		}

		// The connection does not exist, try to create a new one.
		// But if we don't have a valid conversation id, nothing we can do here except dropping the packet.
		if !hasConv {
			return nil, xsync.DeleteOp
		}

		// Now we have a valid conversation id here without a session object, create a new session.
		// do not let the new sessions overwhelm accept queue
		if len(l.acceptCh) >= cap(l.acceptCh) {
			return nil, xsync.DeleteOp
		}

		// new session
		created = true
		return newUDPSession(conv, l.dataShards, l.parityShards, l, l.conn, false, laddr, localAddr, remoteAddr, l.block), xsync.UpdateOp
	})
	return sess, created
}

// dispatch is the Listener's packet input handler.
// It decrypts the packet, demultiplexes by remote address,
// and dispatches to existing sessions or creates new ones.
func (l *Listener) dispatch(data []byte, laddr libnetip.AddrInterface, localAddr, remoteAddr net.Addr) {
	if !l.shutdown.Add(1) {
		return
	}
	defer l.shutdown.Done()

	switch block := l.block.(type) {
	case nil:
	case *aeadCrypt:
		nonceSize := block.NonceSize()
		if len(data) < nonceSize+block.Overhead() {
			return
		}

		nonce := data[:nonceSize]
		ciphertext := data[nonceSize:]

		plaintext, err := block.Open(ciphertext[:0], nonce, ciphertext, nil)
		if err != nil {
			DefaultSnmp.increaseInCsumErrors()
			return
		}

		data = plaintext
	default:
		// decryption and crc32 check
		if len(data) < cryptHeaderSize {
			return
		}

		block.Decrypt(data, data)
		data = data[nonceSize:]

		checksum := crc32.ChecksumIEEE(data[crcSize:])
		if checksum != binary.LittleEndian.Uint32(data) {
			DefaultSnmp.increaseInCsumErrors()
			return
		}

		data = data[crcSize:]
	}

	// basic check for minimum packet size
	if len(data) < minPlaintext {
		return
	}

	var conv, sn uint32
	hasConv := false
	// try to get conversation id from the packet
	// The 16-bit KCP cmd/frg field (cmd 81-84, frg 0-255) cannot match the FEC
	// type markers 0x00f1-0x00f3.
	fecFlag := binary.LittleEndian.Uint16(data[4:])
	baseType, _, isFEC := parseFECFlag(fecFlag)
	if isFEC {
		switch baseType {
		case typeData:
			// data packet of FEC, conversation id inside
			if len(data) < fecPacketHeaderSize+IKCP_OVERHEAD {
				break
			}

			hasConv = true
			conv = binary.LittleEndian.Uint32(data[fecPacketHeaderSize:])
			sn = binary.LittleEndian.Uint32(data[fecPacketHeaderSize+IKCP_SN_OFFSET:])
		case typeParity, typeTailParity:
			// parity packet of FEC, conversation id inside
		case typeOOB:
			// OOB packets always carry the conversation ID immediately after the FEC header.
			hasConv = true
			// Data layout: | FEC header (fecPacketHeaderSize) | conv (4B) | OOB payload |
			conv = binary.LittleEndian.Uint32(data[fecPacketHeaderSize:])
		}
	} else {
		// packet without FEC
		if len(data) < IKCP_OVERHEAD { // basic check for minimum kcp packet size
			return
		}
		hasConv = true
		conv = binary.LittleEndian.Uint32(data)
		sn = binary.LittleEndian.Uint32(data[IKCP_SN_OFFSET:])
	}

	sess, created := l.getConn(laddr, localAddr, remoteAddr, hasConv, conv, sn)
	if sess == nil {
		return
	}
	sess.kcpInput(data)

	if !created {
		return
	}
	l.acceptCh <- sess
}

func (l *Listener) notifyReadError(err error) {
	if !l.readError.CompareAndSwap(nil, &err) {
		return
	}

	close(l.readDone)

	l.sessions.Range(func(s *UDPSession) {
		s.notifyReadError(err)
	})
}

// SetReadBuffer sets the socket read buffer for the Listener
func (l *Listener) SetReadBuffer(bytes int) error {
	if conn, ok := l.conn.(setReadBuffer); ok {
		return conn.SetReadBuffer(bytes)
	}
	return errInvalidOperation
}

// SetWriteBuffer sets the socket write buffer for the Listener
func (l *Listener) SetWriteBuffer(bytes int) error {
	if conn, ok := l.conn.(setWriteBuffer); ok {
		return conn.SetWriteBuffer(bytes)
	}
	return errInvalidOperation
}

// SetDSCP sets the 6-bit DSCP field in the IPv4 header or the 6-bit Traffic
// Class field in the IPv6 header.
//
// If the underlying connection implements `SetDSCP(int) error`, SetDSCP invokes
// that method instead.
func (l *Listener) SetDSCP(dscp int) error {
	// interface enabled
	if conn, ok := l.conn.(setDSCP); ok {
		return conn.SetDSCP(dscp)
	}

	conn, ok := l.conn.(net.Conn)
	if !ok {
		return errInvalidOperation
	}

	val := dscp << 2
	var succeed bool
	if err := ipv4.NewConn(conn).SetTOS(val); err == nil {
		succeed = true
	}

	if err := ipv6.NewConn(conn).SetTrafficClass(val); err == nil {
		succeed = true
	}

	if succeed {
		return nil
	}

	return errInvalidOperation
}

// Accept waits for and returns the next connection as a net.Conn.
func (l *Listener) Accept() (net.Conn, error) {
	return l.AcceptKCP()
}

// AcceptKCP accepts a KCP connection
func (l *Listener) AcceptKCP() (*UDPSession, error) {
	// Check terminal states first because select may choose any ready case.
	if l.isClosed() {
		return nil, errors.WithStack(io.ErrClosedPipe)
	}

	if err := l.readError.Load(); err != nil {
		return nil, *err
	}

	if l.acceptDeadline.Err() != nil {
		return nil, errors.WithStack(errTimeout)
	}

	select {
	case <-l.shutdown.Signal():
		return nil, errors.WithStack(io.ErrClosedPipe)
	case <-l.readDone:
		if l.isClosed() {
			return nil, errors.WithStack(io.ErrClosedPipe)
		}
		return nil, *l.readError.Load()
	case <-l.acceptDeadline.Done():
		if l.isClosed() {
			return nil, errors.WithStack(io.ErrClosedPipe)
		}

		if err := l.readError.Load(); err != nil {
			return nil, *err
		}

		return nil, errors.WithStack(errTimeout)
	case c := <-l.acceptCh:
		// The accept case may win while shutdown or a read error is also ready.
		// Close the dequeued session before returning that terminal state.
		if l.isClosed() {
			c.Close()
			return nil, errors.WithStack(io.ErrClosedPipe)
		}

		if err := l.readError.Load(); err != nil {
			c.Close()
			return nil, *err
		}

		return c, nil
	}
}

// SetDeadline sets the deadline associated with the listener. A zero time value disables the deadline.
func (l *Listener) SetDeadline(t time.Time) error {
	return l.SetReadDeadline(t)
}

// SetReadDeadline implements the Conn SetReadDeadline method.
func (l *Listener) SetReadDeadline(t time.Time) error {
	l.acceptDeadline.Set(t)
	return nil
}

// SetWriteDeadline implements the Conn SetWriteDeadline method.
// TODO: remove this method in the future, as it is not applicable to a Listener.
func (l *Listener) SetWriteDeadline(t time.Time) error {
	return errInvalidOperation
}

func (l *Listener) isClosed() bool {
	select {
	case <-l.shutdown.Signal():
		return true
	default:
		return false
	}
}

// Close stops listening, clears the accept deadline, and closes the socket if
// the Listener owns it.
func (l *Listener) Close() error {
	if !l.shutdown.Wait() {
		return errors.WithStack(io.ErrClosedPipe)
	}
	freeDeadline(l.acceptDeadline)

closeUnaccepted:
	for {
		select {
		case s := <-l.acceptCh:
			s.Close()
		default:
			break closeUnaccepted
		}
	}

	l.sessions.Close()

	if l.ownConn {
		return l.conn.Close()
	}

	if pp, ok := l.conn.(PacketPusher); ok {
		pp.SetPacketReceiver(nil)
	}

	return nil
}

// Control applies a function to the underlying packet connection.
// CAUTION: BE VERY CAREFUL TO USE THIS FUNCTION, YOU MAY BREAK THE PROTOCOL.
func (l *Listener) Control(f func(conn net.PacketConn) error) error {
	return f(l.conn)
}

// closeSession notifies the listener that a session has closed.
func (l *Listener) closeSession(s *UDPSession) {
	// acquire the bucket lock to ensure that no other goroutine is concurrently closing the same session.
	l.sessions.Compute(s.laddr, s.remoteAddr, func(v *UDPSession, _ bool) (*UDPSession, xsync.ComputeOp) {
		// If the session is already removed/replaced by another goroutine, we don't need to do anything.
		if v != s {
			return nil, xsync.CancelOp
		}

		return nil, xsync.DeleteOp
	})
}

// Addr returns the listener's network address. The returned address is shared
// by all invocations of Addr, so do not modify it.
func (l *Listener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

// -----------------------------------------------------------------------
// Public API: Dial, Listen, and connection factory functions
// -----------------------------------------------------------------------

// Listen listens for incoming KCP packets addressed to the local address laddr on the network "udp",
func Listen(laddr string) (net.Listener, error) {
	return ListenWithOptions(laddr, nil, 0, 0)
}

// ListenWithOptions listens for incoming KCP packets addressed to laddr on
// the "udp" network, with optional packet encryption and FEC.
//
// 'block' is the block encryption algorithm to encrypt packets.
//
// dataShards and parityShards specify the numbers of data and parity shards,
// respectively.
//
// See https://github.com/klauspost/reedsolomon for details.
func ListenWithOptions(laddr string, block BlockCrypt, dataShards, parityShards int) (*Listener, error) {
	udpaddr, err := net.ResolveUDPAddr("udp", laddr)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	conn, err := net.ListenUDP("udp", udpaddr)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	listener, err := serveConn(block, dataShards, parityShards, conn, true)
	if err != nil {
		if closeErr := conn.Close(); closeErr != nil {
			return nil, fmt.Errorf("%w; close connection: %w", err, closeErr)
		}
		return nil, err
	}
	return listener, nil
}

// ServeConn serves the KCP protocol over a single packet connection.
// Packets with a nil source address or a nil *net.UDPAddr are ignored.
func ServeConn(block BlockCrypt, dataShards, parityShards int, conn net.PacketConn) (*Listener, error) {
	return serveConn(block, dataShards, parityShards, conn, false)
}

func serveConn(block BlockCrypt, dataShards, parityShards int, conn net.PacketConn, ownConn bool) (*Listener, error) {
	l := new(Listener)
	l.conn = conn
	l.batchConn = newBatchConn(conn)
	l.ownConn = ownConn
	l.acceptCh = make(chan *UDPSession, acceptBacklog)
	l.shutdown = libsync.NewQuit()
	l.dataShards = dataShards
	l.parityShards = parityShards
	l.block = block
	l.readDone = make(chan struct{})

	l.acceptDeadline = deadline.New()

	// Stop the Accept deadline timer if the listener becomes unreachable.
	runtime.AddCleanup(l, freeDeadline, l.acceptDeadline)

	if pp, ok := conn.(PacketPusher); ok {
		l.sessions.connManager = newConnManagerCustom()
		pp.SetPacketReceiver(l.pushedPacket)
		return l, nil
	}

	udpConn, ok := conn.(udpConn)
	if !ok {
		l.sessions.connManager = newConnManagerCustom()
		go l.readLoop()
		return l, nil
	}

	// Use scope for goto jumping to generic case below.
	{
		if !cmsg.SupportsControlMessage {
			goto genericListener
		}

		laddr, ok := conn.LocalAddr().(*net.UDPAddr)
		if !ok {
			goto genericListener
		}

		if !laddr.IP.IsUnspecified() {
			goto genericListener
		}

		rawConn, err := udpConn.SyscallConn()
		if err != nil {
			return nil, errors.WithStack(err)
		}

		err = cmsg.SetupControlMessage(rawConn)
		if err != nil {
			return nil, errors.WithStack(err)
		}

		l.localPort = uint16(laddr.Port)
		l.sessions.connManager = newConnManagerUnspecified()
		go l.readLoopUnspecified()
		return l, nil
	}

genericListener:
	l.sessions.connManager = newConnManager()
	go l.readLoopUDP()
	return l, nil
}

func generateConv() (uint32, error) {
	var conv [4]byte
	if _, err := io.ReadFull(rand.Reader, conv[:]); err != nil {
		return 0, errors.WithStack(err)
	}
	convid := binary.LittleEndian.Uint32(conv[:])
	return convid, nil
}

// Dial connects to the remote address "raddr" on the network "udp" without encryption and FEC
func Dial(raddr string) (net.Conn, error) {
	return DialWithOptions(raddr, nil, 0, 0)
}

// DialWithOptions connects to raddr on the "udp" network, with optional packet
// encryption and FEC.
//
// 'block' is the block encryption algorithm to encrypt packets.
//
// dataShards and parityShards specify the numbers of data and parity shards,
// respectively.
//
// See https://github.com/klauspost/reedsolomon for details.
func DialWithOptions(raddr string, block BlockCrypt, dataShards, parityShards int) (*UDPSession, error) {
	// network type detection
	remoteAddr, err := net.ResolveUDPAddr("udp", raddr)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	convid, err := generateConv()
	if err != nil {
		return nil, errors.WithStack(err)
	}

	network := "udp4"
	if remoteAddr.IP.To4() == nil {
		network = "udp6"
	}

	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return newUDPSession(convid, dataShards, parityShards, nil, conn, true, libnetip.AddrInterface{}, nil, remoteAddr, block), nil
}

// NewConn4 establishes a session that speaks KCP over a packet connection.
// raddr must be a non-nil net.Addr. Packets with a nil source address are ignored.
func NewConn4(convid uint32, raddr net.Addr, block BlockCrypt, dataShards, parityShards int, ownConn bool, conn net.PacketConn) (*UDPSession, error) {
	if !isValidAddr(raddr) {
		return nil, errors.New("invalid remote address")
	}

	return newUDPSession(convid, dataShards, parityShards, nil, conn, ownConn, libnetip.AddrInterface{}, nil, raddr, block), nil
}

// NewConn3 establishes a session that speaks KCP over a packet connection.
// raddr must be a non-nil net.Addr. Packets with a nil source address are ignored.
//
// TODO: Remove this function in the future. It is redundant with NewConn4, which provides the same functionality with an additional `ownConn` parameter to indicate whether the connection is owned by the caller or not.
//
// Deprecated: Use NewConn4 instead. This function is retained for backward compatibility, but it is redundant with NewConn4 and may be removed in the future.
func NewConn3(convid uint32, raddr net.Addr, block BlockCrypt, dataShards, parityShards int, conn net.PacketConn) (*UDPSession, error) {
	if !isValidAddr(raddr) {
		return nil, errors.New("invalid remote address")
	}

	return newUDPSession(convid, dataShards, parityShards, nil, conn, false, libnetip.AddrInterface{}, nil, raddr, block), nil
}

// NewConn2 establishes a session that speaks KCP over a packet connection.
// raddr must be a non-nil net.Addr. Packets with a nil source address are ignored.
func NewConn2(raddr net.Addr, block BlockCrypt, dataShards, parityShards int, conn net.PacketConn) (*UDPSession, error) {
	if !isValidAddr(raddr) {
		return nil, errors.New("invalid remote address")
	}

	convid, err := generateConv()
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return NewConn3(convid, raddr, block, dataShards, parityShards, conn)
}

// NewConn establishes a session that speaks KCP over a packet connection.
// Packets with a source address other than a non-nil *net.UDPAddr are ignored.
func NewConn(raddr string, block BlockCrypt, dataShards, parityShards int, conn net.PacketConn) (*UDPSession, error) {
	remoteAddr, err := net.ResolveUDPAddr("udp", raddr)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return NewConn2(remoteAddr, block, dataShards, parityShards, conn)
}

// buffersEmpty reports whether v holds no bytes.
func buffersEmpty(v [][]byte) bool {
	for _, b := range v {
		if len(b) > 0 {
			return false
		}
	}
	return true
}

func (s *UDPSession) notifyReadIfAvailableLocked() {
	if s.input.Len() > 0 || s.kcp.PeekSize() > 0 {
		s.notifyReadEvent()
	}
}

// TryRead is Read without waiting. It returns 0 and no error when no data is
// ready, and the session's error once it is closed or its socket failed and
// no data is left.
//
// ReadDeadline is not applied for TryRead.
func (s *UDPSession) TryRead(b []byte) (int, error) {
	n, ok := s.read(b)
	if ok {
		return n, nil
	}

	if s.isClosed() {
		return 0, errors.WithStack(io.ErrClosedPipe)
	}

	if err := s.readError.Load(); err != nil {
		return 0, *err
	}

	return 0, nil
}

// SetReadNotify sets fn to be called whenever data may have become ready for
// TryRead, and when the session closes or its socket fails. fn runs with the
// session locked, so it must not block or call into the session.
func (s *UDPSession) SetReadNotify(fn func()) {
	s.readNotify.Store(&fn)
}

func (s *UDPSession) callReadNotify() {
	if fn := s.readNotify.Load(); fn != nil {
		(*fn)()
	}
}
