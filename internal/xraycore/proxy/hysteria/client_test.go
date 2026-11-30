package hysteria

import (
	"bytes"
	"io"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/fearless743/fboard-node/internal/xraycore/common/buf"
	xnet "github.com/fearless743/fboard-node/internal/xraycore/common/net"
)

// datagramReader returns one datagram per Read, like a QUIC datagram stream.
type datagramReader struct {
	msgs [][]byte
}

func (r *datagramReader) Read(p []byte) (int, error) {
	if len(r.msgs) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.msgs[0])
	r.msgs = r.msgs[1:]
	return n, nil
}

func newTestReader(msgs []UDPMessage) *UDPReader {
	datagrams := make([][]byte, len(msgs))
	for i := range msgs {
		datagrams[i] = make([]byte, msgs[i].Size())
		msgs[i].Serialize(datagrams[i])
	}
	return &UDPReader{
		Reader: &datagramReader{msgs: datagrams},
		buf:    make([]byte, buf.Size),
		df:     &Defragger{},
	}
}

func readOne(t *testing.T, r *UDPReader) *buf.Buffer {
	t.Helper()
	mb, err := r.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if len(mb) != 1 {
		t.Fatalf("got %d buffers, want 1", len(mb))
	}
	return mb[0]
}

func TestUDPReaderFragments(t *testing.T) {
	want := &UDPMessage{PacketID: 1, Addr: "example.com:443", Data: bytes.Repeat([]byte("0123456789"), 20)}
	frags := FragUDPMessage(want, 100)
	if len(frags) < 2 {
		t.Fatalf("got %d fragments, want at least 2", len(frags))
	}

	b := readOne(t, newTestReader(frags))
	defer b.Release()
	if b.UDP == nil || b.UDP.NetAddr() != want.Addr || !bytes.Equal(b.Bytes(), want.Data) {
		t.Errorf("got %q to %v, want %q to %s", b.Bytes(), b.UDP, want.Data, want.Addr)
	}
}

func TestUDPReaderDestinations(t *testing.T) {
	msgs := []UDPMessage{
		{Addr: "203.0.113.1:53", Data: []byte("first")},
		{Addr: "203.0.113.1:53", Data: []byte("second")},
		{Addr: "203.0.113.2:53", Data: []byte("third")},
	}
	r := newTestReader(msgs)
	for i, want := range msgs {
		b := readOne(t, r)
		if b.UDP == nil || b.UDP.NetAddr() != want.Addr || !bytes.Equal(b.Bytes(), want.Data) {
			t.Errorf("packet %d: got %q to %v, want %q to %s", i, b.Bytes(), b.UDP, want.Data, want.Addr)
		}
		// Callers rewrite the destination in place, the next packet must not see it.
		b.UDP.Port = 5353
		b.Release()
	}
}

type captureWriter struct {
	writes [][]byte
}

func (w *captureWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(p))
	return len(p), nil
}

func TestUDPWriterAddress(t *testing.T) {
	ip := xnet.UDPDestination(xnet.ParseAddress("203.0.113.1"), 53)
	domain := xnet.UDPDestination(xnet.DomainAddress("example.com"), 53)

	cw := &captureWriter{}
	w := &UDPWriter{Writer: cw, addr: "198.51.100.1:1", buf: make([]byte, buf.Size)}
	for _, tc := range []struct {
		udp  *xnet.Destination
		want string
	}{
		{&ip, "203.0.113.1:53"},
		{&domain, "example.com:53"},
		{nil, "198.51.100.1:1"},
		{&ip, "203.0.113.1:53"},
	} {
		b := buf.FromBytes([]byte("data"))
		b.UDP = tc.udp
		if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		msg, err := ParseUDPMessage(cw.writes[len(cw.writes)-1])
		if err != nil {
			t.Fatal(err)
		}
		if msg.Addr != tc.want {
			t.Errorf("address = %q, want %q", msg.Addr, tc.want)
		}
	}
}

// fragmentingWriter rejects datagrams larger than max, like a QUIC connection.
type fragmentingWriter struct {
	max    int
	writes [][]byte
}

func (w *fragmentingWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		return 0, &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(w.max)}
	}
	w.writes = append(w.writes, bytes.Clone(p))
	return len(p), nil
}

func TestUDPWriterFragmentation(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789"), 20)
	fw := &fragmentingWriter{max: 100}
	w := &UDPWriter{Writer: fw, addr: "example.com:443", buf: make([]byte, buf.Size)}
	if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(data)}); err != nil {
		t.Fatal(err)
	}
	if len(fw.writes) < 2 {
		t.Fatalf("got %d datagrams, want at least 2", len(fw.writes))
	}

	r := &UDPReader{
		Reader: &datagramReader{msgs: fw.writes},
		buf:    make([]byte, buf.Size),
		df:     &Defragger{},
	}
	b := readOne(t, r)
	defer b.Release()
	if b.UDP == nil || b.UDP.NetAddr() != w.addr || !bytes.Equal(b.Bytes(), data) {
		t.Errorf("got %q to %v, want %q to %s", b.Bytes(), b.UDP, data, w.addr)
	}
}
