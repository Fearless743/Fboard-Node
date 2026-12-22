package crypto

import (
	"testing"
)

func FuzzTLSHandshakeParsers(f *testing.F) {
	psk := []byte("fuzz-secret-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		ServerNames: []string{"www.microsoft.com"},
		Fingerprint: "chrome",
	}
	if _, ch, err := NewTLSClientHandshake(psk, 1000, 2000, opts); err == nil {
		f.Add(ch)
		if sh, _, err := ServerHandleTLSClientHello(psk, 1000, 2000, ch, "aes-128-gcm", opts); err == nil {
			f.Add(sh)
		}
	}
	if _, ca, err := NewClientHandshake(psk, 1000, 2000); err == nil {
		f.Add(ca)
	}
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Add([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseClientHelloRecord(data)
		_, _ = parseServerHelloFlight(data)
		_, _, _ = parseRealServerHelloCipher(data)
		_, _, _ = ServerHandleTLSClientHello(psk, 1000, 2000, data, "aes-128-gcm", opts)
		_, _, _ = ServerHandleClientAuth(psk, 1000, 2000, data, "aes-128-gcm")
	})
}

func FuzzSessionCipherOpen(f *testing.F) {
	psk := []byte("fuzz-cipher-psk")
	opts := TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"}

	cliTLS, ch, err := NewTLSClientHandshake(psk, 1, 2, opts)
	if err != nil {
		f.Fatal(err)
	}
	sh, srvTLSCipher, err := ServerHandleTLSClientHello(psk, 1, 2, ch, "aes-128-gcm", opts)
	if err != nil {
		f.Fatal(err)
	}
	cliTLSCipher, err := cliTLS.Complete(sh, "aes-128-gcm")
	if err != nil {
		f.Fatal(err)
	}
	var seedBuf [256]byte
	if n, err := cliTLSCipher.SealInto(seedBuf[:], []byte("hello-tls-fuzz")); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...))
	}

	cliRaw, ca, err := NewClientHandshake(psk, 3, 4)
	if err != nil {
		f.Fatal(err)
	}
	sa, srvRawCipher, err := ServerHandleClientAuth(psk, 3, 4, ca, "aes-256-gcm")
	if err != nil {
		f.Fatal(err)
	}
	cliRawCipher, err := cliRaw.Complete(sa, "aes-256-gcm")
	if err != nil {
		f.Fatal(err)
	}
	if n, err := cliRawCipher.SealInto(seedBuf[:], []byte("hello-raw-fuzz")); err == nil {
		f.Add(append([]byte(nil), seedBuf[:n]...))
	}

	f.Add([]byte{})
	f.Add([]byte{0x17, 0x03, 0x03, 0x00, 0x20})
	f.Add([]byte{FrameData, 0, 0, 0, 0, 0, 0, 0, 1})

	var dst [2048]byte
	f.Fuzz(func(t *testing.T, pkt []byte) {
		if len(pkt) > 1600 {
			pkt = pkt[:1600]
		}
		_, _ = srvTLSCipher.OpenInto(dst[:], pkt)
		_, _ = srvRawCipher.OpenInto(dst[:], pkt)

		cp1 := append([]byte(nil), pkt...)
		_, _, _ = srvTLSCipher.OpenInPlace(cp1)
		cp2 := append([]byte(nil), pkt...)
		_, _, _ = srvRawCipher.OpenInPlace(cp2)
	})
}
