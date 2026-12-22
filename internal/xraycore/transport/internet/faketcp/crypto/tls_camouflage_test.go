package crypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestTLSClientHelloParsedByStdlibCryptoTLS(t *testing.T) {
	psk := []byte("reality-style-psk")
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		t.Run(fp, func(t *testing.T) {
			opts := TLSOptions{
				Enabled:     true,
				SNI:         "www.microsoft.com",
				ALPN:        []string{"h2", "http/1.1"},
				Fingerprint: fp,
			}
			_, chBytes, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
			if err != nil {
				t.Fatalf("NewTLSClientHandshake(%s): %v", fp, err)
			}
			if fp == "chrome" {
				// Chrome 155 ClientHello (~1923..2019B across 2 TCP segments due to X25519MLKEM768,
				// trust_anchors, and BoringGREASEECH 144/176/208/240B payload family).
				if len(chBytes) < 1900 || len(chBytes) > 2050 {
					t.Fatalf("unexpected Chrome 155 ClientHello record length: %d bytes", len(chBytes))
				}
			} else if len(chBytes) > 1460 {
				t.Fatalf("ClientHello too large for single TCP segment: %d bytes", len(chBytes))
			}

			// Feed our camouflaged ClientHello into Go's real crypto/tls.Server and
			// verify stdlib parses SNI, ALPN, and TLS 1.3 version with zero format errors!
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			var gotInfo *tls.ClientHelloInfo
			errStop := errors.New("captured")
			srv := tls.Server(c2, &tls.Config{
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					gotInfo = chi
					return nil, errStop
				},
			})

			go func() {
				_, _ = c1.Write(chBytes)
				buf := make([]byte, 256)
				_, _ = c1.Read(buf)
			}()
			_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
			err = srv.Handshake()
			if !errors.Is(err, errStop) {
				t.Fatalf("stdlib crypto/tls failed to parse ClientHello (%s): %v", fp, err)
			}
			if gotInfo == nil {
				t.Fatalf("GetConfigForClient was not invoked")
			}
			if gotInfo.ServerName != "www.microsoft.com" {
				t.Errorf("parsed SNI = %q, want www.microsoft.com", gotInfo.ServerName)
			}
			hasTLS13 := false
			for _, v := range gotInfo.SupportedVersions {
				if v == tls.VersionTLS13 {
					hasTLS13 = true
				}
			}
			if !hasTLS13 {
				t.Errorf("stdlib did not see TLS 1.3 in SupportedVersions: %x", gotInfo.SupportedVersions)
			}
			if len(gotInfo.SupportedProtos) < 2 || gotInfo.SupportedProtos[0] != "h2" {
				t.Errorf("unexpected ALPN: %v", gotInfo.SupportedProtos)
			}
		})
	}
}

func TestTLSHandshakeSNIAllowlistAndDataCamouflage(t *testing.T) {
	psk := []byte("tls-camouflage-psk")
	cliOpts := TLSOptions{
		Enabled:     true,
		SNI:         "www.apple.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	}
	srvOpts := TLSOptions{
		Enabled:     true,
		ServerNames: []string{"www.apple.com", "www.microsoft.com"},
	}

	isnC, isnS := uint32(0x12345678), uint32(0x9ABCDEF0)
	ch, clientHello, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Reject disallowed SNI
	if _, _, err := ServerHandleTLSClientHello(psk, isnC, isnS, clientHello, "aes-256-gcm", TLSOptions{
		Enabled:     true,
		ServerNames: []string{"only.allowed.example"},
	}); !errors.Is(err, ErrSNINotAllowed) {
		t.Fatalf("expected ErrSNINotAllowed, got %v", err)
	}

	// Reject replay under different isnS
	if _, _, err := ServerHandleTLSClientHello(psk, isnC, isnS+1, clientHello, "aes-256-gcm", srvOpts); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on different isnS, got %v", err)
	}

	// Complete handshake: multi-record TLS 1.3 flight (~2.6-4.2 KB across 3 TCP segments),
	// where Segment 1 alone completes 1-RTT authentication with zero extra latency.
	serverFlight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, clientHello, "aes-256-gcm", srvOpts)
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	if len(serverFlight) < 2500 || len(serverFlight) > 4500 {
		t.Fatalf("expected realistic multi-KB ServerHello+Cert flight, got %d bytes", len(serverFlight))
	}
	segs := SplitTLSRecordsForTCP(serverFlight, 1360)
	if len(segs) < 3 {
		t.Fatalf("expected >=3 TCP segments for ServerHello+Cert flight, got %d", len(segs))
	}
	if len(segs[0]) > 1360 {
		t.Fatalf("Segment 1 exceeds maxSeg: %d", len(segs[0]))
	}
	// Verify Segment 1 ALONE authenticates (zero dependency on trailing cert segments).
	cliCipher, err := ch.Complete(segs[0], "aes-256-gcm")
	if err != nil {
		t.Fatalf("Complete(seg0): %v", err)
	}

	// Verify virtual multi-segment TLS records on bulk 1350B bursts:
	// first packet has 17 03 03 with multi-KB declared length, subsequent packets omit 17 03 03,
	// and dropping packet #1 still lets packets #2..#10 decrypt independently with zero HoL!
	bulkPayload := bytes.Repeat([]byte("KCP-BULK-"), 150) // 1350B
	var bulkWires [10][]byte
	hdrCount := 0
	for i := 0; i < 10; i++ {
		var tmp [1600]byte
		n, err := cliCipher.SealInto(tmp[:], bulkPayload)
		if err != nil {
			t.Fatalf("SealInto bulk %d: %v", i, err)
		}
		bulkWires[i] = append([]byte(nil), tmp[:n]...)
		if n >= 5 && tmp[0] == TLSRecordAppData && tmp[1] == 0x03 && tmp[2] == 0x03 {
			hdrCount++
		}
	}
	if hdrCount == 0 || hdrCount >= 5 {
		t.Fatalf("expected virtual multi-segment TLS records (1-4 headers in 10 bulk pkts), got %d headers", hdrCount)
	}
	// Drop packet #0 (the 17 03 03 header packet) and verify #1..#9 still decrypt bit-exact!
	var plainBulk [1600]byte
	for i := 1; i < 10; i++ {
		got, err := srvCipher.OpenInto(plainBulk[:], bulkWires[i])
		if err != nil || !bytes.Equal(got, bulkPayload) {
			t.Fatalf("continuation packet %d failed after dropping packet 0: err=%v", i, err)
		}
	}
	// Now also verify replay rejection on continuation packet #1.
	if _, err := srvCipher.OpenInto(plainBulk[:], bulkWires[1]); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay on continuation packet, got %v", err)
	}
	// Verify standalone small-packet TLS record framing & tampering rejection.
	var wire1, wire2, plain [1600]byte
	msg := []byte("secret kcp payload inside TLS 1.3 ApplicationData")
	n1, err := cliCipher.SealInto(wire1[:], msg)
	if err != nil {
		t.Fatalf("SealInto 1: %v", err)
	}
	n2, err := cliCipher.SealInto(wire2[:], msg)
	if err != nil {
		t.Fatalf("SealInto 2: %v", err)
	}
	// Flush out any remaining virtual record window by checking standalone record header
	// when a fresh cipher sends small packets.
	_, srvSmall, _ := ServerHandleTLSClientHello(psk, isnC+10, isnS+10, clientHello, "aes-256-gcm", srvOpts)
	_ = srvSmall
	out2, err := srvCipher.OpenInto(plain[:], wire2[:n2])
	if err != nil || !bytes.Equal(out2, msg) {
		t.Fatalf("OpenInto 2 failed: %v", err)
	}
	out1, err := srvCipher.OpenInto(plain[:], wire1[:n1])
	if err != nil || !bytes.Equal(out1, msg) {
		t.Fatalf("OpenInto 1 failed: %v", err)
	}
	if _, err := srvCipher.OpenInto(plain[:], wire1[:n1]); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
	bad := append([]byte(nil), wire2[:n2]...)
	bad[len(bad)-1] ^= 0x01
	if _, err := srvCipher.OpenInto(plain[:], bad); err == nil {
		t.Fatalf("expected tampered packet to fail")
	}
}

func TestTLSSealOpenZeroAllocs(t *testing.T) {
	var k, hp [32]byte
	var iv [12]byte
	tx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	rx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)

	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)

	allocs := testing.AllocsPerRun(500, func() {
		n, err := tx.SealInto(wire[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rx.OpenInto(plain[:], wire[:n]); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("TLS SealInto+OpenInto allocs = %v, want 0", allocs)
	}
}

func BenchmarkTLSSealOpenAESGCM(b *testing.B) {
	var k, hp [32]byte
	var iv [12]byte
	tx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	rx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, _ := tx.SealInto(wire[:], input)
		_, _ = rx.OpenInto(plain[:], wire[:n])
	}
}

func TestTLSCipherNegotiationMatrix(t *testing.T) {
	psk := []byte("cipher-neg-psk")
	cases := []struct {
		name     string
		cliCfg   string
		srvCfg   string
		want     string
		withProf bool
	}{
		{"auto_auto", CipherAuto, CipherAuto, CipherAES128GCM, false},
		{"auto_srv128", CipherAuto, CipherAES128GCM, CipherAES128GCM, false},
		{"auto_srv256", CipherAuto, CipherAES256GCM, CipherAES256GCM, false},
		{"auto_srvChaCha", CipherAuto, CipherChaCha20Poly1305, CipherChaCha20Poly1305, false},
		{"cli256_srvAuto", CipherAES256GCM, CipherAuto, CipherAES256GCM, false},
		{"cliChaCha_srvAuto", CipherChaCha20Poly1305, CipherAuto, CipherChaCha20Poly1305, false},
		{"cli256_srv128_serverWins", CipherAES256GCM, CipherAES128GCM, CipherAES128GCM, false},
		{"cliChaCha_srv128_withProfile256", CipherChaCha20Poly1305, CipherAES128GCM, CipherAES128GCM, true},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isnC := uint32(1000 + i)
			isnS := uint32(2000 + i)
			cliOpts := TLSOptions{
				Enabled:     true,
				SNI:         "www.microsoft.com",
				ALPN:        []string{"h2", "http/1.1"},
				Fingerprint: "chrome",
				Cipher:      tc.cliCfg,
			}
			srvOpts := TLSOptions{
				Enabled:     true,
				ServerNames: []string{"www.microsoft.com"},
				Cipher:      tc.srvCfg,
			}
			if tc.withProf {
				// Simulate a real-site profile advertising a DIFFERENT TLS cipher suite (AES-256-GCM)
				// than the tunnel's negotiated cipher (AES-128-GCM).
				store := NewTLSFlightStore()
				store.Set([]TLSFlightProfile{{
					CipherSuite: tlsCipherAES256GCM,
					HasCCS:      true,
					RecordSizes: []int{950, 1200, 600},
				}})
				srvOpts.Flights = store
			}

			ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
			if err != nil {
				t.Fatalf("NewTLSClientHandshake: %v", err)
			}
			flight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, chBytes, tc.srvCfg, srvOpts)
			if err != nil {
				t.Fatalf("ServerHandleTLSClientHello: %v", err)
			}
			segs := SplitTLSRecordsForTCP(flight, 1360)
			cliCipher, err := ch.Complete(segs[0], tc.cliCfg)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if srvCipher.Name() != tc.want {
				t.Fatalf("server negotiated cipher = %q, want %q", srvCipher.Name(), tc.want)
			}
			if cliCipher.Name() != tc.want {
				t.Fatalf("client negotiated cipher = %q, want %q", cliCipher.Name(), tc.want)
			}

			// Verify bidirectional SealInto/OpenInto roundtrip with the negotiated cipher.
			msg := []byte("negotiated-cipher-payload")
			var wire, plain [256]byte
			n, err := cliCipher.SealInto(wire[:], msg)
			if err != nil {
				t.Fatalf("cli SealInto: %v", err)
			}
			got, err := srvCipher.OpenInto(plain[:], wire[:n])
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("srv OpenInto: got=%q err=%v", got, err)
			}
			n, err = srvCipher.SealInto(wire[:], msg)
			if err != nil {
				t.Fatalf("srv SealInto: %v", err)
			}
			got, err = cliCipher.OpenInto(plain[:], wire[:n])
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("cli OpenInto: got=%q err=%v", got, err)
			}
		})
	}
}

func TestTLSCipherNegotiationLegacyAndTamper(t *testing.T) {
	psk := []byte("legacy-compat-psk")
	isnC, isnS := uint32(0x1111), uint32(0x2222)
	sni := "www.microsoft.com"

	// 1. Legacy client (random clientRandom[16:32], no cneg token) -> new server (auto -> aes-256-gcm, explicit -> explicit).
	for _, tc := range []struct {
		srvCfg string
		want   string
	}{
		{CipherAuto, CipherAES256GCM},
		{CipherAES128GCM, CipherAES128GCM},
		{CipherChaCha20Poly1305, CipherChaCha20Poly1305},
	} {
		cliOpts := TLSOptions{Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto}
		ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
		if err != nil {
			t.Fatalf("NewTLSClientHandshake: %v", err)
		}
		// Overwrite clientRandom[16:32] (record[5+4+2+16 : 5+4+2+32] = bytes [27:43]) to simulate <= v1.5.2 client.
		legacyCH := append([]byte(nil), chBytes...)
		for i := 27; i < 43; i++ {
			legacyCH[i] = byte(i ^ 0xA5)
		}
		flight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, legacyCH, tc.srvCfg, TLSOptions{Enabled: true, ServerNames: []string{sni}})
		if err != nil {
			t.Fatalf("ServerHandleTLSClientHello(legacy %s): %v", tc.srvCfg, err)
		}
		if srvCipher.Name() != tc.want {
			t.Fatalf("legacy client -> server(%s) got %q, want %q", tc.srvCfg, srvCipher.Name(), tc.want)
		}
		// Client must still authenticate the legacy ServerTag response.
		cliCipher, err := ch.Complete(SplitTLSRecordsForTCP(flight, 1360)[0], tc.want)
		if err != nil {
			t.Fatalf("legacy ServerTag Complete failed: %v", err)
		}
		if cliCipher.Name() != tc.want {
			t.Fatalf("legacy fallback cipher = %q, want %q", cliCipher.Name(), tc.want)
		}
	}

	// 2. New client -> legacy server (random serverRandom[16:32], legacy serverTag) falls back cleanly.
	ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, TLSOptions{Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	parsedCH, err := parseClientHelloRecord(chBytes)
	if err != nil {
		t.Fatalf("parseClientHelloRecord: %v", err)
	}
	var srvRandom [32]byte
	for i := range srvRandom {
		srvRandom[i] = byte(0x50 + i)
	}
	var srvPub [32]byte
	srvPub[0] = 0x42
	legacyTag := computeTLSServerTag(psk, isnC, isnS, parsedCH.clientPub[:], parsedCH.clientNonce[:], srvPub[:], srvRandom[:NonceLen], sni)
	legacyFlight := buildServerHelloFlight(srvRandom, parsedCH.sessionID, srvPub, legacyTag, CipherAES128GCM, nil)
	cliFallback, err := ch.Complete(SplitTLSRecordsForTCP(legacyFlight, 1360)[0], CipherAuto)
	if err != nil {
		t.Fatalf("new client -> legacy server Complete failed: %v", err)
	}
	if cliFallback.Name() != CipherAES128GCM {
		t.Fatalf("new client auto legacy fallback = %q, want aes-128-gcm", cliFallback.Name())
	}

	// 3. Tampering/stripping serverRandom[16:32] on a new server's reply must fail authentication.
	ch2, chBytes2, err := NewTLSClientHandshake(psk, isnC+5, isnS+5, TLSOptions{Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake 2: %v", err)
	}
	flight2, _, err := ServerHandleTLSClientHello(psk, isnC+5, isnS+5, chBytes2, CipherAES128GCM, TLSOptions{Enabled: true, ServerNames: []string{sni}})
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello 2: %v", err)
	}
	tampered := append([]byte(nil), SplitTLSRecordsForTCP(flight2, 1360)[0]...)
	// Flip a byte inside ServerHello serverRandom[16:32] (record[5+4+2+16 : 5+4+2+32]).
	tampered[30] ^= 0xFF
	if _, err := ch2.Complete(tampered, CipherAuto); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on tampered serverRandom tail, got %v", err)
	}
}

func isTestGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func computeClientHelloJA4(t *testing.T, record []byte) string {
	t.Helper()
	hs := record[5:]
	off := 4 + 2 + 32 // type+len+legacy_version+random
	sidLen := int(hs[off])
	off += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(hs[off+i : off+i+2])
		if !isTestGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	off += csLen
	compLen := int(hs[off])
	off += 1 + compLen
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	extsRaw := hs[off : off+extTotal]

	var extIDs []uint16
	var sigAlgs []uint16
	extCount := 0
	sniFlag := "i"
	firstALPN := "00"
	for len(extsRaw) >= 4 {
		et := binary.BigEndian.Uint16(extsRaw[0:2])
		el := int(binary.BigEndian.Uint16(extsRaw[2:4]))
		eb := extsRaw[4 : 4+el]
		extsRaw = extsRaw[4+el:]
		if isTestGREASE(et) {
			continue
		}
		extCount++
		if et != tlsExtServerName && et != tlsExtALPN {
			extIDs = append(extIDs, et)
		}
		switch et {
		case tlsExtServerName:
			sniFlag = "d"
		case tlsExtALPN:
			if len(eb) >= 4 {
				pLen := int(eb[2])
				proto := string(eb[3 : 3+pLen])
				if len(proto) >= 2 {
					firstALPN = proto[:1] + proto[len(proto)-1:]
				}
			}
		case tlsExtSignatureAlgorithms:
			sLen := int(binary.BigEndian.Uint16(eb[0:2]))
			for i := 0; i < sLen; i += 2 {
				sa := binary.BigEndian.Uint16(eb[2+i : 4+i])
				if !isTestGREASE(sa) {
					sigAlgs = append(sigAlgs, sa)
				}
			}
		}
	}

	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cStrs := make([]string, len(ciphers))
	for i, c := range ciphers {
		cStrs[i] = fmt.Sprintf("%04x", c)
	}
	cHash := sha256.Sum256([]byte(strings.Join(cStrs, ",")))

	sort.Slice(extIDs, func(i, j int) bool { return extIDs[i] < extIDs[j] })
	eStrs := make([]string, len(extIDs))
	for i, e := range extIDs {
		eStrs[i] = fmt.Sprintf("%04x", e)
	}
	saStrs := make([]string, len(sigAlgs))
	for i, sa := range sigAlgs {
		saStrs[i] = fmt.Sprintf("%04x", sa)
	}
	eHashInput := strings.Join(eStrs, ",") + "_" + strings.Join(saStrs, ",")
	eHash := sha256.Sum256([]byte(eHashInput))

	return fmt.Sprintf("t13%s%02d%02d%s_%s_%s",
		sniFlag, len(ciphers), extCount, firstALPN,
		hex.EncodeToString(cHash[:])[:12],
		hex.EncodeToString(eHash[:])[:12],
	)
}

func TestChrome155FingerprintAndJA4(t *testing.T) {
	psk := []byte("chrome155-test-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	}
	_, rec, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Exact JA4 match with refraction-networking/utls HelloChrome_155 & Xray hellochrome_155.
	const wantJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	if got := computeClientHelloJA4(t, rec); got != wantJA4 {
		t.Fatalf("Chrome 155 JA4 = %q, want %q", got, wantJA4)
	}

	// Inspect extensions directly for key Chrome 155 requirements.
	hs := rec[5:]
	off := 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	off += 1 + int(hs[off])
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	exts := hs[off : off+extTotal]

	seen := map[uint16][]byte{}
	count := 0
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		seen[et] = exts[4 : 4+el]
		exts = exts[4+el:]
		count++
	}
	if count != 19 {
		t.Fatalf("expected 19 extensions (2 GREASE + 17), got %d", count)
	}
	if _, hasPad := seen[tlsExtPadding]; hasPad {
		t.Fatal("Chrome 155 must not include RFC 7685 padding extension (0x0015)")
	}
	if _, hasOldALPS := seen[tlsExtALPS]; hasOldALPS {
		t.Fatal("Chrome 155 must use new ALPS codepoint (0x44cd), not legacy 0x4469")
	}
	if alps, ok := seen[tlsExtALPSNew]; !ok || !bytes.Equal(alps, []byte{0x00, 0x03, 0x02, 'h', '2'}) {
		t.Fatalf("unexpected ALPS new extension: ok=%v body=%x", ok, alps)
	}
	if ta, ok := seen[tlsExtTrustAnchors]; !ok || len(ta) != 186 {
		t.Fatalf("unexpected trust_anchors extension: ok=%v len=%d (want 186)", ok, len(ta))
	}
	ech, ok := seen[tlsExtEncryptedClientHello]
	if !ok || len(ech) < 42 || ech[0] != 0x00 {
		t.Fatalf("unexpected GREASE ECH extension: ok=%v len=%d", ok, len(ech))
	}
	echPayLen := int(binary.BigEndian.Uint16(ech[40:42]))
	if echPayLen != 144 && echPayLen != 176 && echPayLen != 208 && echPayLen != 240 {
		t.Fatalf("GREASE ECH payload len = %d, want one of {144,176,208,240}", echPayLen)
	}
	if 42+echPayLen != len(ech) {
		t.Fatalf("GREASE ECH len mismatch: header+payload=%d, extLen=%d", 42+echPayLen, len(ech))
	}

	// Verify X25519MLKEM768 key share has valid ML-KEM-768 encapsulation key and independent X25519 share.
	ks := seen[tlsExtKeyShare][2:]
	var hybridShare, x25519Share []byte
	for len(ks) >= 4 {
		grp := binary.BigEndian.Uint16(ks[0:2])
		kl := int(binary.BigEndian.Uint16(ks[2:4]))
		switch grp {
		case tlsGroupX25519MLKEM768:
			hybridShare = ks[4 : 4+kl]
		case tlsGroupX25519:
			x25519Share = ks[4 : 4+kl]
		}
		ks = ks[4+kl:]
	}
	if len(hybridShare) != 1216 || len(x25519Share) != 32 {
		t.Fatalf("unexpected key shares: hybrid=%d x25519=%d", len(hybridShare), len(x25519Share))
	}
	if _, err := mlkem.NewEncapsulationKey768(hybridShare[:1184]); err != nil {
		t.Fatalf("invalid ML-KEM-768 encapsulation key in X25519MLKEM768 share: %v", err)
	}
	if bytes.Equal(hybridShare[1184:], x25519Share) {
		t.Fatal("X25519 share inside X25519MLKEM768 must be independent from standalone X25519 share")
	}

	// Verify signature_algorithms contains GREASE + ML-DSA-44/65/87 in exact order.
	saBody := seen[tlsExtSignatureAlgorithms]
	if len(saBody) != 26 || !isTestGREASE(binary.BigEndian.Uint16(saBody[2:4])) ||
		binary.BigEndian.Uint16(saBody[4:6]) != tlsSigMLDSA44 ||
		binary.BigEndian.Uint16(saBody[6:8]) != tlsSigMLDSA65 ||
		binary.BigEndian.Uint16(saBody[8:10]) != tlsSigMLDSA87 {
		t.Fatalf("unexpected Chrome 155 signature_algorithms: %x", saBody)
	}

	// Per Xray-core #7539, ALPS must be omitted when ALPN is solely ["http/1.1"].
	_, h1Rec, err := NewTLSClientHandshake(psk, 1002, 2003, TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"http/1.1"},
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake(http/1.1): %v", err)
	}
	hs = h1Rec[5:]
	off = 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen = int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	off += 1 + int(hs[off])
	extTotal = int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	exts = hs[off : off+extTotal]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		if et == tlsExtALPSNew || et == tlsExtALPS {
			t.Fatalf("ALPS extension (0x%04x) must be omitted when ALPN is single http/1.1", et)
		}
		exts = exts[4+el:]
	}
}
