package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/fearless743/fboard-node/internal/xraycore/transport/internet/faketcp/packet"
)

const (
	CipherAuto             = "auto"
	CipherAES128GCM        = "aes-128-gcm"
	CipherAES256GCM        = "aes-256-gcm"
	CipherChaCha20Poly1305 = "chacha20-poly1305"
)

// NormalizeCipher lowercases and trims a cipher name, mapping empty string to "auto".
func NormalizeCipher(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return CipherAuto
	}
	return s
}

// ResolveLegacyCipher resolves "auto" to "aes-256-gcm" (the pre-negotiation default)
// for legacy (<= v1.5.2) clients or non-TLS native framing.
func ResolveLegacyCipher(name string) string {
	n := NormalizeCipher(name)
	if n == CipherAuto {
		return CipherAES256GCM
	}
	return n
}

// ResolveAutoClientFallback resolves "auto" to "aes-128-gcm" when a negotiation-capable
// client connects to a legacy (<= v1.5.2) server that does not send a cipher token.
func ResolveAutoClientFallback(name string) string {
	n := NormalizeCipher(name)
	if n == CipherAuto {
		return CipherAES128GCM
	}
	return n
}

var (
	ErrCounterExhausted = errors.New("aead tx counter exhausted")
	ErrReplay           = errors.New("replayed or stale packet counter")
	ErrInvalidDataFrame = errors.New("invalid encrypted data frame")
	ErrDstTooSmall      = errors.New("destination buffer too small")
)

type SessionCipher struct {
	cipherName string
	tlsMode    bool

	txMu      sync.Mutex
	txAEAD    cipher.AEAD
	txHP      cipher.Block // AES-256 block for QUIC-style counter header protection in TLS mode
	txIV      [12]byte
	txNonce   [12]byte
	txAAD     [13]byte
	txMask    [16]byte
	txCounter uint64
	txVirtRem int // remaining bytes in active virtual multi-segment TLS record

	rxMu     sync.Mutex
	rxAEAD   cipher.AEAD
	rxHP     cipher.Block
	rxIV     [12]byte
	rxNonce  [12]byte
	rxAAD    [13]byte
	rxMask   [16]byte
	rxWindow ReplayWindow
}

func makeAEAD(cipherName string, key [32]byte) (cipher.AEAD, error) {
	switch cipherName {
	case CipherAES128GCM:
		blk, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case CipherAES256GCM:
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case CipherChaCha20Poly1305:
		return chacha20poly1305.New(key[:])
	default:
		return nil, fmt.Errorf("unsupported cipher %q", cipherName)
	}
}

func NewSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, rxKey [32]byte, rxIV [12]byte) (*SessionCipher, error) {
	cipherName = NormalizeCipher(cipherName)
	txAEAD, err := makeAEAD(cipherName, txKey)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := makeAEAD(cipherName, rxKey)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{
		cipherName: cipherName,
		txAEAD:     txAEAD,
		txIV:       txIV,
		rxAEAD:     rxAEAD,
		rxIV:       rxIV,
	}, nil
}

// Name returns the active AEAD cipher name (e.g. "aes-128-gcm").
func (s *SessionCipher) Name() string { return s.cipherName }

// NewTLSSessionCipher creates a SessionCipher that wraps every packet in a standard
// TLS 1.3 Application Data record (0x17 0x03 0x03 <len>) and masks the 8-byte counter
// using AES-256 header protection keyed by per-direction HP keys over the 16-byte AEAD tag.
func NewTLSSessionCipher(cipherName string, txKey [32]byte, txIV [12]byte, txHPKey [32]byte, rxKey [32]byte, rxIV [12]byte, rxHPKey [32]byte) (*SessionCipher, error) {
	sc, err := NewSessionCipher(cipherName, txKey, txIV, rxKey, rxIV)
	if err != nil {
		return nil, err
	}
	hpKeyLen := 32
	if cipherName == "aes-128-gcm" {
		hpKeyLen = 16
	}
	txHP, err := aes.NewCipher(txHPKey[:hpKeyLen])
	if err != nil {
		return nil, err
	}
	rxHP, err := aes.NewCipher(rxHPKey[:hpKeyLen])
	if err != nil {
		return nil, err
	}
	sc.tlsMode = true
	sc.txHP = txHP
	sc.rxHP = rxHP
	return sc, nil
}

func (s *SessionCipher) IsTLSMode() bool { return s.tlsMode }

func (s *SessionCipher) MaxPlaintextLen() int {
	if s.tlsMode {
		return packet.MaxTLSPlaintextLen
	}
	return packet.MaxPlaintextLen
}

func fillNonce(dst *[12]byte, iv *[12]byte, counter uint64) {
	*dst = *iv
	dst[4] ^= byte(counter >> 56)
	dst[5] ^= byte(counter >> 48)
	dst[6] ^= byte(counter >> 40)
	dst[7] ^= byte(counter >> 32)
	dst[8] ^= byte(counter >> 24)
	dst[9] ^= byte(counter >> 16)
	dst[10] ^= byte(counter >> 8)
	dst[11] ^= byte(counter)
}

// SealInto encrypts plaintext directly into dst with zero heap allocations.
// Native mode: [0x03][8B Counter][Ciphertext][16B Tag]
// TLS mode:    [0x17 0x03 0x03 2B-Len][8B HP-Masked Counter][Ciphertext][16B Tag]
func (s *SessionCipher) SealInto(dst []byte, plaintext []byte) (int, error) {
	if s.tlsMode {
		return s.sealTLSInto(dst, plaintext)
	}
	needed := packet.AEADHeaderLen + len(plaintext) + packet.AEADTagLen
	if len(dst) < needed {
		return 0, ErrDstTooSmall
	}

	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	s.txCounter++
	counter := s.txCounter
	dst[0] = FrameData
	binary.BigEndian.PutUint64(dst[1:9], counter)
	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[9:9], s.txNonce[:], plaintext, dst[:9])
	s.txMu.Unlock()
	return needed, nil
}

func (s *SessionCipher) sealTLSInto(dst []byte, plaintext []byte) (int, error) {
	segLen := 8 + len(plaintext) + packet.AEADTagLen

	s.txMu.Lock()
	if s.txCounter == math.MaxUint64 {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	s.txCounter++
	counter := s.txCounter

	// Continuation segment of an active virtual multi-segment TLS record:
	// omits the 5B TLS record header so bulk flows look like realistic 5-10 KB TLS records
	// spanning multiple TCP segments (not 100% 17 03 03 per packet), while remaining
	// independently decryptable per packet with zero HoL blocking under packet loss.
	if s.txVirtRem > 0 && segLen <= s.txVirtRem {
		if len(dst) < segLen {
			s.txCounter--
			s.txMu.Unlock()
			return 0, ErrDstTooSmall
		}
		s.txVirtRem -= segLen
		s.txAAD[0] = 0
		s.txAAD[1] = 0
		s.txAAD[2] = 0
		binary.BigEndian.PutUint16(s.txAAD[3:5], uint16(segLen))
		binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

		fillNonce(&s.txNonce, &s.txIV, counter)
		s.txAEAD.Seal(dst[8:8], s.txNonce[:], plaintext, s.txAAD[:])

		s.txHP.Encrypt(s.txMask[:], dst[segLen-packet.AEADTagLen:segLen])
		for i := 0; i < 8; i++ {
			dst[i] = s.txAAD[5+i] ^ s.txMask[i]
		}
		s.txMu.Unlock()
		return segLen, nil
	}

	needed := packet.TLSRecordHeaderLen + segLen
	if len(dst) < needed || segLen > 0xFFFF {
		s.txCounter--
		s.txMu.Unlock()
		return 0, ErrDstTooSmall
	}

	// Start a fresh TLS 1.3 Application Data record. For large full-MTU bursts, declare a
	// realistic 4..7-segment virtual record length (5..10 KB) so subsequent packets omit 17 03 03.
	s.txVirtRem = 0
	declaredLen := segLen
	if len(plaintext) >= 1000 {
		segs := int(((counter * 2654435761) >> 28) & 3) // 0..3 -> 4..7 segments
		cand := segLen * (4 + segs)
		if cand <= 16000 {
			declaredLen = cand
			s.txVirtRem = declaredLen - segLen
		}
	}

	// Write 5-byte TLS 1.3 Application Data record header.
	dst[0] = TLSRecordAppData
	dst[1] = 0x03
	dst[2] = 0x03
	binary.BigEndian.PutUint16(dst[3:5], uint16(declaredLen))

	// AAD = 5B TLS record header || 8B unmasked counter.
	copy(s.txAAD[0:5], dst[0:5])
	binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

	fillNonce(&s.txNonce, &s.txIV, counter)
	s.txAEAD.Seal(dst[13:13], s.txNonce[:], plaintext, s.txAAD[:])

	// QUIC-style header protection: derive 8B counter mask from AES-256(hpKey, AEADTag).
	s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
	for i := 0; i < 8; i++ {
		dst[5+i] = s.txAAD[5+i] ^ s.txMask[i]
	}
	s.txMu.Unlock()
	return needed, nil
}

// SealBatchInto encrypts len(plaintexts) payloads into dsts[i] under a single txMu lock,
// writing each resulting wire length into outLens[i].
func (s *SessionCipher) SealBatchInto(dsts [][]byte, plaintexts [][]byte, outLens []int) (int, error) {
	k := len(plaintexts)
	if k == 0 {
		return 0, nil
	}
	s.txMu.Lock()
	if s.txCounter > math.MaxUint64-uint64(k) {
		s.txMu.Unlock()
		return 0, ErrCounterExhausted
	}
	if !s.tlsMode {
		for i := 0; i < k; i++ {
			pt := plaintexts[i]
			dst := dsts[i]
			needed := packet.AEADHeaderLen + len(pt) + packet.AEADTagLen
			if len(dst) < needed {
				s.txMu.Unlock()
				return i, ErrDstTooSmall
			}
			s.txCounter++
			counter := s.txCounter
			dst[0] = FrameData
			binary.BigEndian.PutUint64(dst[1:9], counter)
			fillNonce(&s.txNonce, &s.txIV, counter)
			s.txAEAD.Seal(dst[9:9], s.txNonce[:], pt, dst[:9])
			outLens[i] = needed
		}
		s.txMu.Unlock()
		return k, nil
	}

	for i := 0; i < k; i++ {
		pt := plaintexts[i]
		dst := dsts[i]
		segLen := 8 + len(pt) + packet.AEADTagLen
		s.txCounter++
		counter := s.txCounter

		if s.txVirtRem > 0 && segLen <= s.txVirtRem {
			if len(dst) < segLen {
				s.txCounter--
				s.txMu.Unlock()
				return i, ErrDstTooSmall
			}
			s.txVirtRem -= segLen
			s.txAAD[0] = 0
			s.txAAD[1] = 0
			s.txAAD[2] = 0
			binary.BigEndian.PutUint16(s.txAAD[3:5], uint16(segLen))
			binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

			fillNonce(&s.txNonce, &s.txIV, counter)
			s.txAEAD.Seal(dst[8:8], s.txNonce[:], pt, s.txAAD[:])

			s.txHP.Encrypt(s.txMask[:], dst[segLen-packet.AEADTagLen:segLen])
			for j := 0; j < 8; j++ {
				dst[j] = s.txAAD[5+j] ^ s.txMask[j]
			}
			outLens[i] = segLen
			continue
		}

		needed := packet.TLSRecordHeaderLen + segLen
		if len(dst) < needed || segLen > 0xFFFF {
			s.txCounter--
			s.txMu.Unlock()
			return i, ErrDstTooSmall
		}

		s.txVirtRem = 0
		declaredLen := segLen
		if len(pt) >= 1000 {
			segs := int(((counter * 2654435761) >> 28) & 3)
			cand := segLen * (4 + segs)
			if cand <= 16000 {
				declaredLen = cand
				s.txVirtRem = declaredLen - segLen
			}
		}

		dst[0] = TLSRecordAppData
		dst[1] = 0x03
		dst[2] = 0x03
		binary.BigEndian.PutUint16(dst[3:5], uint16(declaredLen))

		copy(s.txAAD[0:5], dst[0:5])
		binary.BigEndian.PutUint64(s.txAAD[5:13], counter)

		fillNonce(&s.txNonce, &s.txIV, counter)
		s.txAEAD.Seal(dst[13:13], s.txNonce[:], pt, s.txAAD[:])

		s.txHP.Encrypt(s.txMask[:], dst[needed-packet.AEADTagLen:needed])
		for j := 0; j < 8; j++ {
			dst[5+j] = s.txAAD[5+j] ^ s.txMask[j]
		}
		outLens[i] = needed
	}
	s.txMu.Unlock()
	return k, nil
}

// OpenInto checks anti-replay, verifies AEAD, decrypts directly into dst, and
// commits the counter to the replay window only on authentication success.
func (s *SessionCipher) OpenInto(dst []byte, framePayload []byte) ([]byte, error) {
	if s.tlsMode {
		return s.openTLSInto(dst, framePayload)
	}
	if len(framePayload) < packet.AEADHeaderLen+packet.AEADTagLen || framePayload[0] != FrameData {
		return nil, ErrInvalidDataFrame
	}
	plainLen := len(framePayload) - packet.AEADHeaderLen - packet.AEADTagLen
	if cap(dst) < plainLen {
		return nil, ErrDstTooSmall
	}

	counter := binary.BigEndian.Uint64(framePayload[1:9])
	s.rxMu.Lock()
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[9:], framePayload[:9])
	if err != nil {
		s.rxMu.Unlock()
		return nil, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	return plain, nil
}

func (s *SessionCipher) openTLSInto(dst []byte, framePayload []byte) ([]byte, error) {
	const minContLen = 8 + packet.AEADTagLen                      // 24B
	const minHdrLen = packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minContLen {
		return nil, ErrInvalidDataFrame
	}

	s.rxMu.Lock()
	// Derive 8B counter mask once from the trailing 16B AEAD tag (shared layout for both formats).
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])

	// Fast path 1: Packet carries a 5-byte TLS 1.3 Application Data header (standalone or 1st virtual segment).
	if len(framePayload) >= minHdrLen &&
		framePayload[0] == TLSRecordAppData && framePayload[1] == 0x03 && framePayload[2] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(framePayload[3:5]))
		if recLen >= len(framePayload)-packet.TLSRecordHeaderLen && recLen <= 16384 {
			plainLen := len(framePayload) - minHdrLen
			if cap(dst) < plainLen {
				s.rxMu.Unlock()
				return nil, ErrDstTooSmall
			}
			copy(s.rxAAD[0:5], framePayload[0:5])
			for i := 0; i < 8; i++ {
				s.rxAAD[5+i] = framePayload[5+i] ^ s.rxMask[i]
			}
			counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
			if s.rxWindow.Check(counter) {
				fillNonce(&s.rxNonce, &s.rxIV, counter)
				if plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[13:], s.rxAAD[:]); err == nil {
					s.rxWindow.Accept(counter)
					s.rxMu.Unlock()
					return plain, nil
				}
			} else if recLen == len(framePayload)-packet.TLSRecordHeaderLen {
				// Exact standalone record with replayed counter.
				s.rxMu.Unlock()
				return nil, ErrReplay
			}
		}
	}

	// Fast path 2: Continuation segment of a virtual multi-segment TLS record (no 5B prefix).
	plainLen := len(framePayload) - minContLen
	if cap(dst) < plainLen {
		s.rxMu.Unlock()
		return nil, ErrDstTooSmall
	}
	s.rxAAD[0] = 0
	s.rxAAD[1] = 0
	s.rxAAD[2] = 0
	binary.BigEndian.PutUint16(s.rxAAD[3:5], uint16(len(framePayload)))
	for i := 0; i < 8; i++ {
		s.rxAAD[5+i] = framePayload[i] ^ s.rxMask[i]
	}
	counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return nil, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(dst[:0], s.rxNonce[:], framePayload[8:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return nil, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	return plain, nil
}

// OpenInPlace verifies anti-replay and AEAD, decrypting ciphertext in-place inside
// framePayload and returning the plaintext slice offset and length within framePayload.
// Callers retain ownership of framePayload's backing buffer with zero extra pool allocation.
func (s *SessionCipher) OpenInPlace(framePayload []byte) (int, int, error) {
	if s.tlsMode {
		return s.openTLSInPlace(framePayload)
	}
	if len(framePayload) < packet.AEADHeaderLen+packet.AEADTagLen || framePayload[0] != FrameData {
		return 0, 0, ErrInvalidDataFrame
	}
	counter := binary.BigEndian.Uint64(framePayload[1:9])
	s.rxMu.Lock()
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return 0, 0, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(framePayload[9:9], s.rxNonce[:], framePayload[9:], framePayload[:9])
	if err != nil {
		s.rxMu.Unlock()
		return 0, 0, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	return 9, len(plain), nil
}

func (s *SessionCipher) openTLSInPlace(framePayload []byte) (int, int, error) {
	const minContLen = 8 + packet.AEADTagLen                      // 24B
	const minHdrLen = packet.TLSDataHeaderLen + packet.AEADTagLen // 29B
	if len(framePayload) < minContLen {
		return 0, 0, ErrInvalidDataFrame
	}

	s.rxMu.Lock()
	s.rxHP.Encrypt(s.rxMask[:], framePayload[len(framePayload)-packet.AEADTagLen:])

	// Fast path 1: 5B TLS 1.3 Application Data header + 8B masked counter.
	// Only invoke in-place Open after rxWindow.Check(counter) passes so a random
	// continuation segment whose first 3 bytes happen to be 17 03 03 leaves framePayload intact.
	if len(framePayload) >= minHdrLen &&
		framePayload[0] == TLSRecordAppData && framePayload[1] == 0x03 && framePayload[2] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(framePayload[3:5]))
		if recLen >= len(framePayload)-packet.TLSRecordHeaderLen && recLen <= 16384 {
			copy(s.rxAAD[0:5], framePayload[0:5])
			for i := 0; i < 8; i++ {
				s.rxAAD[5+i] = framePayload[5+i] ^ s.rxMask[i]
			}
			counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
			if s.rxWindow.Check(counter) {
				fillNonce(&s.rxNonce, &s.rxIV, counter)
				if plain, err := s.rxAEAD.Open(framePayload[13:13], s.rxNonce[:], framePayload[13:], s.rxAAD[:]); err == nil {
					s.rxWindow.Accept(counter)
					s.rxMu.Unlock()
					return 13, len(plain), nil
				}
				s.rxMu.Unlock()
				return 0, 0, ErrInvalidDataFrame
			} else if recLen == len(framePayload)-packet.TLSRecordHeaderLen {
				s.rxMu.Unlock()
				return 0, 0, ErrReplay
			}
		}
	}

	// Fast path 2: Continuation segment of a virtual multi-segment TLS record (no 5B prefix).
	s.rxAAD[0] = 0
	s.rxAAD[1] = 0
	s.rxAAD[2] = 0
	binary.BigEndian.PutUint16(s.rxAAD[3:5], uint16(len(framePayload)))
	for i := 0; i < 8; i++ {
		s.rxAAD[5+i] = framePayload[i] ^ s.rxMask[i]
	}
	counter := binary.BigEndian.Uint64(s.rxAAD[5:13])
	if !s.rxWindow.Check(counter) {
		s.rxMu.Unlock()
		return 0, 0, ErrReplay
	}
	fillNonce(&s.rxNonce, &s.rxIV, counter)
	plain, err := s.rxAEAD.Open(framePayload[8:8], s.rxNonce[:], framePayload[8:], s.rxAAD[:])
	if err != nil {
		s.rxMu.Unlock()
		return 0, 0, err
	}
	s.rxWindow.Accept(counter)
	s.rxMu.Unlock()
	return 8, len(plain), nil
}
