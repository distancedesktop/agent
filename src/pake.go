package main

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"filippo.io/edwards25519"
)

const (
	spakeSideClient = 'A'
	spakeSideAgent  = 'B'
)

// RFC 9382 edwards25519 SPAKE2 constant points, compressed.
var (
	spakeM = mustPoint("d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf")
	spakeN = mustPoint("d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab")
)

func mustPoint(hexstr string) *edwards25519.Point {
	b, err := hex.DecodeString(hexstr)
	if err != nil {
		panic(err)
	}
	p, err := new(edwards25519.Point).SetBytes(b)
	if err != nil {
		panic(err)
	}
	return p
}

// spake2 is one side of an RFC 9382 SPAKE2 exchange over edwards25519.
// The password-to-scalar map is domain-separated SHA-512 reduced modulo the
// edwards25519 group order; the shared spec does not define that map.
type spake2 struct {
	side byte
	w    *edwards25519.Scalar
	xy   *edwards25519.Scalar
	msg  []byte
}

func passwordScalar(password string) *edwards25519.Scalar {
	digest := sha512.Sum512([]byte("distance-pair-v1-password\x00" + password))
	s, err := new(edwards25519.Scalar).SetUniformBytes(digest[:])
	if err != nil {
		panic(err) // SHA-512 output is always the required length.
	}
	return s
}

// newSPAKE2 reads 64 bytes from randomness to produce the ephemeral scalar.
// Tests pass deterministic readers for interoperability vectors.
func newSPAKE2(password string, side byte, randomness io.Reader) (*spake2, []byte, error) {
	if side != spakeSideClient && side != spakeSideAgent {
		return nil, nil, fmt.Errorf("invalid SPAKE2 side %q", side)
	}
	var seed [64]byte
	if _, err := io.ReadFull(randomness, seed[:]); err != nil {
		return nil, nil, fmt.Errorf("SPAKE2 randomness: %w", err)
	}
	xy, err := new(edwards25519.Scalar).SetUniformBytes(seed[:])
	if err != nil {
		return nil, nil, err
	}
	s := &spake2{side: side, w: passwordScalar(password), xy: xy}

	base := new(edwards25519.Point).ScalarBaseMult(xy)
	blinding := spakeM
	if side == spakeSideAgent {
		blinding = spakeN
	}
	blind := new(edwards25519.Point).ScalarMult(s.w, blinding)
	out := new(edwards25519.Point).Add(base, blind)
	s.msg = out.Bytes()
	return s, append([]byte(nil), s.msg...), nil
}

// finish validates the peer message and returns the compressed shared group
// element K. K is only used as HKDF input after key confirmation binds it to
// the pairing transcript.
func (s *spake2) finish(peerMsg []byte) ([]byte, error) {
	if len(peerMsg) != 32 {
		return nil, errors.New("invalid SPAKE2 peer message length")
	}
	if string(peerMsg) == string(s.msg) {
		return nil, errors.New("reflected SPAKE2 message")
	}
	peer, err := new(edwards25519.Point).SetBytes(peerMsg)
	if err != nil {
		return nil, fmt.Errorf("invalid SPAKE2 peer point: %w", err)
	}
	unblinding := spakeN
	if s.side == spakeSideAgent {
		unblinding = spakeM
	}
	unblind := new(edwards25519.Point).ScalarMult(s.w, unblinding)
	core := new(edwards25519.Point).Subtract(peer, unblind)
	k := new(edwards25519.Point).ScalarMult(s.xy, core)
	// edwards25519 has cofactor 8. RFC 9382 multiplies by the cofactor to
	// confine the result to the prime-order quotient group.
	k = new(edwards25519.Point).MultByCofactor(k)
	if k.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return nil, errors.New("invalid identity SPAKE2 shared point")
	}
	return k.Bytes(), nil
}

func lengthPrefixed(dst []byte, b []byte) []byte {
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(b)))
	dst = append(dst, n[:]...)
	return append(dst, b...)
}

// pairingTranscript is the non-circular transcript used for confirmation. The
// shared spec's instruction to hash every finish field cannot be implemented
// literally because confirm_A and sealed are themselves derived from the
// transcript. This binds every immutable pairing field and both identities.
func pairingTranscript(pakeA []byte, clientName, sessionID string, pakeB []byte) [32]byte {
	var buf []byte
	buf = lengthPrefixed(buf, []byte("distance-client"))
	buf = lengthPrefixed(buf, []byte("distance-agent"))
	buf = lengthPrefixed(buf, pakeA)
	buf = lengthPrefixed(buf, []byte(clientName))
	buf = lengthPrefixed(buf, pakeB)
	buf = lengthPrefixed(buf, []byte(sessionID))
	return sha256.Sum256(buf)
}
