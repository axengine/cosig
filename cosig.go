// Package cosi implements CoSi (Cosi) — a collective signing scheme over Ed25519.
//
// Multiple signers each produce a partial signature; an aggregator combines
// them into a single compact signature that verifies against the sum of the
// signers' public keys.
//
// Signing equation:  s_i = r_i + k·a_i   (mod l)
// Verification:      S·G = R + k·A
// where k = H(R ‖ A ‖ msg) interpreted as a scalar (Fiat-Shamir).
package cosi

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/group/edwards25519"
)

var curve = edwards25519.NewBlakeSHA256Ed25519()

// H computes SHA-512 of m.
func H(m []byte) []byte {
	h := sha512.New()
	h.Write(m)
	return h.Sum(nil)
}

// Hint hashes m with SHA-512 then interprets the digest as a little-endian
// scalar in the Ed25519 prime-order subgroup.
func Hint(m []byte) kyber.Scalar {
	h := H(m)
	return setScalarFromLittleEndian(h)
}

// setScalarFromLittleEndian converts a little-endian byte string to a
// kyber.Scalar, matching the semantics of Python's int.from_bytes(s, "little").
func setScalarFromLittleEndian(b []byte) kyber.Scalar {
	res := curve.Scalar().Zero()
	base := curve.Scalar().One()
	two256 := curve.Scalar().SetInt64(256)

	for i := 0; i < len(b); i++ {
		term := curve.Scalar().SetInt64(int64(b[i]))
		term.Mul(term, base)
		res.Add(res, term)
		base.Mul(base, two256)
	}
	return res
}

// ScalarFromBytes is an alias for setScalarFromLittleEndian exposed to callers.
func ScalarFromBytes(b []byte) kyber.Scalar {
	return setScalarFromLittleEndian(b)
}

// decodeCoord applies Ed25519 standard clamping to the first 32 bytes of h
// (clear low 3 bits, clear high bit, set high bit 254) and returns the
// resulting scalar.
func decodeCoord(h []byte) kyber.Scalar {
	b := make([]byte, 32)
	copy(b, h[:32])
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64

	return setScalarFromLittleEndian(b)
}

// PubkeyFromPrivkey derives the Ed25519 public key (32 bytes) from a raw
// private key.
func PubkeyFromPrivkey(privkey []byte) []byte {
	h := H(privkey)
	a := decodeCoord(h)
	A := curve.Point().Mul(a, nil)
	buf, _ := A.MarshalBinary()
	return buf
}

// GetNonce generates a deterministic nonce scalar r and its corresponding
// commitment point R = r·G for use in one signing round.
//
// The nonce is derived as H(privkey[32:] ‖ message ‖ ctr) where ctr allows
// multiple distinct nonces for the same (privkey, message) pair.
func GetNonce(privkey []byte, message []byte, ctr uint32) (kyber.Scalar, []byte) {
	h := H(privkey)
	input := append([]byte{}, h[32:]...)
	input = append(input, message...)
	ctrBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(ctrBuf, ctr)
	input = append(input, ctrBuf...)

	r := Hint(input)
	R := curve.Point().Mul(r, nil)
	RBuf, _ := R.MarshalBinary()
	return r, RBuf
}

// CombineKeys sums a list of public key points and returns the compressed
// (32-byte) result.
func CombineKeys(pks [][]byte) []byte {
	combined := curve.Point().Null()
	for _, pk := range pks {
		p := curve.Point()
		p.UnmarshalBinary(pk)
		combined.Add(combined, p)
	}
	buf, _ := combined.MarshalBinary()
	return buf
}

// CombineSig merges partial signatures from multiple signers by summing
// their S scalars and prepending the shared global R commitment.
func CombineSig(globalR []byte, sigs [][]byte) []byte {
	sSum := curve.Scalar().Zero()
	for _, sig := range sigs {
		// Each partial sig is the raw S scalar (32 bytes, little-endian).
		s := setScalarFromLittleEndian(sig)
		sSum.Add(sSum, s)
	}

	res := append([]byte{}, globalR...)
	sBuf, _ := sSum.MarshalBinary()
	return append(res, sBuf...)
}

// SignWithPrivkey produces one signer's partial signature S for a CoSi
// collective signing round.
//
// Arguments:
//   - message: the message being signed
//   - privkey: this signer's raw private key (32 bytes)
//   - globalPubkey: combined public key of all participating signers
//   - nonce: this signer's secret nonce scalar r (from GetNonce)
//   - globalCommit: combined commitment point R of all participants
//
// The partial signature is a 32-byte scalar s = r + k·a, where
// k = H(R ‖ A ‖ msg) is the Fiat-Shamir challenge.
func SignWithPrivkey(message []byte, privkey []byte, globalPubkey []byte, nonce kyber.Scalar, globalCommit []byte) []byte {
	h := H(privkey)
	a := decodeCoord(h)

	input := append([]byte{}, globalCommit...)
	input = append(input, globalPubkey...)
	input = append(input, message...)
	k := Hint(input)

	s := curve.Scalar().Mul(k, a)
	s.Add(s, nonce)

	buf, _ := s.MarshalBinary()
	return buf
}

// VerifyCombined checks a 64-byte collective signature (R ‖ S) against the
// combined public key and message using the Ed25519 verification equation
// S·G = R + k·A, where k = H(R ‖ A ‖ msg).
func VerifyCombined(signature []byte, message []byte, pubkey []byte) error {
	if len(signature) != 64 {
		return errors.New("invalid signature length")
	}

	RBuf := signature[:32]
	SBuf := signature[32:]

	R := curve.Point()
	if err := R.UnmarshalBinary(RBuf); err != nil {
		return err
	}

	A := curve.Point()
	if err := A.UnmarshalBinary(pubkey); err != nil {
		return err
	}

	S := setScalarFromLittleEndian(SBuf)

	input := append([]byte{}, RBuf...)
	input = append(input, pubkey...)
	input = append(input, message...)
	k := Hint(input)

	SG := curve.Point().Mul(S, nil)
	kA := curve.Point().Mul(k, A)

	if !SG.Equal(curve.Point().Add(R, kA)) {
		return errors.New("signature mismatch")
	}
	return nil
}

