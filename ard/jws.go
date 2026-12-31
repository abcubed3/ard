package ard

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

type jwsHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// SignES256JWS signs payload using ES256 (ECDSA P-256 + SHA-256) and returns
// a compact RFC 7515 JWS string with a 64-byte raw (R || S) signature.
func SignES256JWS(signer crypto.Signer, typ, kid string, payload []byte) (string, error) {
	if signer == nil {
		return "", errors.New("ard: signer is required")
	}
	hdr := jwsHeader{
		Alg: "ES256",
		Typ: strings.TrimSpace(typ),
		Kid: strings.TrimSpace(kid),
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return "", fmt.Errorf("ard: marshaling JWS header: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))

	asn1Sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("ard: signing ES256 JWS: %w", err)
	}
	var parsed struct {
		R, S *big.Int
	}
	if _, err := asn1.Unmarshal(asn1Sig, &parsed); err != nil {
		return "", fmt.Errorf("ard: decoding ASN.1 ECDSA signature: %w", err)
	}
	var rawSig [64]byte
	parsed.R.FillBytes(rawSig[:32])
	parsed.S.FillBytes(rawSig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(rawSig[:]), nil
}

// VerifyES256JWS verifies a compact RFC 7515 ES256 JWS string against pub,
// checking alg == "ES256" and optional expectedTyp.
func VerifyES256JWS(pub crypto.PublicKey, jws string, expectedTyp string) (payload []byte, kid string, err error) {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub == nil || ecPub.Curve != elliptic.P256() {
		return nil, "", errors.New("ard: ES256 verification requires a P-256 *ecdsa.PublicKey")
	}
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return nil, "", errors.New("ard: malformed compact JWS (expected 3 segments)")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", fmt.Errorf("ard: decoding JWS header: %w", err)
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, "", fmt.Errorf("ard: parsing JWS header: %w", err)
	}
	if hdr.Alg != "ES256" {
		return nil, "", fmt.Errorf("ard: unsupported JWS alg %q (expected ES256)", hdr.Alg)
	}
	if expectedTyp != "" && hdr.Typ != expectedTyp {
		return nil, "", fmt.Errorf("ard: unexpected JWS typ %q (expected %q)", hdr.Typ, expectedTyp)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != 64 {
		return nil, "", errors.New("ard: invalid ES256 signature length (expected 64 bytes)")
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(ecPub, digest[:], r, s) {
		return nil, "", errors.New("ard: ES256 JWS signature verification failed")
	}
	payload, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", fmt.Errorf("ard: decoding JWS payload: %w", err)
	}
	return payload, strings.TrimSpace(hdr.Kid), nil
}

// ECPublicKeyFromJWK parses a P-256 EC JWK map into an *ecdsa.PublicKey.
func ECPublicKeyFromJWK(jwk map[string]any) (*ecdsa.PublicKey, error) {
	kty, _ := jwk["kty"].(string)
	crv, _ := jwk["crv"].(string)
	xStr, _ := jwk["x"].(string)
	yStr, _ := jwk["y"].(string)
	if kty != "EC" || crv != "P-256" || xStr == "" || yStr == "" {
		return nil, fmt.Errorf("ard: unsupported JWK (expected EC P-256, got kty=%q crv=%q)", kty, crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil {
		return nil, fmt.Errorf("ard: decoding JWK x: %w", err)
	}
	yb, err := base64.RawURLEncoding.DecodeString(yStr)
	if err != nil {
		return nil, fmt.Errorf("ard: decoding JWK y: %w", err)
	}
	if len(xb) > 32 || len(yb) > 32 {
		return nil, errors.New("ard: JWK coordinate exceeds 32 bytes for P-256")
	}
	var uncompressed [65]byte
	uncompressed[0] = 0x04
	copy(uncompressed[1+32-len(xb):33], xb)
	copy(uncompressed[33+32-len(yb):65], yb)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
	if err != nil {
		return nil, fmt.Errorf("ard: invalid P-256 JWK public key: %w", err)
	}
	return pub, nil
}

// JWKFromECPublicKey converts a P-256 *ecdsa.PublicKey to a public JWK map.
func JWKFromECPublicKey(pub *ecdsa.PublicKey, kid string) map[string]any {
	raw, err := pub.Bytes()
	if err != nil || len(raw) != 65 {
		return nil
	}
	out := map[string]any{
		"kty": "EC",
		"crv": "P-256",
		"use": "sig",
		"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
	}
	if k := strings.TrimSpace(kid); k != "" {
		out["kid"] = k
	}
	return out
}
