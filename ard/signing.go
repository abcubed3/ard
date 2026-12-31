package ard

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SignTrustManifest computes an ES256 JWS detached signature over the RFC 8785
// canonical representation of tm (excluding signature) and populates tm.Signature
// with signature.signer strictly equal to tm.Contributor (§4.5.1).
func SignTrustManifest(signer crypto.Signer, verificationMethodID string, tm *TrustManifest, now time.Time, ttl time.Duration) error {
	if signer == nil {
		return errors.New("ard: signer is required")
	}
	if tm == nil {
		return errors.New("ard: trust manifest is required")
	}
	if strings.TrimSpace(tm.Contributor) == "" {
		return errors.New("ard: trust manifest contributor is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	unsigned := *tm
	unsigned.Signature = nil
	payload, err := MarshalCanonical(unsigned)
	if err != nil {
		return fmt.Errorf("ard: canonicalizing unsigned trust manifest: %w", err)
	}

	jws, err := SignES256JWS(signer, TrustManifestJWSTyp, verificationMethodID, payload)
	if err != nil {
		return fmt.Errorf("ard: signing trust manifest: %w", err)
	}

	tm.Signature = &TrustSignature{
		Signer:    tm.Contributor,
		Profile:   SignatureProfileES256JCS,
		IssuedAt:  now.UTC().Format(time.RFC3339),
		ExpiresAt: now.UTC().Add(ttl).Format(time.RFC3339),
		JWS:       jws,
	}
	return nil
}

// VerifyTrustManifest validates tm.Signature against pub, enforces exact
// case-sensitive equality between signature.signer and contributor (§4.5.1),
// checks expiry, and verifies the JWS payload matches the RFC 8785 canonical
// form of the unsigned TrustManifest.
func VerifyTrustManifest(tm TrustManifest, pub crypto.PublicKey, now time.Time) error {
	if pub == nil {
		return errors.New("ard: public key is required")
	}
	if tm.Signature == nil {
		return errors.New("ard: trust manifest signature is missing")
	}
	if tm.Signature.Signer != tm.Contributor {
		return fmt.Errorf("ard: signature.signer %q does not equal contributor %q", tm.Signature.Signer, tm.Contributor)
	}
	if strings.TrimSpace(tm.Signature.JWS) == "" {
		return errors.New("ard: trust manifest JWS is empty")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expRaw := strings.TrimSpace(tm.Signature.ExpiresAt); expRaw != "" {
		exp, err := time.Parse(time.RFC3339, expRaw)
		if err != nil {
			return fmt.Errorf("ard: invalid signature expiresAt %q: %w", expRaw, err)
		}
		if now.UTC().After(exp) {
			return fmt.Errorf("ard: trust manifest signature expired at %s", expRaw)
		}
	}

	payload, _, err := VerifyES256JWS(pub, tm.Signature.JWS, TrustManifestJWSTyp)
	if err != nil {
		return fmt.Errorf("ard: verifying trust manifest JWS: %w", err)
	}

	unsigned := tm
	unsigned.Signature = nil
	expected, err := MarshalCanonical(unsigned)
	if err != nil {
		return fmt.Errorf("ard: canonicalizing unsigned trust manifest: %w", err)
	}
	if !bytes.Equal(payload, expected) {
		return errors.New("ard: trust manifest content does not match signed canonical payload")
	}
	return nil
}

// BuildDIDDocument builds a W3C DID Core v1.0 document for did with
// JsonWebKey2020 verification methods.
func BuildDIDDocument(did string, keys []DIDKeyInput) DIDDocument {
	methods := make([]DIDVerificationMethod, 0, len(keys))
	refs := make([]string, 0, len(keys))
	for _, k := range keys {
		kid := strings.TrimSpace(k.KeyID)
		if kid == "" || len(k.PublicKeyJWK) == 0 {
			continue
		}
		vmID := did + "#" + kid
		if strings.HasPrefix(kid, did+"#") {
			vmID = kid
		}
		methods = append(methods, DIDVerificationMethod{
			ID:           vmID,
			Type:         "JsonWebKey2020",
			Controller:   did,
			PublicKeyJWK: k.PublicKeyJWK,
		})
		refs = append(refs, vmID)
	}
	return DIDDocument{
		Context: []string{
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/suites/jws-2020/v1",
		},
		ID:                 did,
		VerificationMethod: methods,
		Authentication:     refs,
		AssertionMethod:    refs,
	}
}
