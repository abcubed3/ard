// Tests P-256 JWK conversion, RFC 7515 ES256 JWS sign/verify, trust manifest signing, and DID document building.

package ard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestJWKRoundTripAndErrors(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	jwkWithKid := JWKFromECPublicKey(&priv.PublicKey, "k1")
	if jwkWithKid["kid"] != "k1" {
		t.Fatalf("expected kid k1, got %v", jwkWithKid["kid"])
	}
	jwkNoKid := JWKFromECPublicKey(&priv.PublicKey, "   ")
	if _, ok := jwkNoKid["kid"]; ok {
		t.Fatalf("expected empty kid to be omitted")
	}

	pub, err := ECPublicKeyFromJWK(jwkWithKid)
	if err != nil {
		t.Fatalf("ECPublicKeyFromJWK: %v", err)
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Fatalf("round-tripped public key mismatch")
	}

	badJWKs := []map[string]any{
		{"kty": "RSA", "crv": "P-256", "x": "AA", "y": "AA"},
		{"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"},
		{"kty": "EC", "crv": "P-256", "x": "", "y": "AA"},
		{"kty": "EC", "crv": "P-256", "x": "!!!", "y": "AA"},
		{"kty": "EC", "crv": "P-256", "x": jwkWithKid["x"], "y": "!!!"},
		{"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 33)), "y": jwkWithKid["y"]},
		{"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString([]byte{1}), "y": base64.RawURLEncoding.EncodeToString([]byte{1})},
	}
	for i, bad := range badJWKs {
		if _, err := ECPublicKeyFromJWK(bad); err == nil {
			t.Errorf("case %d: expected error for invalid JWK %v", i, bad)
		}
	}
}

func TestES256JWSAndTrustManifestEdgeCases(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey P384: %v", err)
	}

	if _, err := SignES256JWS(nil, "typ", "kid", []byte("hi")); err == nil {
		t.Fatalf("expected nil signer error")
	}

	jws, err := SignES256JWS(priv, TrustManifestJWSTyp, "did:web:a.example#k1", []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("SignES256JWS: %v", err)
	}
	payload, kid, err := VerifyES256JWS(&priv.PublicKey, jws, TrustManifestJWSTyp)
	if err != nil || string(payload) != `{"ok":true}` || kid != "did:web:a.example#k1" {
		t.Fatalf("VerifyES256JWS = (%q, %q, %v)", string(payload), kid, err)
	}

	parts := strings.Split(jws, ".")
	wrongAlgHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	badJSONHdr := base64.RawURLEncoding.EncodeToString([]byte(`{`))

	for _, tc := range []struct {
		name string
		pub  any
		jws  string
		typ  string
	}{
		{"wrong key type", "not-a-key", jws, TrustManifestJWSTyp},
		{"p384 key", &p384.PublicKey, jws, TrustManifestJWSTyp},
		{"malformed segments", &priv.PublicKey, "a.b", TrustManifestJWSTyp},
		{"bad header base64", &priv.PublicKey, "!!!.b.c", TrustManifestJWSTyp},
		{"bad header json", &priv.PublicKey, badJSONHdr + ".b.c", TrustManifestJWSTyp},
		{"wrong alg", &priv.PublicKey, wrongAlgHdr + "." + parts[1] + "." + parts[2], TrustManifestJWSTyp},
		{"wrong typ", &priv.PublicKey, jws, "other+jws"},
		{"bad sig length", &priv.PublicKey, parts[0] + "." + parts[1] + ".AA", TrustManifestJWSTyp},
		{"tampered payload", &priv.PublicKey, parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "." + parts[2], TrustManifestJWSTyp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := VerifyES256JWS(tc.pub, tc.jws, tc.typ); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// SignTrustManifest error cases and default now/ttl.
	if err := SignTrustManifest(nil, "k1", &TrustManifest{Contributor: "did:web:a.example"}, time.Time{}, 0); err == nil {
		t.Fatalf("expected nil signer error")
	}
	if err := SignTrustManifest(priv, "k1", nil, time.Time{}, 0); err == nil {
		t.Fatalf("expected nil manifest error")
	}
	if err := SignTrustManifest(priv, "k1", &TrustManifest{}, time.Time{}, 0); err == nil {
		t.Fatalf("expected empty contributor error")
	}

	tm := TrustManifest{Contributor: "did:web:a.example"}
	if err := SignTrustManifest(priv, "did:web:a.example#k1", &tm, time.Time{}, 0); err != nil {
		t.Fatalf("SignTrustManifest defaults: %v", err)
	}
	if err := VerifyTrustManifest(tm, nil, time.Time{}); err == nil {
		t.Fatalf("expected nil pubkey error")
	}
	if err := VerifyTrustManifest(TrustManifest{Contributor: "did:web:a.example"}, &priv.PublicKey, time.Time{}); err == nil {
		t.Fatalf("expected missing signature error")
	}
	emptyJWS := tm
	sigEmpty := *tm.Signature
	sigEmpty.JWS = "   "
	emptyJWS.Signature = &sigEmpty
	if err := VerifyTrustManifest(emptyJWS, &priv.PublicKey, time.Time{}); err == nil {
		t.Fatalf("expected empty JWS error")
	}
	badExp := tm
	sigExp := *tm.Signature
	sigExp.ExpiresAt = "not-a-timestamp"
	badExp.Signature = &sigExp
	if err := VerifyTrustManifest(badExp, &priv.PublicKey, time.Time{}); err == nil {
		t.Fatalf("expected invalid expiresAt error")
	}

	// BuildDIDDocument: unprefixed kid, already-prefixed kid, blank/empty skipped.
	jwk := JWKFromECPublicKey(&priv.PublicKey, "k1")
	doc := BuildDIDDocument("did:web:a.example", []DIDKeyInput{
		{KeyID: "k1", PublicKeyJWK: jwk},
		{KeyID: "did:web:a.example#k2", PublicKeyJWK: jwk},
		{KeyID: "", PublicKeyJWK: jwk},
		{KeyID: "k3", PublicKeyJWK: nil},
	})
	if len(doc.VerificationMethod) != 2 {
		b, _ := json.Marshal(doc)
		t.Fatalf("got %d methods, want 2: %s", len(doc.VerificationMethod), string(b))
	}
	if doc.VerificationMethod[0].ID != "did:web:a.example#k1" || doc.VerificationMethod[1].ID != "did:web:a.example#k2" {
		t.Fatalf("unexpected method IDs: %+v", doc.VerificationMethod)
	}
}
