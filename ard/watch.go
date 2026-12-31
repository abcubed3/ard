package ard

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

// Watch event type constants emitted on tracked supplier updates (Milestone 24).
const (
	WatchEventAdded               = "entry_added"
	WatchEventRemoved             = "entry_removed"
	WatchEventCapabilitiesChanged = "capabilities_changed"
	WatchEventTrustChanged        = "trust_changed"
	WatchEventAttestationsChanged = "attestations_changed"
	WatchEventKeysChanged         = "keys_changed"
	WatchEventVersionChanged      = "version_changed"
	WatchEventMetadataChanged     = "metadata_changed"
)

// WatchEvent is the signed webhook payload delivered to procurement orchestrators
// when a tracked supplier entry changes.
type WatchEvent struct {
	EventID       string   `json:"eventId"`
	OrgID         string   `json:"orgId"`
	Identifier    string   `json:"identifier"`
	Version       string   `json:"version,omitempty"`
	EventTypes    []string `json:"eventTypes"`
	ChangedFields []string `json:"changedFields"`
	PrevDigest    string   `json:"prevDigest,omitempty"`
	NextDigest    string   `json:"nextDigest,omitempty"`
	OccurredAt    string   `json:"occurredAt"`
	Entry         *Entry   `json:"entry,omitempty"`
}

// DiffEntries compares prev and next canonically via RFC 8785 JCS SHA-256 digests
// and classifies changed capability, version, trust attestation, key/signature,
// and metadata fields. Identical entries return empty eventTypes.
func DiffEntries(prev, next *Entry) (eventTypes []string, changedFields []string, prevDigest, nextDigest string) {
	if prev == nil && next == nil {
		return nil, nil, "", ""
	}
	if prev == nil && next != nil {
		raw, _ := MarshalCanonical(next)
		return []string{WatchEventAdded}, []string{"entry"}, "", SHA256Digest(raw)
	}
	if prev != nil && next == nil {
		raw, _ := MarshalCanonical(prev)
		return []string{WatchEventRemoved}, []string{"entry"}, SHA256Digest(raw), ""
	}

	prevRaw, _ := MarshalCanonical(prev)
	nextRaw, _ := MarshalCanonical(next)
	prevDigest = SHA256Digest(prevRaw)
	nextDigest = SHA256Digest(nextRaw)
	if prevDigest == nextDigest {
		return nil, nil, prevDigest, nextDigest
	}

	addType := func(t string) {
		if !slices.Contains(eventTypes, t) {
			eventTypes = append(eventTypes, t)
		}
	}
	addField := func(f string) {
		if !slices.Contains(changedFields, f) {
			changedFields = append(changedFields, f)
		}
	}

	if prev.Version != next.Version {
		addType(WatchEventVersionChanged)
		addField("version")
	}
	if !equalStringSets(prev.Capabilities, next.Capabilities) {
		addType(WatchEventCapabilitiesChanged)
		addField("capabilities")
	}
	if !equalStringSets(prev.Tags, next.Tags) {
		addType(WatchEventMetadataChanged)
		addField("tags")
	}
	if !equalStringSets(prev.RepresentativeQueries, next.RepresentativeQueries) {
		addType(WatchEventMetadataChanged)
		addField("representativeQueries")
	}
	if prev.URL != next.URL || prev.DisplayName != next.DisplayName || prev.Description != next.Description || prev.Type != next.Type {
		addType(WatchEventMetadataChanged)
		addField("metadata")
	}
	prevExt, _ := MarshalCanonical(prev.Extensions)
	nextExt, _ := MarshalCanonical(next.Extensions)
	if string(prevExt) != string(nextExt) {
		addType(WatchEventMetadataChanged)
		addField("extensions")
	}

	// Split trust changes into attestation updates vs signing key/signature updates.
	prevAtts := extractAttestationFingerprints(prev.TrustManifests)
	nextAtts := extractAttestationFingerprints(next.TrustManifests)
	if !equalStringSets(prevAtts, nextAtts) {
		addType(WatchEventAttestationsChanged)
		addType(WatchEventTrustChanged)
		addField("trustManifests.attestations")
	}
	prevSigs := extractSignatureFingerprints(prev.TrustManifests)
	nextSigs := extractSignatureFingerprints(next.TrustManifests)
	if !equalStringSets(prevSigs, nextSigs) {
		addType(WatchEventKeysChanged)
		addType(WatchEventTrustChanged)
		addField("trustManifests.signature")
	}

	if len(eventTypes) == 0 {
		addType(WatchEventMetadataChanged)
		addField("entry")
	}
	return eventTypes, changedFields, prevDigest, nextDigest
}

func extractAttestationFingerprints(tms []TrustManifest) []string {
	var out []string
	for _, tm := range tms {
		for _, a := range tm.Attestations {
			out = append(out, tm.Contributor+"|"+a.Type+"|"+a.URI+"|"+a.Digest)
		}
	}
	return out
}

func extractSignatureFingerprints(tms []TrustManifest) []string {
	var out []string
	for _, tm := range tms {
		if tm.Signature == nil {
			continue
		}
		out = append(out, tm.Contributor+"|"+tm.Signature.Signer+"|"+tm.Signature.Profile+"|"+tm.Signature.JWS)
	}
	return out
}

func equalStringSets(a, b []string) bool {
	ca := slices.Clone(a)
	cb := slices.Clone(b)
	slices.Sort(ca)
	slices.Sort(cb)
	return slices.Equal(ca, cb)
}

// MatchesIdentifierPattern matches exact identifiers, "*", or prefix wildcards
// like "urn:air:acme.com:*".
func MatchesIdentifierPattern(pattern, identifier string) bool {
	p := strings.TrimSpace(pattern)
	id := strings.TrimSpace(identifier)
	if p == "" || p == "*" {
		return true
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(id, strings.TrimSuffix(p, "*"))
	}
	return p == id
}

// MatchesWatchEventTypes reports whether any emitted event type matches the
// watch subscription's requested filter (empty filter matches all events).
func MatchesWatchEventTypes(filter, emitted []string) bool {
	if len(filter) == 0 {
		return len(emitted) > 0
	}
	for _, want := range filter {
		if want == "*" {
			return len(emitted) > 0
		}
		for _, got := range emitted {
			if strings.EqualFold(want, got) {
				return true
			}
		}
	}
	return false
}

// SignWatchEvent signs a canonicalized WatchEvent payload with an optional ES256
// JWS detached header and/or HMAC-SHA256 hex signature.
func SignWatchEvent(signer crypto.Signer, keyID string, hmacSecret string, payload []byte) (jwsSig, hmacSig, digest string, err error) {
	canonical, cErr := Canonicalize(payload)
	if cErr != nil {
		// Fall back to raw bytes if caller passed pre-formatted JSON
		var tmp any
		if json.Unmarshal(payload, &tmp) != nil {
			return "", "", "", cErr
		}
		canonical = payload
	}
	digest = SHA256Digest(canonical)
	if signer != nil {
		jwsSig, err = SignES256JWS(signer, "ard-watch-event+jws", keyID, canonical)
		if err != nil {
			return "", "", "", err
		}
	}
	if strings.TrimSpace(hmacSecret) != "" {
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		mac.Write(canonical)
		hmacSig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return jwsSig, hmacSig, digest, nil
}

// VerifyWatchHMAC verifies an X-ARD-Signature-HMAC header against payload using
// constant-time comparison.
func VerifyWatchHMAC(secret string, payload []byte, sig string) bool {
	if strings.TrimSpace(secret) == "" || strings.TrimSpace(sig) == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(strings.TrimSpace(sig)))
}
