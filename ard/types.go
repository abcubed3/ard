// Package ard implements the Agentic Resource Discovery (ARD v1.0) Go SDK:
// manifest types, RFC 8785 JSON Canonicalization Scheme (JCS), Appendix C
// domain-anchored URNs, W3C did:web document generation, closed-schema
// trustManifests ES256 signing & verification, conformance validation,
// hybrid lexical/vector registry search/explore/list, 5-mechanism open-web
// crawler, bounded auto federation, enterprise private/hybrid policy engine,
// and signed change-detection watch events.
package ard

import (
	"encoding/json"
	"maps"
)

const (
	// SpecVersion is the ARD specification version advertised in manifests.
	SpecVersion = "1.0"

	// BaseContextURL is the ARD v1.0 JSON-LD initial expansion context (§4.1).
	BaseContextURL = "https://agenticresourcediscovery.org/context/v1"

	// MediaTypeAICatalog is the media type for ARD AI catalog manifests (§3.3).
	MediaTypeAICatalog = "application/ai-catalog+json"
	// MediaTypeAIRegistry is the media type for ARD AI registry endpoints (§3.3).
	MediaTypeAIRegistry = "application/ai-registry+json"
	// MediaTypeA2AAgentCard is the media type for A2A Agent Card documents (§3.3).
	MediaTypeA2AAgentCard = "application/a2a-agent-card+json"
	// MediaTypeMCPServerCard is the media type for MCP Server Card documents (§3.3).
	MediaTypeMCPServerCard = "application/mcp-server-card+json"
	// MediaTypeUCPProfile is the media type for UCP merchant profiles (§3.3).
	MediaTypeUCPProfile = "application/vnd.ucp.profile+json"

	// WellKnownAICatalogPath is the primary ARD manifest well-known path (§5.1).
	WellKnownAICatalogPath = "/.well-known/ai-catalog.json"
	// WellKnownARDPath is the alternate ARD manifest well-known path (§5.1).
	WellKnownARDPath = "/.well-known/ard.json"
	// WellKnownMCPServerCardPath is the MCP Server Card well-known path (§5.1).
	WellKnownMCPServerCardPath = "/.well-known/mcp-server-card.json"
	// WellKnownDIDPath is the W3C did:web document well-known path (§5.1).
	WellKnownDIDPath = "/.well-known/did.json"

	// SignatureProfileES256JCS identifies ES256 JWS signatures over RFC 8785 JCS (§4.5).
	SignatureProfileES256JCS = "jws-es256-jcs"
	// TrustManifestJWSTyp is the JWS typ header for signed trust manifests (§4.5).
	TrustManifestJWSTyp = "ard-trust-manifest+jws"
)

// HostInfo identifies the operator publishing an ARD manifest (§5.1).
type HostInfo struct {
	DisplayName string `json:"displayName,omitempty"`
	Identifier  string `json:"identifier,omitempty"`
	URL         string `json:"url,omitempty"`
}

// Manifest is the top-level application/ai-catalog+json document served at
// /.well-known/ai-catalog.json and /.well-known/ard.json (§5.1).
type Manifest struct {
	SpecVersion string    `json:"specVersion,omitempty"`
	Host        *HostInfo `json:"host,omitempty"`
	Entries     []Entry   `json:"entries"`
}

// Entry represents a single ARD v1.0 entry (§4.2). Core fields are marshaled
// explicitly; namespaced JSON-LD terms live in Extensions and serialize at the
// top level of the entry object without colliding with core keys.
type Entry struct {
	Context               any             `json:"@context,omitempty"`
	ID                    string          `json:"@id,omitempty"`
	Identifier            string          `json:"identifier"`
	DisplayName           string          `json:"displayName,omitempty"`
	Type                  string          `json:"type"`
	URL                   string          `json:"url,omitempty"`
	Data                  any             `json:"data,omitempty"`
	Version               string          `json:"version,omitempty"`
	UpdatedAt             string          `json:"updatedAt,omitempty"`
	Description           string          `json:"description,omitempty"`
	Capabilities          []string        `json:"capabilities,omitempty"`
	Tags                  []string        `json:"tags,omitempty"`
	RepresentativeQueries []string        `json:"representativeQueries,omitempty"`
	TrustManifests        []TrustManifest `json:"trustManifests,omitempty"`
	Metadata              map[string]any  `json:"metadata,omitempty"`
	Extensions            map[string]any  `json:"-"`
}

var reservedEntryKeys = map[string]struct{}{
	"@context":              {},
	"@id":                   {},
	"identifier":            {},
	"displayName":           {},
	"type":                  {},
	"url":                   {},
	"data":                  {},
	"version":               {},
	"updatedAt":             {},
	"description":           {},
	"capabilities":          {},
	"tags":                  {},
	"representativeQueries": {},
	"trustManifests":        {},
	"metadata":              {},
}

type entryAlias Entry

// MarshalJSON merges standard Entry fields with top-level JSON-LD Extensions,
// skipping any extension key that collides with a core ARD field so duplicate
// keys can never violate RFC 8785 JCS.
func (e Entry) MarshalJSON() ([]byte, error) {
	base, err := json.Marshal(entryAlias(e))
	if err != nil {
		return nil, err
	}
	if len(e.Extensions) == 0 {
		return base, nil
	}
	out := make(map[string]any, len(e.Extensions)+14)
	if err := json.Unmarshal(base, &out); err != nil {
		return nil, err
	}
	for k, v := range e.Extensions {
		if _, reserved := reservedEntryKeys[k]; reserved {
			continue
		}
		if k == "" || v == nil {
			continue
		}
		out[k] = v
	}
	return json.Marshal(out)
}

// UnmarshalJSON decodes standard Entry fields and captures all remaining
// top-level JSON-LD terms into Extensions.
func (e *Entry) UnmarshalJSON(raw []byte) error {
	var alias entryAlias
	if err := json.Unmarshal(raw, &alias); err != nil {
		return err
	}
	var all map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		return err
	}
	*e = Entry(alias)
	var ext map[string]any
	for k, v := range all {
		if _, reserved := reservedEntryKeys[k]; reserved {
			continue
		}
		if ext == nil {
			ext = make(map[string]any)
		}
		ext[k] = v
	}
	e.Extensions = ext
	return nil
}

// TrustManifest is a closed-schema contributor claim envelope (§4.5, §D.1).
type TrustManifest struct {
	Contributor          string             `json:"contributor"`
	Subject              *TrustSubject      `json:"subject,omitempty"`
	Signature            *TrustSignature    `json:"signature,omitempty"`
	AdditionalSignatures any                `json:"additionalSignatures,omitempty"`
	TrustSchema          *TrustSchema       `json:"trustSchema,omitempty"`
	Attestations         []TrustAttestation `json:"attestations,omitempty"`
	Provenance           []TrustProvenance  `json:"provenance,omitempty"`
	Extensions           map[string]any     `json:"extensions,omitempty"`
}

// TrustSubject binds a TrustManifest to an artifact identity and digest.
type TrustSubject struct {
	Identifier       string            `json:"identifier"`
	Type             string            `json:"type"`
	Digest           string            `json:"digest,omitempty"`
	URL              string            `json:"url,omitempty"`
	Version          string            `json:"version,omitempty"`
	ExtensionDigests map[string]string `json:"extensionDigests,omitempty"`
}

// TrustSignature carries a detached signature over an unsigned TrustManifest.
// Signer MUST byte-for-byte equal TrustManifest.Contributor (§4.5.1).
type TrustSignature struct {
	Signer    string `json:"signer"`
	Profile   string `json:"profile"`
	IssuedAt  string `json:"issuedAt"`
	ExpiresAt string `json:"expiresAt,omitempty"`
	JWS       string `json:"jws"`
}

// TrustSchema declares the trust framework governing verification (§4.5.2).
type TrustSchema struct {
	Identifier          string   `json:"identifier"`
	Version             string   `json:"version"`
	GovernanceURI       string   `json:"governanceUri,omitempty"`
	VerificationMethods []string `json:"verificationMethods,omitempty"`
}

// TrustAttestation references an organizational or artifact-scoped claim.
type TrustAttestation struct {
	Type        string `json:"type"`
	URI         string `json:"uri"`
	Digest      string `json:"digest,omitempty"`
	Description string `json:"description,omitempty"`
}

// TrustProvenance references provenance metadata for an artifact.
type TrustProvenance struct {
	Relation string `json:"relation"`
	URI      string `json:"uri"`
	Digest   string `json:"digest,omitempty"`
}

// AllowedTrustManifestKeys mirrors the closed TrustManifest object in §D.1.
var AllowedTrustManifestKeys = map[string]struct{}{
	"contributor":          {},
	"subject":              {},
	"signature":            {},
	"additionalSignatures": {},
	"trustSchema":          {},
	"attestations":         {},
	"provenance":           {},
	"extensions":           {},
}

// MCPToolSummary describes an advertised MCP tool inside MCPServerCard.
type MCPToolSummary struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// MCPProviderInfo identifies the operator of an MCP server.
type MCPProviderInfo struct {
	Organization string `json:"organization"`
	URL          string `json:"url"`
}

// MCPServerCard is published at /.well-known/mcp-server-card.json.
type MCPServerCard struct {
	SchemaVersion string           `json:"schemaVersion"`
	Identifier    string           `json:"identifier"`
	Name          string           `json:"name"`
	Description   string           `json:"description,omitempty"`
	Version       string           `json:"version"`
	Transport     string           `json:"transport"`
	Endpoint      string           `json:"endpoint"`
	UCPProfileURL string           `json:"ucpProfileUrl,omitempty"`
	Provider      *MCPProviderInfo `json:"provider,omitempty"`
	Capabilities  []string         `json:"capabilities,omitempty"`
	Tools         []MCPToolSummary `json:"tools,omitempty"`
}

// DIDVerificationMethod represents a JsonWebKey2020 entry in a W3C DID document.
type DIDVerificationMethod struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Controller   string         `json:"controller"`
	PublicKeyJWK map[string]any `json:"publicKeyJwk"`
}

// DIDDocument is served at /.well-known/did.json for did:web key resolution.
type DIDDocument struct {
	Context            []string                `json:"@context"`
	ID                 string                  `json:"id"`
	VerificationMethod []DIDVerificationMethod `json:"verificationMethod"`
	Authentication     []string                `json:"authentication,omitempty"`
	AssertionMethod    []string                `json:"assertionMethod,omitempty"`
}

// DIDKeyInput pairs a key ID with its public JWK map for BuildDIDDocument.
type DIDKeyInput struct {
	KeyID        string
	PublicKeyJWK map[string]any
}

// CloneExtensions returns a shallow copy of ext, preserving nil.
func CloneExtensions(ext map[string]any) map[string]any {
	if ext == nil {
		return nil
	}
	return maps.Clone(ext)
}
