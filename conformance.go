package ard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ConformanceFinding reports a single ARD v1.0 §D.1 / §D.2 validation issue.
type ConformanceFinding struct {
	Level   string `json:"level"` // "error" | "warning" | "info"
	Code    string `json:"code"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ConformanceReport summarizes manifest validation results.
type ConformanceReport struct {
	Valid        bool                 `json:"valid"`
	ErrorCount   int                  `json:"errorCount"`
	WarningCount int                  `json:"warningCount"`
	InfoCount    int                  `json:"infoCount"`
	Findings     []ConformanceFinding `json:"findings"`
	CheckedAt    string               `json:"checkedAt"`
}

func (r *ConformanceReport) add(level, code, path, msg string) {
	r.Findings = append(r.Findings, ConformanceFinding{
		Level:   level,
		Code:    code,
		Path:    path,
		Message: msg,
	})
	switch level {
	case "error":
		r.ErrorCount++
		r.Valid = false
	case "warning":
		r.WarningCount++
	case "info":
		r.InfoCount++
	}
}

var mediaTypePattern = regexp.MustCompile(`^[a-zA-Z0-9!#$&^_.+-]+/[a-zA-Z0-9!#$&^_.+-]+(\s*;.*)?$`)

// ValidateManifest validates raw JSON manifest bytes against ARD v1.0 §D.1 and §D.2.
func ValidateManifest(raw []byte) ConformanceReport {
	rep := ConformanceReport{
		Valid:     true,
		Findings:  make([]ConformanceFinding, 0),
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	}

	if err := ValidateJCS(raw); err != nil {
		rep.add("error", "INVALID_JCS", "$", err.Error())
		return rep
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		rep.add("error", "INVALID_MANIFEST", "$", "manifest must be a JSON object")
		return rep
	}

	if svRaw, ok := doc["specVersion"]; !ok || strings.TrimSpace(string(svRaw)) == "" || string(bytes.TrimSpace(svRaw)) == "null" {
		rep.add("warning", "MISSING_SPEC_VERSION", "$.specVersion", "specVersion is recommended (SHOULD be \"1.0\")")
	}

	entriesRaw, ok := doc["entries"]
	if !ok {
		rep.add("error", "MISSING_ENTRIES", "$.entries", "manifest must contain an entries array")
		return rep
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(entriesRaw, &entries); err != nil || entries == nil {
		rep.add("error", "INVALID_ENTRIES", "$.entries", "entries must be a JSON array")
		return rep
	}

	seenIDVersion := make(map[string]struct{}, len(entries))
	seenHasVersion := make(map[string]bool, len(entries))
	seenUnversioned := make(map[string]bool, len(entries))

	for idx, entryRaw := range entries {
		ep := fmt.Sprintf("$.entries[%d]", idx)
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(entryRaw, &obj); err != nil || obj == nil {
			rep.add("error", "INVALID_ENTRY", ep, "entry must be a JSON object")
			continue
		}

		// Deprecated singular trustManifest warning (§D.2).
		if _, hasSingular := obj["trustManifest"]; hasSingular {
			rep.add("warning", "DEPRECATED_TRUST_MANIFEST", ep+".trustManifest", "use plural trustManifests array instead of singular trustManifest")
		}

		// identifier (MUST) + Appendix C URN format (warning).
		identifier := readJSONString(obj["identifier"])
		var pubDomain string
		if identifier == "" {
			rep.add("error", "MISSING_IDENTIFIER", ep+".identifier", "identifier is required")
		} else {
			if _, err := url.Parse(identifier); err != nil || !strings.Contains(identifier, ":") {
				rep.add("error", "INVALID_IDENTIFIER", ep+".identifier", "identifier must be an absolute URI")
			}
			if pub, _, _, ok := ParseURN(identifier); !ok {
				rep.add("warning", "NON_URN_AIR_IDENTIFIER", ep+".identifier", fmt.Sprintf("identifier %q does not follow Appendix C urn:air:<publisher>:<name>[:<kind>]", identifier))
			} else {
				pubDomain = pub
			}
		}

		// version uniqueness (§4.6).
		version := readJSONString(obj["version"])
		if identifier != "" {
			if version == "" {
				if seenUnversioned[identifier] || seenHasVersion[identifier] {
					rep.add("error", "DUPLICATE_IDENTIFIER_VERSION", ep+".version", fmt.Sprintf("unversioned entry for %q must be unique within document", identifier))
				}
				seenUnversioned[identifier] = true
			} else {
				key := identifier + "\x00" + version
				if _, dup := seenIDVersion[key]; dup || seenUnversioned[identifier] {
					rep.add("error", "DUPLICATE_IDENTIFIER_VERSION", ep+".version", fmt.Sprintf("duplicate (identifier, version) pair (%q, %q)", identifier, version))
				}
				seenIDVersion[key] = struct{}{}
				seenHasVersion[identifier] = true
			}
		}

		// type (MUST) valid media type syntax.
		mediaType := readJSONString(obj["type"])
		if mediaType == "" {
			rep.add("error", "MISSING_TYPE", ep+".type", "type media-type string is required")
		} else if !mediaTypePattern.MatchString(mediaType) {
			rep.add("error", "INVALID_TYPE", ep+".type", fmt.Sprintf("type %q is not a valid RFC 6838 media type", mediaType))
		}

		// Exactly one of url or data (MUST §4.3).
		_, hasURL := obj["url"]
		_, hasData := obj["data"]
		if hasURL && isJSONNull(obj["url"]) {
			hasURL = false
		}
		if hasData && isJSONNull(obj["data"]) {
			hasData = false
		}
		switch {
		case hasURL && hasData:
			rep.add("error", "URL_AND_DATA_MUTUALLY_EXCLUSIVE", ep, "entry must not carry both url and data")
		case !hasURL && !hasData:
			rep.add("error", "MISSING_URL_OR_DATA", ep, "entry must carry exactly one of url or data")
		case hasURL:
			uStr := readJSONString(obj["url"])
			if u, err := url.Parse(uStr); err != nil || u.Scheme == "" || u.Host == "" {
				rep.add("error", "INVALID_URL", ep+".url", fmt.Sprintf("url %q must be a valid absolute URI", uStr))
			}
		}

		// displayName (SHOULD §4.2).
		if readJSONString(obj["displayName"]) == "" {
			rep.add("warning", "MISSING_DISPLAY_NAME", ep+".displayName", "displayName is recommended")
		}

		// representativeQueries (SHOULD 2-5 §4.2, §D.2).
		if rqRaw, ok := obj["representativeQueries"]; !ok || isJSONNull(rqRaw) {
			rep.add("warning", "MISSING_REPRESENTATIVE_QUERIES", ep+".representativeQueries", "representativeQueries with 2-5 natural-language examples is recommended")
		} else {
			var rq []string
			if err := json.Unmarshal(rqRaw, &rq); err != nil {
				rep.add("error", "INVALID_REPRESENTATIVE_QUERIES", ep+".representativeQueries", "representativeQueries must be an array of strings")
			} else if len(rq) < 2 || len(rq) > 5 {
				rep.add("warning", "REPRESENTATIVE_QUERIES_COUNT", ep+".representativeQueries", fmt.Sprintf("representativeQueries has %d entries; recommended count is 2-5", len(rq)))
			}
		}

		// trustManifests[] closed-schema + contributor authority binding (§4.5, §D.1, §D.2).
		if tmRaw, ok := obj["trustManifests"]; ok && !isJSONNull(tmRaw) {
			var tms []json.RawMessage
			if err := json.Unmarshal(tmRaw, &tms); err != nil {
				rep.add("error", "INVALID_TRUST_MANIFESTS", ep+".trustManifests", "trustManifests must be an array")
			} else {
				hasPublisherManifest := false
				for ti, oneRaw := range tms {
					tp := fmt.Sprintf("%s.trustManifests[%d]", ep, ti)
					var tmObj map[string]json.RawMessage
					if err := json.Unmarshal(oneRaw, &tmObj); err != nil || tmObj == nil {
						rep.add("error", "INVALID_TRUST_MANIFEST", tp, "trustManifest element must be a JSON object")
						continue
					}
					for k := range tmObj {
						if _, allowed := AllowedTrustManifestKeys[k]; !allowed {
							rep.add("error", "UNKNOWN_TRUST_MANIFEST_FIELD", tp+"."+k, fmt.Sprintf("unknown field %q violates closed TrustManifest schema", k))
						}
					}
					contrib := readJSONString(tmObj["contributor"])
					if contrib == "" {
						rep.add("error", "MISSING_CONTRIBUTOR", tp+".contributor", "contributor URI is required on every trustManifest")
					} else if pubDomain != "" && ContributorMatchesPublisher(contrib, pubDomain) {
						hasPublisherManifest = true
					}
					if sigRaw, hasSig := tmObj["signature"]; hasSig && !isJSONNull(sigRaw) {
						var sigObj map[string]json.RawMessage
						if err := json.Unmarshal(sigRaw, &sigObj); err != nil || sigObj == nil {
							rep.add("error", "INVALID_SIGNATURE", tp+".signature", "signature must be a JSON object")
						} else {
							for _, reqField := range []string{"signer", "profile", "issuedAt", "jws"} {
								if readJSONString(sigObj[reqField]) == "" {
									rep.add("error", "MISSING_SIGNATURE_FIELD", tp+".signature."+reqField, fmt.Sprintf("signature.%s is required", reqField))
								}
							}
							if signer := readJSONString(sigObj["signer"]); signer != "" && contrib != "" && signer != contrib {
								rep.add("error", "SIGNER_CONTRIBUTOR_MISMATCH", tp+".signature.signer", fmt.Sprintf("signature.signer %q must equal contributor %q", signer, contrib))
							}
						}
					}
				}
				if len(tms) > 0 && pubDomain != "" && !hasPublisherManifest {
					rep.add("info", "NO_PUBLISHER_MANIFEST", ep+".trustManifests", fmt.Sprintf("no trustManifest contributor aligns with publisher domain %q", pubDomain))
				}
			}
		} else if pubDomain != "" {
			rep.add("info", "NO_TRUST_MANIFESTS", ep+".trustManifests", "no trustManifests attached")
		}
	}

	return rep
}

func readJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}
