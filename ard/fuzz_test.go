package ard

import "testing"

func FuzzCanonicalize(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":[true,null,"x"]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"duplicate":1,"duplicate":2}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		out, err := Canonicalize(data)
		if err != nil {
			return
		}
		// Canonical output must always be idempotent and pass ValidateJCS.
		if err := ValidateJCS(out); err != nil {
			panic("Canonicalize produced invalid JCS: " + err.Error())
		}
	})
}

func FuzzValidateManifest(f *testing.F) {
	f.Add([]byte(`{"specVersion":"1.0","entries":[]}`))
	f.Add([]byte(`{"entries":[{"identifier":"urn:air:a.example:x","type":"application/mcp-server-card+json","url":"https://a.example/mcp","representativeQueries":["one","two"]}]}`))
	f.Add([]byte(`{"entries":[{"identifier":"bad","type":"invalid","url":"x","data":{}}]}`))
	f.Add([]byte(``))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = ValidateManifest(data)
	})
}

func FuzzParseEBNFFilter(f *testing.F) {
	f.Add(`type = 'application/mcp-server-card+json'`)
	f.Add(`type = 'application/a2a-agent-card+json' AND updatedAfter >= '2026-01-01'`)
	f.Add(`displayName != 'test'`)
	f.Add(``)
	f.Add(`badField = `)

	f.Fuzz(func(_ *testing.T, expr string) {
		_, _ = ParseEBNFFilter(expr)
	})
}
