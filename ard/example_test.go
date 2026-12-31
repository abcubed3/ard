package ard_test

import (
	"context"
	"fmt"

	"ard.abcubed3.dev"
)

func ExampleBuildURN() {
	urn, err := ard.BuildURN("veloce.example", "commerce/espresso", "agent")
	if err != nil {
		panic(err)
	}
	pub, name, kind, ok := ard.ParseURN(urn)
	fmt.Println(urn, pub, name, kind, ok)
	// Output:
	// urn:air:veloce.example:commerce/espresso:agent veloce.example commerce/espresso agent true
}

func ExampleValidateManifest() {
	raw, err := ard.MarshalCanonical(ard.Manifest{
		SpecVersion: ard.SpecVersion,
		Entries: []ard.Entry{
			{
				Identifier:            "urn:air:veloce.example:commerce/espresso:agent",
				DisplayName:           "Veloce Espresso",
				Type:                  ard.MediaTypeMCPServerCard,
				URL:                   "https://veloce.example/.well-known/mcp-server-card.json",
				RepresentativeQueries: []string{"buy espresso beans", "order coffee"},
			},
		},
	})
	if err != nil {
		panic(err)
	}
	rep := ard.ValidateManifest(raw)
	fmt.Printf("valid=%v errors=%d\n", rep.Valid, rep.ErrorCount)
	// Output:
	// valid=true errors=0
}

func ExampleRegistryService_Search() {
	entry := ard.Entry{
		Identifier:            "urn:air:veloce.example:commerce/espresso:agent",
		DisplayName:           "Veloce Espresso MCP",
		Type:                  ard.MediaTypeMCPServerCard,
		URL:                   "https://veloce.example/.well-known/mcp-server-card.json",
		Version:               "2.0.0",
		RepresentativeQueries: []string{"buy espresso coffee beans", "espresso MCP server"},
	}
	svc := &ard.RegistryService{SourceURI: "https://registry.example/v1"}
	resp, rErr := svc.Search(context.Background(), ard.SearchRequest{
		Query:      ard.QueryModel{Text: "espresso coffee"},
		Federation: "none",
	}, []ard.IndexedEntry{
		{
			Entry:     entry,
			Embedding: ard.ComputeLocalEmbedding(ard.EntrySearchText(entry)),
		},
	})
	if rErr != nil {
		panic(rErr)
	}
	fmt.Println(len(resp.Results), resp.Results[0].Entry.Version)
	// Output:
	// 1 2.0.0
}

func ExampleDiffEntries() {
	prev := ard.Entry{
		Identifier:   "urn:air:veloce.example:commerce/espresso:agent",
		DisplayName:  "Veloce Espresso",
		Type:         ard.MediaTypeMCPServerCard,
		URL:          "https://veloce.example/.well-known/mcp-server-card.json",
		Version:      "1.0.0",
		Capabilities: []string{"search"},
	}
	next := prev
	next.Version = "1.1.0"
	next.Capabilities = []string{"search", "order"}

	eventTypes, changedFields, _, _ := ard.DiffEntries(&prev, &next)
	fmt.Println(eventTypes, changedFields)
	// Output:
	// [version_changed capabilities_changed] [version capabilities]
}
