package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/rampart-aspm/parsers/pkg/domain"
)

func main() {
	p := NewParser()
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()

	enc := json.NewEncoder(w)
	ctx := context.Background()
	pc := domain.ParseContext{
		TenantID:      domain.NewID(),
		ScanSourceID:  domain.NewID(),
		ScannerFamily: "dependencycheck",
		Track:         "main",
	}
	if os.Getenv("RAMPART_RECORD_ERRORS") == "1" {
		// The host wants a bad record reported, not the whole report stopped (docs/16 D13).
		pc.RecordError = func(re domain.RecordError) { _ = enc.Encode(map[string]domain.RecordError{"__record_error": re}) }
	}
	if os.Getenv("RAMPART_SCANNERS") == "1" {
		// The host wants to know whose results these are, also when there are none (docs/16 D226).
		pc.Scanner = func(family string) { _ = enc.Encode(map[string]string{"__scanner": family}) }
	}

	for f, err := range p.Parse(ctx, os.Stdin, pc) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "dependencycheck wasm parse error: %v\n", err)
			os.Exit(1)
		}
		if err := enc.Encode(f); err != nil {
			fmt.Fprintf(os.Stderr, "dependencycheck wasm encode error: %v\n", err)
			os.Exit(1)
		}
	}
}
