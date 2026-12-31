// Run from the SDK root with go run ./examples/go.
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	aura "github.com/aurafhe-official/sdk"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	service, err := aura.Status(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Sandbox %s, native jobs %t, service TLS %s\n", service.Sandbox, service.NativeJobs, service.TLS)
	receipt, err := aura.Sample(ctx, "borrow-excess")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Verified %s, case %s, decision %t, settled %t\n", receipt.Mode, receipt.CaseID, receipt.Decision, receipt.Settled)
}
