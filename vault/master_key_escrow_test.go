// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

package vault

import (
	"context"
	"errors"
	"testing"

	masterkeyescrow "github.com/hashicorp/vault/vault/escrow"
)

func TestCoreMasterKeyEscrowUnseal(t *testing.T) {
	ctx := context.Background()
	core, _, token := TestCoreUnsealed(t)

	shards, err := core.InitializeMasterKeyEscrow(ctx, []string{"alice", "bob", "carol"}, 2)
	if err != nil {
		t.Fatalf("InitializeMasterKeyEscrow failed: %v", err)
	}
	if len(shards) != 3 {
		t.Fatalf("expected 3 escrow shards, got %d", len(shards))
	}

	table, err := core.MasterKeyEscrow().Table(ctx)
	if err != nil {
		t.Fatalf("Table failed: %v", err)
	}
	if table.KeyGeneration != 1 || table.Threshold != 2 || len(table.Rows) != 3 {
		t.Fatalf("unexpected escrow table: %+v", table)
	}

	if err := core.Seal(token); err != nil {
		t.Fatalf("Seal failed: %v", err)
	}
	if !core.Sealed() {
		t.Fatal("core should be sealed")
	}

	if _, err := core.UnsealWithMasterKeyEscrow(ctx, shards[:1]); !errors.Is(err, masterkeyescrow.ErrInsufficientShards) {
		t.Fatalf("expected insufficient shard error, got %v", err)
	}
	if !core.Sealed() {
		t.Fatal("core should remain sealed after an insufficient escrow unseal")
	}

	unsealed, err := core.UnsealWithMasterKeyEscrow(ctx, shards[:2])
	if err != nil {
		t.Fatalf("UnsealWithMasterKeyEscrow failed: %v", err)
	}
	if !unsealed || core.Sealed() {
		t.Fatalf("expected core to be unsealed, unsealed=%t sealed=%t", unsealed, core.Sealed())
	}
}
