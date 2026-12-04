// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

package vault

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/vault/sdk/helper/consts"
	masterkeyescrow "github.com/hashicorp/vault/vault/escrow"
)

// MasterKeyEscrow returns the threshold escrow manager attached to this Core.
// The manager is safe to use while Vault is sealed.
func (c *Core) MasterKeyEscrow() *masterkeyescrow.Escrow {
	if c.masterKeyEscrow == nil {
		c.masterKeyEscrow = masterkeyescrow.New(c.underlyingPhysical)
	}
	return c.masterKeyEscrow
}

// MasterKeyEscrowManager is an alias for MasterKeyEscrow.
func (c *Core) MasterKeyEscrowManager() *masterkeyescrow.Escrow {
	return c.MasterKeyEscrow()
}

// InitializeMasterKeyEscrow escrows the currently active barrier root key
// into threshold shards. Vault must be unsealed. The shard material is
// returned to the caller and is not persisted.
func (c *Core) InitializeMasterKeyEscrow(ctx context.Context, holders []string, threshold int) ([]masterkeyescrow.Shard, error) {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	rootKey, err := c.copyRootKeyForEscrow()
	if err != nil {
		return nil, err
	}
	defer memzero(rootKey)

	return c.MasterKeyEscrow().Initialize(ctx, rootKey, holders, threshold)
}

// BeginMasterKeyEscrowRotation prepares a new shard generation without
// activating it. The current generation remains usable until
// CommitMasterKeyEscrowRotation is called.
func (c *Core) BeginMasterKeyEscrowRotation(ctx context.Context, holders []string, threshold int) ([]masterkeyescrow.Shard, error) {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	rootKey, err := c.copyRootKeyForEscrow()
	if err != nil {
		return nil, err
	}
	defer memzero(rootKey)

	return c.MasterKeyEscrow().BeginRotation(ctx, rootKey, holders, threshold)
}

// RotateMasterKeyEscrow creates and immediately activates a new generation
// of shards for the current barrier root key.
func (c *Core) RotateMasterKeyEscrow(ctx context.Context, holders []string, threshold int) ([]masterkeyescrow.Shard, error) {
	c.stateLock.RLock()
	defer c.stateLock.RUnlock()

	rootKey, err := c.copyRootKeyForEscrow()
	if err != nil {
		return nil, err
	}
	defer memzero(rootKey)

	return c.MasterKeyEscrow().Rotate(ctx, rootKey, holders, threshold)
}

// CommitMasterKeyEscrowRotation activates the pending shard generation.
func (c *Core) CommitMasterKeyEscrowRotation(ctx context.Context) error {
	return c.MasterKeyEscrow().CommitRotation(ctx)
}

// AbortMasterKeyEscrowRotation discards the pending shard generation.
func (c *Core) AbortMasterKeyEscrowRotation(ctx context.Context) error {
	return c.MasterKeyEscrow().AbortRotation(ctx)
}

// MasterKeyEscrowStatus returns the active and pending escrow generations.
func (c *Core) MasterKeyEscrowStatus(ctx context.Context) (*masterkeyescrow.Status, error) {
	return c.MasterKeyEscrow().Status(ctx)
}

// UnsealWithMasterKeyEscrow combines threshold-valid escrow shards and uses
// the recovered root key to unseal this Core directly. The call is equivalent
// to a completed threshold unseal, and the contributing shards are consumed.
func (c *Core) UnsealWithMasterKeyEscrow(ctx context.Context, shards []masterkeyescrow.Shard) (bool, error) {
	c.stateLock.Lock()
	defer c.stateLock.Unlock()

	if !c.Sealed() {
		return true, nil
	}
	if c.isRaftUnseal() {
		return false, errors.New("escrow unseal is not supported while joining a raft cluster")
	}

	initialized, err := c.Initialized(ctx)
	if err != nil {
		return false, err
	}
	if !initialized {
		return false, ErrNotInit
	}

	rootKey, err := c.MasterKeyEscrow().Unseal(ctx, shards)
	if err != nil {
		return false, err
	}
	defer memzero(rootKey)

	if err := c.unsealInternal(ctx, rootKey); err != nil {
		return false, fmt.Errorf("escrow root key failed to unseal Vault: %w", err)
	}
	return !c.Sealed(), nil
}

func (c *Core) copyRootKeyForEscrow() ([]byte, error) {
	if c.Sealed() {
		return nil, consts.ErrSealed
	}
	keyring, err := c.barrier.Keyring()
	if err != nil {
		return nil, fmt.Errorf("failed to read barrier keyring: %w", err)
	}
	rootKey := keyring.RootKey()
	if len(rootKey) == 0 {
		return nil, errors.New("barrier root key is empty")
	}
	copied := make([]byte, len(rootKey))
	copy(copied, rootKey)
	return copied, nil
}
