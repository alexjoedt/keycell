package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/alexjoedt/keycell/internal/identity"
	"github.com/alexjoedt/keycell/pkg/keycell"
)

const legacyHint = "keycell: hint: the identity is not post-quantum, run 'keycell migrate'"

// migrateIdentity is identity.Migrate; tests wrap it to act while the
// rewrite runs.
var migrateIdentity = identity.Migrate

// migrate makes the identity post-quantum and re-encrypts the vault to
// it (identity.Migrate). An unlocked daemon is locked for the rewrite,
// so it cannot write the vault with the old key in between, and then
// unlocked again with the new identity for the auto-lock time it had
// left. Nothing keeps another client from unlocking it with the old
// identity during the rewrite, so a daemon found unlocked afterwards
// gets the new identity too, and the vault is re-encrypted once more
// in case that daemon wrote it back to the old key.
func (a *app) migrate(ctx context.Context, cmd *cli.Command) error {
	if err := noArgs(cmd); err != nil {
		return err
	}
	dir := a.cfg.DataDir
	form, err := identity.Detect(dir)
	switch {
	case err != nil:
		return setupError(err)
	case form == identity.FormNone:
		return cli.Exit("keycell: no identity, run 'keycell init'", 1)
	}

	var pass []byte
	if form == identity.FormEncrypted {
		path := filepath.Join(dir, identity.EncryptedFile)
		err := a.askPassphrase("Passphrase: ", func(p []byte) error {
			keep := bytes.Clone(p)
			id, err := identity.LoadFile(path, p)
			if err != nil {
				clear(keep)
				return err
			}
			clear(id)
			pass = keep
			return nil
		})
		if err != nil {
			return setupError(err)
		}
	}

	c, err := a.connect(ctx)
	switch {
	case errors.Is(err, keycell.ErrNotRunning):
		c = nil
	case err != nil:
		clear(pass)
		return exitError(err)
	}
	var resume bool
	var locksAt time.Time
	if c != nil {
		st, err := c.Status(ctx)
		if err != nil {
			clear(pass)
			return exitError(err)
		}
		if !st.Locked {
			if err := c.Lock(ctx); err != nil {
				clear(pass)
				return exitError(err)
			}
			resume, locksAt = true, st.LocksAt
		}
	}

	next, changed, err := migrateIdentity(dir, pass)
	if err != nil {
		if changed {
			fmt.Fprintln(a.stderr, "keycell: the identity was migrated but the vault was not, run 'keycell migrate' again")
		}
		if resume {
			fmt.Fprintln(a.stderr, "keycell: the daemon was locked for the migration, run 'keycell unlock'")
		}
		return setupError(err)
	}
	defer clear(next)
	if changed {
		fmt.Fprintln(a.stdout, "migrated to a post-quantum identity (ML-KEM-768 + X25519); the old key is kept for older backups")
	} else {
		fmt.Fprintln(a.stdout, "already post-quantum")
	}

	if resume, err = handOver(ctx, c, next, resume, locksAt); err != nil {
		return exitError(err)
	}
	if _, err := identity.Reencrypt(dir, next); err != nil {
		return setupError(err)
	}
	if !resume {
		return nil
	}
	st, err := c.Status(ctx)
	if err != nil {
		return exitError(err)
	}
	fmt.Fprintf(a.stdout, "daemon: %s\n", lockState(st, time.Now()))
	return nil
}

// handOver gives a daemon that is unlocked after the rewrite the new
// identity for the auto-lock time it has left. resume and locksAt
// describe a daemon that migrate locked itself; c is nil without a
// daemon. It reports whether there is a lock state to print.
func handOver(ctx context.Context, c *keycell.Client, next []byte, resume bool, locksAt time.Time) (bool, error) {
	if c == nil {
		return false, nil
	}
	st, err := c.Status(ctx)
	if err != nil {
		return false, err
	}
	if !st.Locked {
		resume, locksAt = true, st.LocksAt
	}
	if !resume {
		return false, nil
	}
	if locksAt.IsZero() {
		return true, c.UnlockFor(ctx, bytes.Clone(next), 0)
	}
	if left := time.Until(locksAt); left >= time.Second {
		return true, c.UnlockFor(ctx, bytes.Clone(next), left)
	}
	return true, nil
}
