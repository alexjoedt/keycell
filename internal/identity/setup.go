package identity

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/alexjoedt/keycell/internal/vault"
)

// removeFile is os.Remove; tests replace it to abort a form change.
var removeFile = os.Remove

var (
	// ErrExists: Init found a vault or identity file in the directory.
	ErrExists = errors.New("identity: directory already initialized")
	// ErrWrongForm: the operation needs the other identity form.
	ErrWrongForm = errors.New("identity: wrong identity form")
	// ErrBusy: another process is changing the identity in the directory.
	ErrBusy = errors.New("identity: another keycell command is changing the identity")
)

// lock takes the exclusive flock on dir that every function writing
// identity files holds from load to write, so two commands cannot write
// back each other's stale copy. It does not wait: a held lock is
// ErrBusy. The kernel drops the lock with the descriptor, also when the
// process dies.
func lock(dir string) (func(), error) {
	f, err := os.Open(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("identity: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("identity: lock %s: %w", dir, err)
	}
	return func() { _ = f.Close() }, nil
}

// Init creates dir (0700), a fresh identity and an empty vault encrypted
// to it. A nil passphrase stores the identity as identity.txt; anything
// else as identity.age. It refuses if any of the files already exist.
func Init(dir string, passphrase []byte) error {
	defer wipe(passphrase)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("identity: init: %w", err)
	}
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if form, err := Detect(dir); err != nil || form != FormNone {
		return ErrExists
	}
	vaultPath := filepath.Join(dir, vault.File)
	if exists(vaultPath) {
		return ErrExists
	}
	encoded, err := Generate()
	if err != nil {
		return err
	}
	defer wipe(encoded)
	id, err := Parse(encoded)
	if err != nil {
		return err
	}
	if passphrase == nil {
		err = WritePlain(filepath.Join(dir, PlainFile), encoded)
	} else {
		err = WriteEncrypted(filepath.Join(dir, EncryptedFile), encoded, passphrase)
	}
	if err != nil {
		return err
	}
	return vault.Write(vaultPath, id.Recipient(), vault.New())
}

// ChangePassphrase re-encrypts identity.age with next, keeping the previous
// file as identity.age.bak. A wrong old passphrase changes nothing.
func ChangePassphrase(dir string, old, next []byte) error {
	defer wipe(next)
	unlock, err := lock(dir)
	if err != nil {
		wipe(old)
		return err
	}
	defer unlock()
	encoded, err := load(dir, FormEncrypted, old)
	if err != nil {
		return err
	}
	defer wipe(encoded)
	return WriteEncrypted(filepath.Join(dir, EncryptedFile), encoded, next)
}

// SetPassphrase turns identity.txt into identity.age. The new file is
// written before the old one is removed; an abort in between leaves both,
// which Load reports as ErrAmbiguous.
func SetPassphrase(dir string, passphrase []byte) error {
	defer wipe(passphrase)
	unlock, err := lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	encoded, err := load(dir, FormPlain, nil)
	if err != nil {
		return err
	}
	defer wipe(encoded)
	if err := WriteEncrypted(filepath.Join(dir, EncryptedFile), encoded, passphrase); err != nil {
		return err
	}
	return remove(filepath.Join(dir, PlainFile))
}

// RemovePassphrase turns identity.age into identity.txt, in the same
// write-then-remove order as SetPassphrase.
func RemovePassphrase(dir string, passphrase []byte) error {
	unlock, err := lock(dir)
	if err != nil {
		wipe(passphrase)
		return err
	}
	defer unlock()
	encoded, err := load(dir, FormEncrypted, passphrase)
	if err != nil {
		return err
	}
	defer wipe(encoded)
	if err := WritePlain(filepath.Join(dir, PlainFile), encoded); err != nil {
		return err
	}
	return remove(filepath.Join(dir, EncryptedFile))
}

func load(dir string, want Form, passphrase []byte) ([]byte, error) {
	form, err := Detect(dir)
	if err != nil {
		wipe(passphrase)
		return nil, err
	}
	if form != want {
		wipe(passphrase)
		return nil, fmt.Errorf("%w: have %s, need %s", ErrWrongForm, form, want)
	}
	return Load(dir, passphrase)
}

func remove(path string) error {
	if err := removeFile(path); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

// Migrate makes the identity in dir post-quantum and re-encrypts the
// vault to it. A new hybrid key is put in front of the existing keys,
// which stay for decrypting older backups; the identity file keeps its
// form and passphrase. The identity is written before the vault, and
// the vault is rewritten whenever its primary key does not open it, so
// an abort at any point leaves both readable and a second run finishes
// the job. It returns the identity now on disk (the caller's to wipe)
// and whether anything was written. The passphrase is wiped.
func Migrate(dir string, passphrase []byte) ([]byte, bool, error) {
	defer wipe(passphrase)
	unlock, err := lock(dir)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	form, err := Detect(dir)
	if err != nil {
		return nil, false, err
	}
	pass := bytes.Clone(passphrase)
	defer wipe(pass)
	encoded, err := Load(dir, pass)
	if err != nil {
		return nil, false, err
	}
	keys, err := Parse(encoded)
	if err != nil {
		wipe(encoded)
		return nil, false, err
	}
	changed := false
	if !keys.PostQuantum() {
		v, err := vault.Read(filepath.Join(dir, vault.File), keys.Identities()...)
		if err != nil {
			wipe(encoded)
			return nil, false, err
		}
		vault.Wipe(v, nil)
		next, err := prependKey(encoded)
		wipe(encoded)
		if err != nil {
			return nil, false, err
		}
		encoded = next
		if keys, err = Parse(encoded); err != nil {
			wipe(encoded)
			return nil, false, err
		}
		if form == FormEncrypted {
			err = WriteEncrypted(filepath.Join(dir, EncryptedFile), encoded, passphrase)
		} else {
			err = WritePlain(filepath.Join(dir, PlainFile), encoded)
		}
		if err != nil {
			wipe(encoded)
			return nil, false, err
		}
		changed = true
	}
	rewrote, err := reencrypt(filepath.Join(dir, vault.File), keys)
	if err != nil {
		wipe(encoded)
		return nil, changed, err
	}
	return encoded, changed || rewrote, nil
}

func prependKey(encoded []byte) ([]byte, error) {
	pq, err := Generate()
	if err != nil {
		return nil, err
	}
	defer wipe(pq)
	rest := bytes.TrimSpace(encoded)
	out := make([]byte, 0, len(pq)+1+len(rest))
	return append(append(append(out, pq...), '\n'), rest...), nil
}

// Reencrypt rewrites the vault in dir to the primary key of encoded, an
// identity as Migrate returns it, unless that key alone already opens
// it, and reports whether it wrote. A caller runs it after Migrate when
// a daemon may have written the vault with the old key in between.
func Reencrypt(dir string, encoded []byte) (bool, error) {
	keys, err := Parse(encoded)
	if err != nil {
		return false, err
	}
	unlock, err := lock(dir)
	if err != nil {
		return false, err
	}
	defer unlock()
	return reencrypt(filepath.Join(dir, vault.File), keys)
}

// reencrypt rewrites the vault to the primary key unless that key alone
// already opens it. The caller holds the lock.
func reencrypt(path string, k *Keys) (bool, error) {
	v, err := vault.Read(path, k.Identities()[0])
	if err == nil {
		vault.Wipe(v, nil)
		return false, nil
	}
	if !errors.Is(err, vault.ErrWrongIdentity) {
		return false, err
	}
	if v, err = vault.Read(path, k.Identities()...); err != nil {
		return false, err
	}
	defer vault.Wipe(v, nil)
	return true, vault.Write(path, k.Recipient(), v)
}
