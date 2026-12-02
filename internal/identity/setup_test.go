package identity

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"

	"github.com/alexjoedt/keycell/internal/vault"
)

func TestInit(t *testing.T) {
	t.Run("encrypted", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "data")
		pass := []byte("correct horse")
		must(t, Init(dir, bytes.Clone(pass)))
		st, err := os.Stat(dir)
		must(t, err)
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %o", st.Mode().Perm())
		}
		if form, _ := Detect(dir); form != FormEncrypted {
			t.Fatalf("form %s", form)
		}
		assertVault(t, dir, bytes.Clone(pass))
	})
	t.Run("plain", func(t *testing.T) {
		dir := t.TempDir()
		must(t, Init(dir, nil))
		if form, _ := Detect(dir); form != FormPlain {
			t.Fatalf("form %s", form)
		}
		assertVault(t, dir, nil)
	})
	t.Run("wipes passphrase", func(t *testing.T) {
		pass := []byte("correct horse")
		must(t, Init(t.TempDir(), pass))
		if !bytes.Equal(pass, make([]byte, len(pass))) {
			t.Fatal("passphrase not wiped")
		}
	})
	t.Run("empty passphrase refused", func(t *testing.T) {
		if err := Init(t.TempDir(), []byte{}); err == nil {
			t.Fatal("empty passphrase accepted")
		}
	})

	occupied := []struct {
		name  string
		setup func(dir string)
	}{
		{"identity.age", func(d string) { must(t, Init(d, []byte("x"))) }},
		{"identity.txt", func(d string) { must(t, Init(d, nil)) }},
		{"vault only", func(d string) { must(t, os.WriteFile(filepath.Join(d, vault.File), []byte("x"), 0o600)) }},
		{"both identities", func(d string) {
			must(t, os.WriteFile(filepath.Join(d, PlainFile), []byte("x"), 0o600))
			must(t, os.WriteFile(filepath.Join(d, EncryptedFile), []byte("x"), 0o600))
		}},
	}
	for _, tt := range occupied {
		t.Run("occupied "+tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(dir)
			before := snapshot(t, dir)
			if err := Init(dir, []byte("y")); !errors.Is(err, ErrExists) {
				t.Fatalf("got %v, want ErrExists", err)
			}
			if after := snapshot(t, dir); !equalSnapshot(before, after) {
				t.Fatal("occupied directory was modified")
			}
		})
	}
}

func TestChangePassphrase(t *testing.T) {
	dir := t.TempDir()
	must(t, Init(dir, []byte("old")))
	before := snapshot(t, dir)

	if err := ChangePassphrase(dir, []byte("wrong"), []byte("new")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("got %v, want ErrWrongPassphrase", err)
	}
	if !equalSnapshot(before, snapshot(t, dir)) {
		t.Fatal("wrong passphrase modified files")
	}

	must(t, ChangePassphrase(dir, []byte("old"), []byte("new")))
	if _, err := Load(dir, []byte("old")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase still works: %v", err)
	}
	assertVault(t, dir, []byte("new"))
	if !exists(filepath.Join(dir, EncryptedFile+".bak")) {
		t.Fatal("no .bak generation")
	}

	plain := t.TempDir()
	must(t, Init(plain, nil))
	if err := ChangePassphrase(plain, nil, []byte("new")); !errors.Is(err, ErrWrongForm) {
		t.Fatalf("plain form: got %v, want ErrWrongForm", err)
	}
}

func TestSetRemovePassphrase(t *testing.T) {
	dir := t.TempDir()
	must(t, Init(dir, nil))

	if err := RemovePassphrase(dir, nil); !errors.Is(err, ErrWrongForm) {
		t.Fatalf("remove on plain: got %v, want ErrWrongForm", err)
	}
	must(t, SetPassphrase(dir, []byte("pass")))
	if form, _ := Detect(dir); form != FormEncrypted {
		t.Fatalf("form %s after set", form)
	}
	assertVault(t, dir, []byte("pass"))

	if err := SetPassphrase(dir, []byte("again")); !errors.Is(err, ErrWrongForm) {
		t.Fatalf("set on encrypted: got %v, want ErrWrongForm", err)
	}
	if err := RemovePassphrase(dir, []byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("got %v, want ErrWrongPassphrase", err)
	}
	if form, _ := Detect(dir); form != FormEncrypted {
		t.Fatalf("form %s after failed remove", form)
	}
	must(t, RemovePassphrase(dir, []byte("pass")))
	if form, _ := Detect(dir); form != FormPlain {
		t.Fatalf("form %s after remove", form)
	}
	assertVault(t, dir, nil)
}

func TestFormChangeAbort(t *testing.T) {
	dir := t.TempDir()
	must(t, Init(dir, nil))
	injected := errors.New("injected")
	removeFile = func(string) error { return injected }
	t.Cleanup(func() { removeFile = os.Remove })

	if err := SetPassphrase(dir, []byte("pass")); !errors.Is(err, injected) {
		t.Fatalf("got %v, want injected error", err)
	}
	for _, name := range []string{PlainFile, EncryptedFile} {
		if !exists(filepath.Join(dir, name)) {
			t.Fatalf("%s missing after abort", name)
		}
	}
	if _, err := Load(dir, []byte("pass")); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("got %v, want ErrAmbiguous", err)
	}
}

// assertVault proves the identity in dir opens the vault written there.
func assertVault(t *testing.T, dir string, pass []byte) {
	t.Helper()
	encoded, err := Load(dir, pass)
	must(t, err)
	id, err := Parse(encoded)
	must(t, err)
	v, err := vault.Read(filepath.Join(dir, vault.File), id.Identities()...)
	must(t, err)
	if v.Version != vault.Version || len(v.Secrets) != 0 {
		t.Fatalf("unexpected vault: %+v", v)
	}
}

func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	out := map[string][]byte{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		must(t, err)
		out[e.Name()] = b
	}
	return out
}

func equalSnapshot(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !bytes.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// legacyDir sets up an X25519 identity in the given form and a vault
// with one secret encrypted to it, as keycell wrote them before the
// post-quantum switch.
func legacyDir(t *testing.T, pass []byte) (dir, legacy string) {
	t.Helper()
	dir = t.TempDir()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // legacy key on purpose
	must(t, err)
	if pass == nil {
		must(t, WritePlain(filepath.Join(dir, PlainFile), []byte(id.String())))
	} else {
		must(t, WriteEncrypted(filepath.Join(dir, EncryptedFile), []byte(id.String()), pass))
	}
	v := vault.New()
	v.Secrets["github/token"] = &vault.Secret{Kind: "git-credential", Value: []byte("ghp_secret")}
	must(t, vault.Write(filepath.Join(dir, vault.File), id.Recipient(), v))
	return dir, id.String()
}

func TestMigrate(t *testing.T) {
	for _, pass := range [][]byte{[]byte("correct horse"), nil} {
		t.Run(fmt.Sprintf("passphrase=%v", pass != nil), func(t *testing.T) {
			dir, legacy := legacyDir(t, pass)
			arg := bytes.Clone(pass)
			next, changed, err := Migrate(dir, arg)
			must(t, err)
			if !changed {
				t.Fatal("legacy identity reported unchanged")
			}
			if arg != nil && !bytes.Equal(arg, make([]byte, len(arg))) {
				t.Fatal("passphrase not wiped")
			}

			onDisk, err := Load(dir, bytes.Clone(pass))
			must(t, err)
			if !bytes.Equal(onDisk, next) {
				t.Fatal("returned identity differs from the file")
			}
			keys, err := Parse(onDisk)
			must(t, err)
			if !keys.PostQuantum() || len(keys.Identities()) != 2 {
				t.Fatalf("pq=%v keys=%d", keys.PostQuantum(), len(keys.Identities()))
			}
			if !bytes.HasSuffix(onDisk, []byte("\n"+legacy)) {
				t.Fatal("legacy key not kept")
			}

			v, err := vault.Read(filepath.Join(dir, vault.File), keys.Identities()[0])
			must(t, err)
			if got := string(v.Secrets["github/token"].Value); got != "ghp_secret" {
				t.Fatalf("secret %q", got)
			}
			if _, err := vault.Read(filepath.Join(dir, vault.File+".bak"), keys.Identities()...); err != nil {
				t.Fatalf("pre-migration backup no longer opens: %v", err)
			}

			before := snapshot(t, dir)
			if _, changed, err := Migrate(dir, bytes.Clone(pass)); err != nil || changed {
				t.Fatalf("second run: changed=%v err=%v", changed, err)
			}
			if !equalSnapshot(before, snapshot(t, dir)) {
				t.Fatal("second run touched files")
			}
		})
	}

	t.Run("resumes after abort before vault write", func(t *testing.T) {
		dir, legacy := legacyDir(t, nil)
		pq, err := Generate()
		must(t, err)
		must(t, WritePlain(filepath.Join(dir, PlainFile), []byte(string(pq)+"\n"+legacy)))

		next, changed, err := Migrate(dir, nil)
		must(t, err)
		if !changed {
			t.Fatal("vault not rewritten")
		}
		if !bytes.HasPrefix(next, pq) {
			t.Fatal("primary key replaced instead of reused")
		}
		keys, err := Parse(next)
		must(t, err)
		if _, err := vault.Read(filepath.Join(dir, vault.File), keys.Identities()[0]); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("wrong passphrase changes nothing", func(t *testing.T) {
		dir, _ := legacyDir(t, []byte("correct horse"))
		before := snapshot(t, dir)
		if _, _, err := Migrate(dir, []byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
			t.Fatalf("got %v", err)
		}
		if !equalSnapshot(before, snapshot(t, dir)) {
			t.Fatal("files changed")
		}
	})

	t.Run("fresh identity is already post-quantum", func(t *testing.T) {
		dir := t.TempDir()
		must(t, Init(dir, nil))
		if _, changed, err := Migrate(dir, nil); err != nil || changed {
			t.Fatalf("changed=%v err=%v", changed, err)
		}
	})

	t.Run("no identity", func(t *testing.T) {
		if _, _, err := Migrate(t.TempDir(), nil); !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestBusy(t *testing.T) {
	pass := []byte("correct horse")
	initDir := func(pass []byte) func(*testing.T) string {
		return func(t *testing.T) string {
			dir := t.TempDir()
			must(t, Init(dir, bytes.Clone(pass)))
			return dir
		}
	}
	legacy := func(t *testing.T) string {
		dir, _ := legacyDir(t, nil)
		return dir
	}
	tests := []struct {
		name  string
		setup func(*testing.T) string
		call  func(dir string) error
	}{
		{"Init", func(t *testing.T) string { return t.TempDir() }, func(dir string) error {
			return Init(dir, nil)
		}},
		{"ChangePassphrase", initDir(pass), func(dir string) error {
			return ChangePassphrase(dir, bytes.Clone(pass), []byte("next"))
		}},
		{"SetPassphrase", initDir(nil), func(dir string) error {
			return SetPassphrase(dir, bytes.Clone(pass))
		}},
		{"RemovePassphrase", initDir(pass), func(dir string) error {
			return RemovePassphrase(dir, bytes.Clone(pass))
		}},
		{"Migrate", legacy, func(dir string) error {
			_, _, err := Migrate(dir, nil)
			return err
		}},
		{"Reencrypt", legacy, func(dir string) error {
			encoded, err := Load(dir, nil)
			if err != nil {
				return err
			}
			_, err = Reencrypt(dir, encoded)
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := tt.setup(t)
			before := snapshot(t, dir)
			unlock, err := lock(dir)
			must(t, err)
			if err := tt.call(dir); !errors.Is(err, ErrBusy) {
				t.Fatalf("with the lock held: got %v", err)
			}
			if !equalSnapshot(before, snapshot(t, dir)) {
				t.Fatal("files changed with the lock held")
			}
			unlock()
			must(t, tt.call(dir))
		})
	}
}
