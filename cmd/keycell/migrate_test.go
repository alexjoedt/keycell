package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/alexjoedt/keycell/internal/identity"
	"github.com/alexjoedt/keycell/internal/vault"
)

// legacy replaces d's identity and vault with an X25519 identity.age
// (passphrase "pw") and a vault holding one secret, as keycell wrote them
// before the post-quantum switch.
func legacy(t *testing.T, d *testDaemon) {
	t.Helper()
	id, err := age.GenerateX25519Identity() //nolint:staticcheck // legacy key on purpose
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New()
	v.Secrets["api/prod"] = &vault.Secret{Kind: "token", Value: []byte("tok")}
	if err := vault.Write(filepath.Join(d.dataDir, vault.File), id.Recipient(), v); err != nil {
		t.Fatal(err)
	}
	if err := identity.WritePlain(filepath.Join(d.dataDir, identity.PlainFile), []byte(id.String())); err != nil {
		t.Fatal(err)
	}
	encrypt(t, d, "pw")
}

func TestMigrate(t *testing.T) {
	d := startDaemon(t)
	legacy(t, d)

	code, _, errOut, _ := unlockCLI(t, d, []string{"pw"}, "--for", "2h")
	if code != 0 || !strings.Contains(errOut, legacyHint) {
		t.Fatalf("legacy unlock: exit %d, stderr %q", code, errOut)
	}

	code, out, errOut := execCLI(t, d.socket, d.dataDir, (&setupPrompt{answers: []string{"x", "pw"}}).read, "migrate")
	if code != 0 || errOut != "keycell: wrong passphrase, try again\n" {
		t.Fatalf("migrate: exit %d, stderr %q", code, errOut)
	}
	if !strings.Contains(out, "migrated to a post-quantum identity") || !strings.Contains(out, "daemon: unlocked, locks in ") {
		t.Errorf("stdout %q", out)
	}
	if _, got, _ := d.secrets(t, "", "get", "api/prod"); got != "tok" {
		t.Errorf("get after migrate: %q", got)
	}

	enc, err := identity.Load(d.dataDir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Parse(enc)
	if err != nil {
		t.Fatal(err)
	}
	if !keys.PostQuantum() {
		t.Fatal("identity on disk is not post-quantum")
	}
	if _, err := vault.Read(filepath.Join(d.dataDir, vault.File), keys.Identities()[0]); err != nil {
		t.Fatalf("vault not encrypted to the new key: %v", err)
	}

	code, out, _ = execCLI(t, d.socket, d.dataDir, (&setupPrompt{answers: []string{"pw"}}).read, "migrate")
	if code != 0 || !strings.HasPrefix(out, "already post-quantum\n") {
		t.Errorf("second migrate: exit %d, stdout %q", code, out)
	}

	if code, _, _ := d.exec(t, "lock"); code != 0 {
		t.Fatal("lock failed")
	}
	code, _, errOut, _ = unlockCLI(t, d, []string{"pw"})
	if code != 0 || errOut != "" {
		t.Errorf("unlock after migrate: exit %d, stderr %q", code, errOut)
	}
}

func TestMigrateDaemonLocked(t *testing.T) {
	d := startDaemon(t)
	legacy(t, d)
	code, out, _ := execCLI(t, d.socket, d.dataDir, (&setupPrompt{answers: []string{"pw"}}).read, "migrate")
	if code != 0 || strings.Contains(out, "daemon:") {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	if !d.locked(t) {
		t.Fatal("a locked daemon was unlocked")
	}
}

func TestMigrateNoDaemon(t *testing.T) {
	dir := t.TempDir()
	if err := identity.Init(dir, nil); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := execCLI(t, filepath.Join(t.TempDir(), "none.sock"), dir, (&setupPrompt{}).read, "migrate")
	if code != 0 || out != "already post-quantum\n" || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// duringMigrate runs before and after around the identity rewrite of
// the next migrate, where another client could act on the daemon.
func duringMigrate(t *testing.T, before, after func()) {
	t.Helper()
	orig := migrateIdentity
	t.Cleanup(func() { migrateIdentity = orig })
	migrateIdentity = func(dir string, pass []byte) ([]byte, bool, error) {
		before()
		next, changed, err := orig(dir, pass)
		after()
		return next, changed, err
	}
}

func TestMigrateUnlockedDuringRewrite(t *testing.T) {
	d := startDaemon(t)
	legacy(t, d)
	old, err := identity.Load(d.dataDir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	d.identity = old
	duringMigrate(t, func() { d.unlock(t, time.Hour) }, func() {})

	code, out, errOut := execCLI(t, d.socket, d.dataDir, (&setupPrompt{answers: []string{"pw"}}).read, "migrate")
	if code != 0 || !strings.Contains(out, "daemon: unlocked, locks in ") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, got, errOut := d.secrets(t, "", "get", "api/prod"); code != 0 || got != "tok" {
		t.Errorf("get with the daemon's identity: exit %d, %q, stderr %q", code, got, errOut)
	}
}

func TestMigrateVaultWrittenBack(t *testing.T) {
	d := startDaemon(t)
	legacy(t, d)
	old, err := identity.Load(d.dataDir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	oldKeys, err := identity.Parse(old)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.dataDir, vault.File)
	duringMigrate(t, func() {}, func() {
		v := vault.New()
		v.Secrets["late"] = &vault.Secret{Kind: "token", Value: []byte("written with the old key")}
		if err := vault.Write(path, oldKeys.Recipient(), v); err != nil {
			t.Fatal(err)
		}
	})

	code, _, errOut := execCLI(t, d.socket, d.dataDir, (&setupPrompt{answers: []string{"pw"}}).read, "migrate")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	enc, err := identity.Load(d.dataDir, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := identity.Parse(enc)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Read(path, keys.Identities()[0])
	if err != nil {
		t.Fatalf("vault not on the new key: %v", err)
	}
	if v.Secrets["late"] == nil {
		t.Error("the write made with the old key is gone")
	}
}
