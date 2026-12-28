package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mapGetenv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestStoreDirResolution(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	// Create ~/.password-store to prove bpass never probes it.
	if err := os.MkdirAll(filepath.Join(home, ".password-store"), 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "BPASS_STORE_DIR wins",
			env: map[string]string{
				"HOME":               home,
				"BPASS_STORE_DIR":    "/custom/bpass",
				"PASSWORD_STORE_DIR": "/custom/pass",
				"XDG_DATA_HOME":      "/custom/xdg",
			},
			want: "/custom/bpass",
		},
		{
			name: "PASSWORD_STORE_DIR second",
			env: map[string]string{
				"HOME":               home,
				"PASSWORD_STORE_DIR": "/custom/pass",
				"XDG_DATA_HOME":      "/custom/xdg",
			},
			want: "/custom/pass",
		},
		{
			name: "absolute XDG_DATA_HOME third",
			env: map[string]string{
				"HOME":          home,
				"XDG_DATA_HOME": "/custom/xdg",
			},
			want: "/custom/xdg/gopass/stores/root",
		},
		{
			name: "relative XDG_DATA_HOME ignored",
			env: map[string]string{
				"HOME":          home,
				"XDG_DATA_HOME": "relative/xdg",
			},
			want: filepath.Join(home, ".local", "share", "gopass", "stores", "root"),
		},
		{
			name: "default skips ~/.password-store",
			env:  map[string]string{"HOME": home},
			want: filepath.Join(home, ".local", "share", "gopass", "stores", "root"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &app{getenv: mapGetenv(tc.env)}
			got, err := a.storeDir()
			if err != nil {
				t.Fatalf("storeDir() error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("storeDir() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIdentityFileResolution(t *testing.T) {
	t.Parallel()
	home := t.TempDir()

	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "BPASS_IDENTITY_FILE wins",
			env: map[string]string{
				"HOME":                home,
				"BPASS_IDENTITY_FILE": "/custom/id",
				"XDG_CONFIG_HOME":     "/custom/cfg",
			},
			want: "/custom/id",
		},
		{
			name: "absolute XDG_CONFIG_HOME second",
			env: map[string]string{
				"HOME":            home,
				"XDG_CONFIG_HOME": "/custom/cfg",
			},
			want: "/custom/cfg/gopass/age/identities",
		},
		{
			name: "relative XDG_CONFIG_HOME ignored",
			env: map[string]string{
				"HOME":            home,
				"XDG_CONFIG_HOME": "rel/cfg",
			},
			want: filepath.Join(home, ".config", "gopass", "age", "identities"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := &app{getenv: mapGetenv(tc.env)}
			got, err := a.identityFile()
			if err != nil {
				t.Fatalf("identityFile() error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("identityFile() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateSecretName(t *testing.T) {
	t.Parallel()
	valid := []string{
		"foo",
		"work/email",
		"a/b/c/token-1_2.txt",
		"service/account@example.com",
		"unicode/cle-secrete",
	}
	for _, name := range valid {
		if err := validateSecretName(name); err != nil {
			t.Errorf("validateSecretName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		"/",
		"/foo",
		"foo/",
		"a//b",
		`a\b`,
		"foo\x00bar",
		"foo\nbar",
		"foo\tbar",
		"foo\u202ebar",
		"C:foo",
		"c:dir/foo",
		".",
		"..",
		"a/../b",
		"a/./b",
		".git",
		"sub/.git/config",
		".age-recipients",
		"sub/.age-recipients",
		".gitignore",
		".gitattributes",
		".hidden",
		"dir/.hidden",
		"-flag",
		"dir/-flag",
		"foo.",
		"foo ",
		"dir./foo",
		"dir /foo",
		"config",
		"CONFIG",
		"dir/config.worktree",
		"_fossil_",
		"_FOSSIL_",
		"git~1",
		"GIT~9",
		"gi1a2b~1",
		"dir/jj~2",
		"con",
		"CON.txt",
		"prn",
		"aux:stream",
		"nul",
		"com1",
		"COM9.age",
		"lpt1",
		"lpt9",
	}
	for _, name := range invalid {
		if err := validateSecretName(name); err == nil {
			t.Errorf("validateSecretName(%q) expected error, got nil", name)
		}
	}
}

func TestValidatePrefix(t *testing.T) {
	t.Parallel()
	if got, err := validatePrefix(""); err != nil || got != "" {
		t.Fatalf("empty prefix: got (%q, %v)", got, err)
	}
	if got, err := validatePrefix("work/"); err != nil || got != "work" {
		t.Fatalf("trailing slash prefix: got (%q, %v)", got, err)
	}
	for _, bad := range []string{"/", "a//b", "../work", ".git", "work//"} {
		if _, err := validatePrefix(bad); err == nil {
			t.Errorf("validatePrefix(%q) expected error", bad)
		}
	}
}

func TestResolveSecretPathSymlinkDefenses(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := t.TempDir()

	// Symlinked directory pointing outside store.
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveSecretPath(root, "escape/secret"); err == nil {
		t.Fatal("expected symlink parent dir to be refused")
	}

	// Symlinked directory pointing inside store (.git).
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".git"), filepath.Join(root, "evil")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveSecretPath(root, "evil/hook"); err == nil {
		t.Fatal("expected internal symlink dir to be refused")
	}

	// Symlinked secret file.
	if err := os.Symlink(filepath.Join(outside, "target"), filepath.Join(root, "link.age")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveSecretPath(root, "link"); err == nil {
		t.Fatal("expected symlink target file to be refused")
	}

	// Symlinked store root itself should be canonicalized and allowed.
	storeLink := filepath.Join(t.TempDir(), "store-link")
	if err := os.Symlink(root, storeLink); err != nil {
		t.Fatal(err)
	}
	abs, rel, err := resolveSecretPath(storeLink, "newdir/ok")
	if err != nil {
		t.Fatalf("symlinked store root failed: %v", err)
	}
	if rel != "newdir/ok.age" || !strings.HasSuffix(abs, filepath.Join("newdir", "ok.age")) {
		t.Fatalf("unexpected resolved paths: abs=%q rel=%q", abs, rel)
	}
}

func TestCheckNoSubdirRecipients(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".age-recipients"), []byte("root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "team")
	if err := os.MkdirAll(filepath.Join(sub, "deep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, ".age-recipients"), []byte("sub\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := checkNoSubdirRecipients(root, "rootsecret"); err != nil {
		t.Fatalf("root secret should be allowed: %v", err)
	}
	if err := checkNoSubdirRecipients(root, "other/secret"); err != nil {
		t.Fatalf("unrelated subdir should be allowed: %v", err)
	}
	if err := checkNoSubdirRecipients(root, "team/secret"); err == nil {
		t.Fatal("expected error for direct child of subdir .age-recipients")
	}
	if err := checkNoSubdirRecipients(root, "team/deep/secret"); err == nil {
		t.Fatal("expected error for nested child of subdir .age-recipients")
	}
}

func TestWriteFileAtomicAndPrune(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.age")

	if err := writeFileAtomic(target, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %04o, want 0600", fi.Mode().Perm())
	}

	// Refuse overwriting a symlink.
	link := filepath.Join(dir, "sym.age")
	if err = os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err = writeFileAtomic(link, []byte("evil")); err == nil {
		t.Fatal("expected error overwriting symlink")
	}

	// Prune empty parent directories up to root without deleting root.
	nested := filepath.Join(dir, "a", "b", "c", "s.age")
	if err = os.MkdirAll(filepath.Dir(nested), 0o700); err != nil {
		t.Fatal(err)
	}
	pruneEmptyDirs(dir, nested)
	if _, statErr := os.Stat(filepath.Join(dir, "a")); !os.IsNotExist(statErr) {
		t.Fatalf("expected nested empty dirs to be removed, stat err=%v", statErr)
	}
	if _, statErr := os.Stat(dir); statErr != nil {
		t.Fatalf("store root must not be removed: %v", statErr)
	}
}

func TestResolveSecretPathCaseCollisionCrossPlatform(t *testing.T) {
	t.Parallel()
	store := t.TempDir()
	if err := os.WriteFile(filepath.Join(store, "email.age"), []byte("ct"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(store, "work"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "work", "sub.age"), []byte("ct"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Leaf and directory case collisions must fail unconditionally on both macOS and Linux.
	for _, bad := range []string{"EMAIL", "Work/other", "work/SUB"} {
		if _, _, err := resolveSecretPath(store, bad); err == nil || !strings.Contains(err.Error(), "differs only in case") {
			t.Fatalf("resolveSecretPath(%q): expected case collision error, got %v", bad, err)
		}
	}

	// A directory sharing a secret's base name ("email/" next to "email.age") is allowed.
	if _, _, err := resolveSecretPath(store, "email/nested"); err != nil {
		t.Fatalf("email/nested next to email.age should be allowed: %v", err)
	}

	// On case-sensitive filesystems, pre-existing colliding files must remain readable (no lockout).
	probe := t.TempDir()
	if err := os.WriteFile(filepath.Join(probe, "a"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Lstat(filepath.Join(probe, "A")); os.IsNotExist(statErr) {
		if err := os.WriteFile(filepath.Join(store, "dup.age"), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(store, "DUP.age"), []byte("2"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, okName := range []string{"dup", "DUP"} {
			if _, _, err := resolveSecretPath(store, okName); err != nil {
				t.Fatalf("pre-existing %q on case-sensitive FS must remain accessible: %v", okName, err)
			}
		}
	}
}

func TestResolveSecretArg(t *testing.T) {
	t.Parallel()

	type caseSpec struct {
		name      string
		setup     func(t *testing.T, root string)
		arg       string
		wantCanon string
		wantRel   string
		wantErr   string
	}

	writeFile := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("ct"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cases := []caseSpec{
		{
			name:      "reserved stripped name keeps existing double-age accessible (config)",
			setup:     func(t *testing.T, root string) { writeFile(t, filepath.Join(root, "config.age.age")) },
			arg:       "config.age",
			wantCanon: "config.age",
			wantRel:   "config.age.age",
		},
		{
			name:      "reserved short VCS stripped name keeps existing double-age accessible (git~1)",
			setup:     func(t *testing.T, root string) { writeFile(t, filepath.Join(root, "git~1.age.age")) },
			arg:       "git~1.age",
			wantCanon: "git~1.age",
			wantRel:   "git~1.age.age",
		},
		{
			name:      "trailing dot stripped name keeps existing double-age accessible (foo..age)",
			setup:     func(t *testing.T, root string) { writeFile(t, filepath.Join(root, "foo..age.age")) },
			arg:       "foo..age",
			wantCanon: "foo..age",
			wantRel:   "foo..age.age",
		},
		{
			name: "case-colliding sibling keeps existing double-age accessible (Foo.age + foo.age.age)",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(root, "Foo.age"))
				writeFile(t, filepath.Join(root, "foo.age.age"))
			},
			arg:       "foo.age",
			wantCanon: "foo.age",
			wantRel:   "foo.age.age",
		},
		{
			name: "directory foo.age/ keeps existing foo.age.age accessible",
			setup: func(t *testing.T, root string) {
				if err := os.MkdirAll(filepath.Join(root, "foo.age"), 0o700); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(root, "foo.age.age"))
			},
			arg:       "foo.age",
			wantCanon: "foo.age",
			wantRel:   "foo.age.age",
		},
		{
			name: "both exist: plain foo resolves to foo.age",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(root, "foo.age"))
				writeFile(t, filepath.Join(root, "foo.age.age"))
			},
			arg:       "foo",
			wantCanon: "foo",
			wantRel:   "foo.age",
		},
		{
			name: "both exist: foo.age fails closed with both disambiguation hints",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(root, "foo.age"))
				writeFile(t, filepath.Join(root, "foo.age.age"))
			},
			arg:     "foo.age",
			wantErr: `both foo.age and foo.age.age exist; use "foo" or "foo.age.age"`,
		},
		{
			name: "both exist: foo.age.age resolves to foo.age.age",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(root, "foo.age"))
				writeFile(t, filepath.Join(root, "foo.age.age"))
			},
			arg:       "foo.age.age",
			wantCanon: "foo.age",
			wantRel:   "foo.age.age",
		},
		{
			name: "both exist in subdir: dir/foo.age fails closed with subdir hints",
			setup: func(t *testing.T, root string) {
				writeFile(t, filepath.Join(root, "dir", "foo.age"))
				writeFile(t, filepath.Join(root, "dir", "foo.age.age"))
			},
			arg:     "dir/foo.age",
			wantErr: `both dir/foo.age and dir/foo.age.age exist; use "dir/foo" or "dir/foo.age.age"`,
		},
		{
			name:      "existing uppercase .AGE secret remains accessible via foo.AGE",
			setup:     func(t *testing.T, root string) { writeFile(t, filepath.Join(root, "foo.AGE.age")) },
			arg:       "foo.AGE",
			wantCanon: "foo.AGE",
			wantRel:   "foo.AGE.age",
		},
		{
			name:      "existing bar.age accessed via bar.age resolves to bar",
			setup:     func(t *testing.T, root string) { writeFile(t, filepath.Join(root, "bar.age")) },
			arg:       "bar.age",
			wantCanon: "bar",
			wantRel:   "bar.age",
		},
		{
			name:      "nonexistent new.age resolves to new",
			setup:     func(*testing.T, string) {},
			arg:       "new.age",
			wantCanon: "new",
			wantRel:   "new.age",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tc.setup(t, root)
			canon, _, rel, err := resolveSecretArg(root, tc.arg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("resolveSecretArg(%q) err = %v, want substring %q", tc.arg, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveSecretArg(%q) unexpected error: %v", tc.arg, err)
			}
			if canon != tc.wantCanon || rel != tc.wantRel {
				t.Fatalf("resolveSecretArg(%q) = (%q, %q), want (%q, %q)", tc.arg, canon, rel, tc.wantCanon, tc.wantRel)
			}
		})
	}
}
