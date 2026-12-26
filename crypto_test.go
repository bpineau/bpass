package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"filippo.io/age"
)

func TestScryptConstantsInvariant(t *testing.T) {
	t.Parallel()
	if scryptMaxWorkFactor < scryptWorkFactor {
		t.Fatalf("scryptMaxWorkFactor (%d) < scryptWorkFactor (%d)", scryptMaxWorkFactor, scryptWorkFactor)
	}
}

func TestEncryptDecryptSecretAndIntegrity(t *testing.T) {
	t.Parallel()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	payloads := [][]byte{
		{},
		[]byte("no-trailing-newline"),
		[]byte("line1\r\nline2\nutf8: cafe\n"),
		bytes.Repeat([]byte("A"), 150*1024), // multi-chunk (>64 KiB)
	}
	for i, want := range payloads {
		ct, encErr := encryptSecret(want, []*age.HybridRecipient{id.Recipient()})
		if encErr != nil {
			t.Fatalf("case %d encryptSecret: %v", i, encErr)
		}
		got, decErr := decryptSecret(ct, []*age.HybridIdentity{id})
		if decErr != nil {
			t.Fatalf("case %d decryptSecret: %v", i, decErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d mismatch: len(got)=%d len(want)=%d", i, len(got), len(want))
		}
	}

	// Wrong identity -> errNoMatchingIdentity.
	ct, err := encryptSecret([]byte("secret"), []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decryptSecret(ct, []*age.HybridIdentity{other}); !errors.Is(err, errNoMatchingIdentity) {
		t.Fatalf("wrong identity err = %v, want errNoMatchingIdentity", err)
	}

	// Truncated & corrupted multi-chunk payload must fail (EOF authentication).
	bigCT, err := encryptSecret(bytes.Repeat([]byte("B"), 100*1024), []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decryptSecret(bigCT[:len(bigCT)-10], []*age.HybridIdentity{id}); !errors.Is(err, errInvalidAgeFile) {
		t.Fatalf("truncated ct err = %v, want errInvalidAgeFile", err)
	}
	corrupted := slices.Clone(bigCT)
	corrupted[len(corrupted)-5] ^= 0xff
	if _, err = decryptSecret(corrupted, []*age.HybridIdentity{id}); !errors.Is(err, errInvalidAgeFile) {
		t.Fatalf("corrupted ct err = %v, want errInvalidAgeFile", err)
	}
	withTrailing := append(slices.Clone(bigCT), 'x')
	if _, err = decryptSecret(withTrailing, []*age.HybridIdentity{id}); !errors.Is(err, errInvalidAgeFile) {
		t.Fatalf("trailing garbage err = %v, want errInvalidAgeFile", err)
	}
}

func TestErrorScrubbingNoSecretLeak(t *testing.T) {
	t.Parallel()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	// Plaintext accidentally stored instead of ciphertext must never leak in error.
	secretPlain := []byte("TOP_SECRET_PASSWORD_99999\n")
	if _, err = decryptSecret(secretPlain, []*age.HybridIdentity{id}); err == nil || strings.Contains(err.Error(), "TOP_SECRET") {
		t.Fatalf("decryptSecret leaked plaintext or succeeded: %v", err)
	}
	if _, err = decryptIdentityBytes(secretPlain, []byte("pw")); err == nil || strings.Contains(err.Error(), "TOP_SECRET") {
		t.Fatalf("decryptIdentityBytes leaked plaintext or succeeded: %v", err)
	}
	if _, err = probeStanzaTypes(secretPlain); err == nil || strings.Contains(err.Error(), "TOP_SECRET") {
		t.Fatalf("probeStanzaTypes leaked plaintext or succeeded: %v", err)
	}

	// Private key accidentally placed in .age-recipients must never be echoed.
	privLine := id.String()
	if _, err = parseRecipientsFile([]byte(privLine + "\n")); err == nil || strings.Contains(err.Error(), "AGE-SECRET-KEY") {
		t.Fatalf("parseRecipientsFile leaked private key or succeeded: %v", err)
	}

	// Malformed age1pq1 line must not echo the raw recipient string.
	badPQ := "age1pq1thisisnotvalidbech32secretmarker"
	if _, err = parseRecipientsFile([]byte(badPQ + "\n")); err == nil || strings.Contains(err.Error(), "secretmarker") {
		t.Fatalf("parseRecipientsFile leaked raw input or succeeded: %v", err)
	}

	// Malformed private identity line must not echo the raw identity string.
	badID := "AGE-SECRET-KEY-PQ-1CORRUPTMARKER12345"
	if _, err = parsePQIdentities([]byte(badID + "\n")); err == nil || strings.Contains(err.Error(), "CORRUPTMARKER") {
		t.Fatalf("parsePQIdentities leaked raw input or succeeded: %v", err)
	}
}

func TestParseRecipientsFileStrict(t *testing.T) {
	t.Parallel()
	id1, _ := age.GenerateHybridIdentity()
	id2, _ := age.GenerateHybridIdentity()
	const sampleClassicRecipient = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

	valid := "# header comment\r\n\r\n" + id1.Recipient().String() + "\r\n# second\n" + id2.Recipient().String() + "\n"
	recs, err := parseRecipientsFile([]byte(valid))
	if err != nil {
		t.Fatalf("valid recipients failed: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d recipients, want 2", len(recs))
	}

	// Written format has bare age1pq1 lines, no inline comments.
	formatted := formatRecipientsFile(recs)
	if strings.Contains(string(formatted), "#") {
		t.Fatalf("formatted recipients must not contain comments: %q", string(formatted))
	}

	badCases := map[string]string{
		"empty":          "\n# only comments\n",
		"x25519":         sampleClassicRecipient + "\n",
		"ssh":            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey\n",
		"inline comment": id1.Recipient().String() + " # inline\n",
		"leading dash":   "-" + id1.Recipient().String() + "\n",
		"duplicate":      id1.Recipient().String() + "\n" + id1.Recipient().String() + "\n",
		"control char":   id1.Recipient().String() + "\x07\n",
		"bidi char":      id1.Recipient().String() + "\u202e\n",
		"bare CR":        id1.Recipient().String() + "\rfoo\n",
	}
	for name, content := range badCases {
		if _, parseErr := parseRecipientsFile([]byte(content)); parseErr == nil {
			t.Errorf("case %q: expected error, got nil", name)
		}
	}
}

func TestParsePQIdentitiesAndExactMatch(t *testing.T) {
	t.Parallel()
	pq1, _ := age.GenerateHybridIdentity()
	pq2, _ := age.GenerateHybridIdentity()
	const sampleClassicIdentity = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

	// Ignores comments, blank lines, and non-PQ keys; accepts gopass '|' suffix.
	raw := strings.Join([]string{
		"# comment",
		"",
		sampleClassicIdentity,
		pq1.String() + "|" + pq1.Recipient().String(),
		pq2.String(),
	}, "\n")
	ids, err := parsePQIdentities([]byte(raw))
	if err != nil {
		t.Fatalf("parsePQIdentities failed: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("got %d PQ identities, want 2", len(ids))
	}

	// Only classic identity -> fail.
	if _, err = parsePQIdentities([]byte(sampleClassicIdentity + "\n")); err == nil {
		t.Fatal("expected failure when zero PQ identities exist")
	}

	// Exact recipient set check.
	if err = verifyExactRecipients(
		[]*age.HybridRecipient{pq1.Recipient(), pq2.Recipient()},
		[]*age.HybridRecipient{pq2.Recipient(), pq1.Recipient()},
	); err != nil {
		t.Fatalf("matching sets should pass: %v", err)
	}
	if err = verifyExactRecipients(
		[]*age.HybridRecipient{pq1.Recipient(), pq2.Recipient()},
		[]*age.HybridRecipient{pq1.Recipient()},
	); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("extra recipient should fail clearly: %v", err)
	}
	if err = verifyExactRecipients(
		[]*age.HybridRecipient{pq1.Recipient()},
		[]*age.HybridRecipient{pq1.Recipient(), pq2.Recipient()},
	); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing recipient should fail clearly: %v", err)
	}
}

func TestScryptWorkFactorCapAndNonScryptProbe(t *testing.T) {
	t.Parallel()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	// Factor 18 (gopass default) and factor 19 (bpass default) both decrypt cleanly.
	for _, wf := range []int{18, scryptWorkFactor} {
		ct, encErr := encryptIdentity([]*age.HybridIdentity{id}, []byte("test-passphrase"), wf)
		if encErr != nil {
			t.Fatalf("encryptIdentity(wf=%d): %v", wf, encErr)
		}
		stanzas, probeErr := probeStanzaTypes(ct)
		if probeErr != nil || !slices.Equal(stanzas, []string{"scrypt"}) {
			t.Fatalf("probeStanzaTypes(wf=%d) = (%v, %v)", wf, stanzas, probeErr)
		}
		pt, decErr := decryptIdentityBytes(ct, []byte("test-passphrase"))
		if decErr != nil {
			t.Fatalf("decryptIdentityBytes(wf=%d): %v", wf, decErr)
		}
		parsed, parseErr := parsePQIdentities(pt)
		if parseErr != nil || len(parsed) != 1 || parsed[0].Recipient().String() != id.Recipient().String() {
			t.Fatalf("round-trip identity mismatch (wf=%d): %v", wf, parseErr)
		}
	}

	// Crafted header with work factor 22 (> scryptMaxWorkFactor=20) must be rejected
	// immediately without running scrypt (zero OOM risk).
	crafted := []byte("age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 22\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
	if _, err = decryptIdentityBytes(crafted, []byte("pw")); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected work-factor cap error for factor 22, got: %v", err)
	}

	// Non-scrypt identity file (e.g. encrypted to a PQ recipient) reports mlkem768x25519.
	nonScrypt, err := encryptSecret([]byte(id.String()+"\n"), []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	stanzas, err := probeStanzaTypes(nonScrypt)
	if err != nil || !slices.Equal(stanzas, []string{"mlkem768x25519"}) {
		t.Fatalf("expected mlkem768x25519 stanza, got (%v, %v)", stanzas, err)
	}
}

func TestCheckIdentityFilePermissions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, "id-good")
	if err := os.WriteFile(good, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readRegularNoFollow(good, maxCiphertextSize, true); err != nil || string(data) != "x" {
		t.Fatalf("0600 file should pass: data=%q err=%v", string(data), err)
	}

	for _, mode := range []os.FileMode{0o640, 0o644, 0o604} {
		p := filepath.Join(dir, "id-bad")
		_ = os.Remove(p)
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := readRegularNoFollow(p, maxCiphertextSize, true); err == nil {
			t.Errorf("mode %04o should be rejected", mode)
		}
	}

	link := filepath.Join(dir, "id-link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(link, maxCiphertextSize, true); err == nil {
		t.Fatal("symlink identity file should be rejected")
	}

	// FIFO must be rejected immediately without blocking.
	fifo := filepath.Join(dir, "id-fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegularNoFollow(fifo, maxCiphertextSize, true); err == nil {
		t.Fatal("FIFO identity file should be rejected")
	}
}
