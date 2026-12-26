package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"filippo.io/age"
)

const (
	scryptWorkFactor    = 19
	scryptMaxWorkFactor = 20
	maxSecretSize       = 16 << 20
	maxCiphertextSize   = maxSecretSize + (1 << 20)
	ageHeaderPrefix     = "age-encryption.org/v1\n"
)

var (
	errInvalidAgeFile     = errors.New("file is corrupted or not a valid age file")
	errNoMatchingIdentity = errors.New("no matching post-quantum identity")
	errSecretTooLarge     = fmt.Errorf("secret exceeds maximum size (%d bytes)", maxSecretSize)
)

type probeIdentity struct{}

func (probeIdentity) Unwrap([]*age.Stanza) ([]byte, error) {
	return nil, age.ErrIncorrectIdentity
}

func probeStanzaTypes(ciphertext []byte) ([]string, error) {
	if !bytes.HasPrefix(ciphertext, []byte(ageHeaderPrefix)) {
		return nil, errInvalidAgeFile
	}
	_, err := age.Decrypt(bytes.NewReader(ciphertext), probeIdentity{})
	var noMatch *age.NoIdentityMatchError
	if errors.As(err, &noMatch) {
		return noMatch.StanzaTypes, nil
	}
	return nil, errInvalidAgeFile
}

func checkIdentityFile(path string) error {
	fi, err := checkNoSymlinkFile(path)
	if err != nil {
		return fmt.Errorf("invalid identity file: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("identity file %s has overly permissive mode %04o (expected 0600)", path, fi.Mode().Perm())
	}
	return nil
}

func encryptBytes(plaintext []byte, recs ...age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	wc, err := age.Encrypt(&buf, recs...)
	if err != nil {
		return nil, errors.New("encryption failed")
	}
	if _, err := wc.Write(plaintext); err != nil {
		_ = wc.Close()
		return nil, errors.New("encryption failed")
	}
	if err := wc.Close(); err != nil {
		return nil, errors.New("encryption failed")
	}
	return buf.Bytes(), nil
}

func encryptIdentity(ids []*age.HybridIdentity, passphrase []byte, workFactor int) ([]byte, error) {
	if len(ids) == 0 {
		return nil, errors.New("no identities to encrypt")
	}
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase cannot be empty")
	}
	if workFactor <= 0 {
		workFactor = scryptWorkFactor
	}
	var pt []byte
	for _, id := range ids {
		pt = append(pt, id.String()...)
		pt = append(pt, '\n')
	}
	defer clear(pt)

	rec, err := age.NewScryptRecipient(string(passphrase))
	if err != nil {
		return nil, errors.New("failed to initialize passphrase encryption")
	}
	rec.SetWorkFactor(workFactor)
	return encryptBytes(pt, rec)
}

func decryptIdentityBytes(ciphertext, passphrase []byte) ([]byte, error) {
	if !bytes.HasPrefix(ciphertext, []byte(ageHeaderPrefix)) {
		return nil, errInvalidAgeFile
	}
	id, err := age.NewScryptIdentity(string(passphrase))
	if err != nil {
		return nil, errors.New("passphrase cannot be empty")
	}
	id.SetMaxWorkFactor(scryptMaxWorkFactor)

	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, noMatch
		}
		if strings.Contains(err.Error(), "scrypt work factor too large") {
			return nil, fmt.Errorf("identity file scrypt work factor exceeds maximum allowed (%d)", scryptMaxWorkFactor)
		}
		return nil, errInvalidAgeFile
	}
	pt, err := io.ReadAll(io.LimitReader(r, maxSecretSize+1))
	if err != nil {
		clear(pt)
		return nil, errInvalidAgeFile
	}
	if len(pt) > maxSecretSize {
		clear(pt)
		return nil, errSecretTooLarge
	}
	return pt, nil
}

func parsePQIdentities(plaintext []byte) ([]*age.HybridIdentity, error) {
	var ids []*age.HybridIdentity
	seen := make(map[string]struct{})
	for line := range bytes.SplitSeq(plaintext, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, "AGE-SECRET-KEY-PQ-1") {
			continue
		}
		keyStr, _, _ := strings.Cut(trimmed, "|")
		id, err := age.ParseHybridIdentity(keyStr)
		if err != nil {
			return nil, errors.New("identity file contains a malformed post-quantum identity")
		}
		pub := id.Recipient().String()
		if _, dup := seen[pub]; dup {
			continue
		}
		seen[pub] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("no post-quantum identities found in identity file")
	}
	return ids, nil
}

func isFormattingRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r)
}

func parseRecipientsFile(data []byte) ([]*age.HybridRecipient, error) {
	normalized := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	var recs []*age.HybridRecipient
	seen := make(map[string]struct{})
	lineNum := 0
	for raw := range bytes.SplitSeq(normalized, []byte{'\n'}) {
		lineNum++
		line := string(raw)
		if strings.ContainsFunc(line, isFormattingRune) {
			return nil, fmt.Errorf("invalid .age-recipients at line %d: contains control or formatting characters", lineNum)
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			return nil, fmt.Errorf("invalid .age-recipients at line %d: recipient must not start with '-'", lineNum)
		}
		if strings.ContainsRune(trimmed, '#') {
			return nil, fmt.Errorf("invalid .age-recipients at line %d: inline comments are not allowed", lineNum)
		}
		if !strings.HasPrefix(trimmed, "age1pq1") {
			return nil, fmt.Errorf("invalid .age-recipients at line %d: only age1pq1 post-quantum recipients are supported", lineNum)
		}
		if _, dup := seen[trimmed]; dup {
			return nil, fmt.Errorf("invalid .age-recipients at line %d: duplicate recipient", lineNum)
		}
		rec, err := age.ParseHybridRecipient(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid .age-recipients at line %d: malformed post-quantum recipient", lineNum)
		}
		seen[trimmed] = struct{}{}
		recs = append(recs, rec)
	}
	if len(recs) == 0 {
		return nil, errors.New("invalid .age-recipients: no recipients found")
	}
	return recs, nil
}

func formatRecipientsFile(recs []*age.HybridRecipient) []byte {
	keys := make([]string, 0, len(recs))
	for _, r := range recs {
		keys = append(keys, r.String())
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	var buf bytes.Buffer
	for _, k := range keys {
		buf.WriteString(k)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func shortKey(k string) string {
	if len(k) <= 24 {
		return k
	}
	return k[:20] + "..."
}

func verifyExactRecipients(fileRecs, idRecs []*age.HybridRecipient) error {
	fileSet := make(map[string]struct{}, len(fileRecs))
	for _, r := range fileRecs {
		fileSet[r.String()] = struct{}{}
	}
	idSet := make(map[string]struct{}, len(idRecs))
	for _, r := range idRecs {
		idSet[r.String()] = struct{}{}
	}

	var extra, missing []string
	for k := range fileSet {
		if _, ok := idSet[k]; !ok {
			extra = append(extra, shortKey(k))
		}
	}
	for k := range idSet {
		if _, ok := fileSet[k]; !ok {
			missing = append(missing, shortKey(k))
		}
	}
	if len(extra) == 0 && len(missing) == 0 {
		return nil
	}
	slices.Sort(extra)
	slices.Sort(missing)
	var parts []string
	if len(extra) > 0 {
		parts = append(parts, fmt.Sprintf("unexpected in .age-recipients: %s", strings.Join(extra, ", ")))
	}
	if len(missing) > 0 {
		parts = append(parts, fmt.Sprintf("missing from .age-recipients: %s", strings.Join(missing, ", ")))
	}
	return fmt.Errorf(".age-recipients does not match local identity (%s); verify .age-recipients and your identity file before saving", strings.Join(parts, "; "))
}

func encryptSecret(plaintext []byte, recs []*age.HybridRecipient) ([]byte, error) {
	if len(recs) == 0 {
		return nil, errors.New("no recipients specified")
	}
	ageRecs := make([]age.Recipient, len(recs))
	for i, r := range recs {
		ageRecs[i] = r
	}
	return encryptBytes(plaintext, ageRecs...)
}

func decryptSecret(ciphertext []byte, ids []*age.HybridIdentity) ([]byte, error) {
	if !bytes.HasPrefix(ciphertext, []byte(ageHeaderPrefix)) {
		return nil, errInvalidAgeFile
	}
	if len(ids) == 0 {
		return nil, errNoMatchingIdentity
	}
	ageIDs := make([]age.Identity, len(ids))
	for i, id := range ids {
		ageIDs[i] = id
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), ageIDs...)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, errNoMatchingIdentity
		}
		return nil, errInvalidAgeFile
	}
	pt, err := io.ReadAll(io.LimitReader(r, maxSecretSize+1))
	if err != nil {
		clear(pt)
		return nil, errInvalidAgeFile
	}
	if len(pt) > maxSecretSize {
		clear(pt)
		return nil, errSecretTooLarge
	}
	return pt, nil
}
