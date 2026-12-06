package generation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const statePointer = "CURRENT-STATE"
const publicationLock = ".publication.lock"

var ErrStateManaged = errors.New("routing state requires the unified publication coordinator")
var ErrStateConflict = errors.New("routing state changed before publication")
var ErrStateBusy = errors.New("routing publication is already in progress")

type statePointerValue struct {
	Schema        int    `json:"schema"`
	Generation    string `json:"generation"`
	Nonce         string `json:"nonce"`
	LegacyCurrent string `json:"legacy_current,omitempty"`
	LegacyIndexed string `json:"legacy_indexed,omitempty"`
}

// StateHead is a captured CAS receipt, not a caller-constructed generation ID.
// The nonce changes even when another writer returns to the same state (ABA).
// Legacy pointers are retained only as migration/rollback data; readers never
// use them as a fallback when a CURRENT-STATE record is present but invalid.
type StateHead struct {
	root  string
	token string
	value statePointerValue
}

func (h StateHead) StateID() string { return h.value.Generation }
func (h StateHead) Token() string   { return h.token }
func (h StateHead) LegacyCatalogID() string {
	if h.value.LegacyIndexed != "" {
		return h.value.LegacyIndexed
	}
	return h.value.LegacyCurrent
}

func privateModeOK(info os.FileInfo, mode os.FileMode) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm() == mode
}

func openStateParent(path string, create, private bool) (*os.Root, error) {
	if strings.TrimSpace(path) == "" {
		return nil, ErrInvalidState
	}
	if create {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	// Existing APKs create the data directory as 0755. The pointer, lock,
	// and immutable state are private. Other users must not be able to
	// modify the parent directory.
	writableByOthers := private && runtime.GOOS != "windows" && info.Mode().Perm()&0022 != 0
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || writableByOthers {
		return nil, ErrInvalidState
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, ErrInvalidState
	}
	return root, nil
}

func readStateFile(root *os.Root, name string) ([]byte, bool, error) {
	return readStateFileLimit(root, name, 4096)
}

func readStateFileLimit(root *os.Root, name string, limit int64) ([]byte, bool, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || !privateModeOK(info, 0600) || info.Size() > limit {
		return nil, true, ErrInvalidState
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, true, ErrInvalidState
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, true, err
	}
	if int64(len(body)) > limit {
		return nil, true, ErrInvalidState
	}
	return body, true, nil
}

func headDigest(body []byte) string { sum := sha256.Sum256(body); return hex.EncodeToString(sum[:]) }

func readStateHead(root *os.Root, path string) (StateHead, error) {
	h := StateHead{root: path}
	body, present, err := readStateFile(root, statePointer)
	if err != nil {
		return h, err
	}
	if present {
		canonical, err := stateObject(body)
		if err != nil {
			return h, err
		}
		d := json.NewDecoder(bytes.NewReader(canonical))
		d.DisallowUnknownFields()
		if d.Decode(&h.value) != nil || h.value.Schema != StateSchema || !validID(h.value.Generation) || len(h.value.Nonce) != 32 || strings.ToLower(h.value.Nonce) != h.value.Nonce {
			return h, ErrInvalidState
		}
		if _, err := hex.DecodeString(h.value.Nonce); err != nil {
			return h, ErrInvalidState
		}
		if h.value.LegacyCurrent != "" && !validID(h.value.LegacyCurrent) || h.value.LegacyIndexed != "" && !validID(h.value.LegacyIndexed) {
			return h, ErrInvalidState
		}
		expected, _ := json.Marshal(h.value)
		if !bytes.Equal(body, append(expected, '\n')) {
			return h, ErrInvalidState
		}
		h.token = headDigest(append([]byte("state-v1\x00"), body...))
		return h, nil
	}
	current, haveCurrent, err := readStateFile(root, "CURRENT")
	if err != nil {
		return h, err
	}
	indexed, haveIndexed, err := readStateFile(root, indexedPointer)
	if err != nil {
		return h, err
	}
	if haveCurrent {
		h.value.LegacyCurrent = strings.TrimSpace(string(current))
		if !validID(h.value.LegacyCurrent) {
			return h, ErrInvalidState
		}
	}
	if haveIndexed {
		h.value.LegacyIndexed = strings.TrimSpace(string(indexed))
		if !validID(h.value.LegacyIndexed) {
			return h, ErrInvalidState
		}
	}
	legacy, _ := json.Marshal(struct{ Current, Indexed []byte }{current, indexed})
	h.token = headDigest(append([]byte("legacy-v1\x00"), legacy...))
	return h, nil
}

func (s Store) CaptureStateHead() (StateHead, error) {
	mutation, err := s.lockStateMutation(false, true)
	if err != nil {
		return StateHead{}, err
	}
	defer mutation.Close()
	return readStateHead(mutation.root, s.Root)
}

// Legacy consumers fail closed instead of loading a mismatched shadow catalog.
// Enabling a state pointer requires migrating startup, refresh, DNS and GC as a
// unit; preparing state snapshots alone never enables this mode.
func (s Store) rejectStateManaged() error {
	_, err := os.Lstat(filepath.Join(s.Root, statePointer))
	if err == nil {
		return ErrStateManaged
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type stateMutation struct {
	root *os.Root
	file *os.File
}

func (s Store) lockStateMutation(create, private bool) (*stateMutation, error) {
	root, err := openStateParent(s.Root, create, private)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			root.Close()
		}
	}()
	if info, err := root.Lstat(publicationLock); err == nil {
		if !info.Mode().IsRegular() || !privateModeOK(info, 0600) {
			return nil, ErrInvalidState
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := root.OpenFile(publicationLock, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(publicationLock)
	actual, statErr := file.Stat()
	if err != nil || statErr != nil || !info.Mode().IsRegular() || !privateModeOK(info, 0600) || !os.SameFile(info, actual) {
		file.Close()
		return nil, ErrInvalidState
	}
	if err := lockStateFile(file); err != nil {
		file.Close()
		return nil, err
	}
	keep = true
	return &stateMutation{root: root, file: file}, nil
}
func (m *stateMutation) Close() { m.file.Close(); m.root.Close() }

func syncStateDirectory(root *os.Root) error {
	if runtime.GOOS == "windows" {
		return syncDirectory(root.Name())
	}
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}
