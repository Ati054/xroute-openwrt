package subscription

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/Ati054/xroute-openwrt/internal/storagebudget"
)

// InputRef identifies an immutable private manual connection/profile. UCI and
// crash-recovery snapshots carry this digest, never the pasted credentials.
type InputRef string

func (ref InputRef) Valid() bool {
	decoded, err := hex.DecodeString(string(ref))
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == string(ref)
}

type contextInputReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextInputReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func readInputBody(ctx context.Context, reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("connection input is missing")
	}
	body, err := io.ReadAll(io.LimitReader(contextInputReader{ctx, reader}, MaxFeedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFeedBytes || len(bytes.TrimSpace(body)) == 0 || !utf8.Valid(body) {
		return nil, errors.New("connection input must be nonempty UTF-8 within the size limit")
	}
	return body, nil
}

func privateInputRoot(root string, create bool) (os.FileInfo, error) {
	if create {
		if err := os.MkdirAll(root, 0700); err != nil {
			return nil, errors.New("private connection storage unavailable")
		}
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("private connection storage is not a directory")
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private connection storage permissions are too broad")
	}
	return info, nil
}

// PutInput is used for both pasted URI/text and uploaded files. It does not
// activate a connection; graph validation and atomic publication follow later.
func PutInput(ctx context.Context, root string, reader io.Reader) (InputRef, error) {
	body, err := readInputBody(ctx, reader)
	if err != nil {
		return "", err
	}
	parent, err := privateInputRoot(root, true)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	ref := InputRef(hex.EncodeToString(sum[:]))
	path := filepath.Join(root, string(ref))
	if _, err := os.Lstat(path); err == nil {
		if _, err := ReadInput(ctx, root, ref); err != nil {
			return "", err
		}
		if err := syncPrivateInputRoot(root); err != nil {
			return "", errors.New("private connection input directory sync failed")
		}
		return ref, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("private connection input unavailable")
	}
	if err := storagebudget.Check(root, uint64(len(body))+(2<<20)); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(root, ".input-")
	if err != nil {
		return "", errors.New("private connection input staging failed")
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if file.Chmod(0600) != nil {
		return "", errors.New("private connection input permissions failed")
	}
	if _, err := file.Write(body); err != nil {
		return "", errors.New("private connection input write failed")
	}
	if file.Sync() != nil || file.Close() != nil {
		return "", errors.New("private connection input sync failed")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	current, err := privateInputRoot(root, false)
	if err != nil || !os.SameFile(parent, current) {
		return "", errors.New("private connection storage changed")
	}
	// Publish without replacing an existing inode. Concurrent identical
	// imports must not invalidate a reader's opened-handle integrity check.
	if err := os.Link(file.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return "", errors.New("private connection input publication failed")
		}
		if _, err := ReadInput(ctx, root, ref); err != nil {
			return "", err
		}
	}
	if err := syncPrivateInputRoot(root); err != nil {
		return "", errors.New("private connection input directory sync failed")
	}
	return ref, nil
}

func ReadInput(ctx context.Context, root string, ref InputRef) ([]byte, error) {
	return readInput(ctx, root, ref, MaxFeedBytes)
}

func readInput(ctx context.Context, root string, ref InputRef, maxSize int64) ([]byte, error) {
	if !ref.Valid() {
		return nil, errors.New("invalid private connection reference")
	}
	parent, err := privateInputRoot(root, false)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(root, string(ref))
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private connection input unavailable")
	}
	file, err := openPrivateInput(path)
	if err != nil {
		return nil, errors.New("private connection input unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || opened.Size() > maxSize {
		return nil, errors.New("private connection input changed")
	}
	body, err := readInputBody(ctx, io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxSize {
		return nil, errors.New("private connection input is too large")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if string(ref) != hex.EncodeToString(sum[:]) {
		return nil, errors.New("private connection input integrity failed")
	}
	current, err := privateInputRoot(root, false)
	if err != nil || !os.SameFile(parent, current) {
		return nil, errors.New("private connection storage changed")
	}
	return body, nil
}
