package xdrive

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

var errNotFound = errors.New("object not found")

type Entry struct {
	Name   string
	Inline []byte
}

type Storage interface {
	Put(ctx context.Context, name string, data []byte) error
	Get(ctx context.Context, name string) ([]byte, error)
	Delete(ctx context.Context, name string) error
	List(ctx context.Context, prefix string) ([]Entry, error)
	Close() error
}

// testStorageFactory lets tests substitute a backend for newStorage; nil in
// production so behaviour is unchanged.
var testStorageFactory atomic.Pointer[func(config *Config) (Storage, error)]

func newStorage(streamSettings *internet.MemoryStreamConfig) (Storage, error) {
	config, err := streamConfig(streamSettings)
	if err != nil {
		return nil, err
	}
	if f := testStorageFactory.Load(); f != nil {
		return (*f)(config)
	}

	switch config.Service {
	case "local":
		return newLocalStorage(config.RemoteFolder)
	case "google-drive", "Google Drive":
		return sharedStorage(streamSettings, config, func(lifetime context.Context) (Storage, error) {
			return newDriveStorage(lifetime, streamSettings, config)
		})
	case "template":
		return sharedStorage(streamSettings, config, func(lifetime context.Context) (Storage, error) {
			return newTemplateStorage(lifetime, streamSettings, config)
		})
	case "s3":
		return sharedStorage(streamSettings, config, func(lifetime context.Context) (Storage, error) {
			return newS3Storage(lifetime, streamSettings, config)
		})
	default:
		return nil, errors.New("unsupported service: ", config.Service)
	}
}

// sessionStorage returns the storage of one session, which takes connections
// of XMUX until Close, with the token and cache of storage. Local storage has
// no connections
func sessionStorage(storage Storage) Storage {
	switch s := storage.(type) {
	case *driveStorage:
		return s.session()
	case *templateStorage:
		return s.session()
	case *s3Storage:
		return s.session()
	}
	return storage
}

var (
	sharedMu sync.Mutex
	shared   = make(map[storageKey]cachedStorage)
)

type cachedStorage struct {
	root   Storage
	cancel context.CancelFunc
}

type storageKey struct {
	settings [32]byte
	scope    *internet.MemoryStreamConfig
}

func shareKey(streamSettings *internet.MemoryStreamConfig, config *Config) (storageKey, error) {
	// A service client captures TLS, carrier sockets and fronting at creation.
	// Account equality alone must never reuse a client for a different path.
	input := struct {
		Service      *Config
		SecurityType string
		Security     any
		Socket       *internet.SocketConfig
		QUIC         *internet.QuicParams
		Fronting     string
	}{Service: config}
	var key storageKey
	if streamSettings != nil {
		input.SecurityType = streamSettings.SecurityType
		input.Security = streamSettings.SecuritySettings
		input.Socket = streamSettings.SocketSettings
		input.QUIC = streamSettings.QuicParams
		if streamSettings.Destination != nil {
			input.Fronting = streamSettings.Destination.NetAddr()
		}
		if streamSettings.FinalMask != nil || input.Socket != nil && input.Socket.DialerProxy != "" {
			// Mask instances and exact outbound tags belong to the compiled
			// stream, even if another core uses an identical tag string.
			key.scope = streamSettings
		}
	}
	body, err := json.Marshal(input)
	if err != nil {
		return storageKey{}, errors.New("invalid XDRIVE client identity")
	}
	key.settings = sha256.Sum256(body)
	return key, nil
}

func resetSharedStorage() {
	sharedMu.Lock()
	for _, entry := range shared {
		entry.cancel()
	}
	shared = make(map[storageKey]cachedStorage)
	sharedMu.Unlock()
}

func sharedStorage(streamSettings *internet.MemoryStreamConfig, config *Config, build func(context.Context) (Storage, error)) (Storage, error) {
	key, err := shareKey(streamSettings, config)
	if err != nil {
		return nil, err
	}
	if key.scope != nil {
		streamSettings.RegisterDialerCleanup(key, func() {
			sharedMu.Lock()
			entry, present := shared[key]
			delete(shared, key)
			sharedMu.Unlock()
			if present {
				entry.cancel()
				entry.root.Close()
			}
		})
	}

	sharedMu.Lock()
	defer sharedMu.Unlock()

	if entry, ok := shared[key]; ok {
		return entry.root, nil
	}
	lifetime := context.Background()
	cancel := context.CancelFunc(func() {})
	if key.scope != nil {
		lifetime, cancel = context.WithCancel(lifetime)
	}
	storage, err := build(lifetime)
	if err != nil {
		cancel()
		return nil, err
	}
	shared[key] = cachedStorage{root: storage, cancel: cancel}
	return storage, nil
}
