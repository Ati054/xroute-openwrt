package agentport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// One immutable inventory per controller generation, shared by probe lanes.
// Handler ownership, selection and cleanup remain private to each lane.
type healthPoolCache struct {
	mu          sync.Mutex
	path        string
	info        os.FileInfo
	changeStamp string
	snapshot    healthPoolSnapshot
}
type healthPoolSnapshot struct {
	pool          healthPool
	signature     string
	fileSignature string
	mtime         int64
}

func (cache *healthPoolCache) load(path string) (healthPoolSnapshot, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	info, err := os.Stat(path)
	if err != nil {
		return healthPoolSnapshot{}, err
	}
	stamp := fmt.Sprintf("%d|%d", info.ModTime().UnixNano(), info.Size())
	if cache.path == path && cache.snapshot.fileSignature == stamp && os.SameFile(cache.info, info) && cache.changeStamp == healthPoolChangeStamp(info) {
		return cache.snapshot, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return healthPoolSnapshot{}, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return healthPoolSnapshot{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return healthPoolSnapshot{}, errors.New("invalid health pool file or size")
	}
	body, err := io.ReadAll(io.LimitReader(file, (32<<20)+1))
	if err != nil {
		return healthPoolSnapshot{}, err
	}
	if len(body) > 32<<20 {
		return healthPoolSnapshot{}, errors.New("oversized health pool")
	}
	sum := sha256.Sum256(body)
	signature := hex.EncodeToString(sum[:])
	snapshot := cache.snapshot
	if cache.path != path || signature != snapshot.signature {
		var pool healthPool
		if err := json.Unmarshal(body, &pool); err != nil {
			return healthPoolSnapshot{}, err
		}
		if pool.Version < 3 {
			return healthPoolSnapshot{}, errors.New("health pool contract predates the 1.6.15 release baseline")
		}

		if pool.Version > 5 {
			return healthPoolSnapshot{}, errors.New("unsupported health pool schema")
		}
		if pool.Version == 5 {
			// Startup can exclude a removed source while retaining the immutable
			// catalog for recovery. Only the published keys may be loaded.
			if pool.CatalogRef == nil || pool.CatalogRef.Ref.Schema != 1 || len(pool.Outbounds) != 0 ||
				len(pool.CatalogKeys) == 0 || uint64(len(pool.CatalogKeys)) > pool.CatalogRef.Ref.Count ||
				len(pool.CatalogRuntimeKeys) != len(pool.CatalogKeys) {
				return healthPoolSnapshot{}, errors.New("invalid indexed health pool contract")
			}
			for id, digest := range pool.CatalogKeys {
				if len(digest) != 64 || len(pool.CatalogRuntimeKeys[id]) != 12 {
					return healthPoolSnapshot{}, errors.New("invalid indexed outbound digest")
				}
			}
		} else if pool.CatalogRef != nil || len(pool.CatalogKeys) != 0 {
			return healthPoolSnapshot{}, errors.New("indexed pool requires schema 5")
		}
		for id, contract := range pool.HealthPolicies {
			contract.Policy.LatencyMeasurement = "gstatic-head-v1"
			pool.HealthPolicies[id] = contract
		}
		snapshot.pool = pool
		snapshot.signature = signature
	}
	snapshot.fileSignature = fmt.Sprintf("%d|%d", info.ModTime().UnixNano(), info.Size())
	snapshot.mtime = info.ModTime().UnixNano()
	cache.path, cache.snapshot = path, snapshot
	cache.info, cache.changeStamp = info, healthPoolChangeStamp(info)
	return snapshot, nil
}
