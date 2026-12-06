package daemon

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/connectioncatalog"
)

// Only display observations survive a daemon restart. The routing controller
// never reads this file or uses it to confirm an outbound or schedule failover.
const graphObservationsFile = "graph-observations-v1.json"
const graphObservationsLimit = 1 << 20
const graphObservationHistory = 24 * time.Hour

type graphObservationRecord struct {
	At, PreviousSuccess        time.Time
	Delay, PreviousDelay       time.Duration
	Available, RepeatedFailure bool
	UsesInterface              bool `json:",omitempty"`
	Fingerprint                string
	Choices                    map[string]string
}

type graphObservationPool struct {
	Options [sha256.Size]byte
	Members map[string]graphObservationRecord
}

type graphObservationCheckpoint struct {
	DNS   [sha256.Size]byte
	Pools map[string]graphObservationPool
}

func graphObservationDNS(dns graphProbeDNS) [sha256.Size]byte {
	body, _ := json.Marshal([]any{dns.mode, dns.proxy, dns.direct, dns.port, dns.routePort})
	return sha256.Sum256(body)
}

func graphObservationOptions(options connectioncatalog.PoolOptions) [sha256.Size]byte {
	// Cadence changes freshness, not what a completed probe measured.
	options.IntervalMS = nil
	body, _ := json.Marshal(options)
	return sha256.Sum256(body)
}

func (v *graphMonitorView) saveObservations(path string, now time.Time) error {
	checkpoint := graphObservationCheckpoint{DNS: graphObservationDNS(v.dns), Pools: make(map[string]graphObservationPool)}
	for id, health := range v.measurements {
		pool := graphObservationPool{Options: graphObservationOptions(v.pools[id].Options), Members: make(map[string]graphObservationRecord)}
		for member, sample := range health.measured {
			if !recentGraphObservation(now, sample.at) {
				continue
			}
			pool.Members[member] = graphObservationRecord{At: sample.at, PreviousSuccess: sample.previousSuccess,
				Delay: sample.delay, PreviousDelay: sample.previousDelay, Available: sample.available,
				RepeatedFailure: sample.repeatedFailure, UsesInterface: sample.usesInterface,
				Fingerprint: sample.fingerprint, Choices: sample.choices}
		}
		if len(pool.Members) != 0 {
			checkpoint.Pools[id] = pool
		}
	}
	body, err := json.Marshal(checkpoint)
	if err != nil || len(body) > graphObservationsLimit {
		return err
	}
	return replaceRuntimeValue(path, body)
}

func recentGraphObservation(now, at time.Time) bool {
	age := now.Sub(at)
	return !at.IsZero() && age >= 0 && age <= graphObservationHistory
}

func (v *graphMonitorView) restoreObservations(path string, now time.Time) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, graphObservationsLimit+1))
	var checkpoint graphObservationCheckpoint
	if err != nil || len(body) > graphObservationsLimit || json.Unmarshal(body, &checkpoint) != nil || checkpoint.DNS != graphObservationDNS(v.dns) {
		return
	}
	for id, pool := range v.pools {
		saved, ok := checkpoint.Pools[id]
		if !ok || saved.Options != graphObservationOptions(pool.Options) {
			continue
		}
		retained := make(map[string]graphMeasurement)
		for _, member := range pool.Members {
			record := saved.Members[member]
			if !recentGraphObservation(now, record.At) || record.Delay < 0 || record.PreviousDelay < 0 || record.PreviousSuccess.After(record.At) {
				continue
			}
			sample := graphMeasurement{at: record.At, previousSuccess: record.PreviousSuccess, delay: record.Delay,
				previousDelay: record.PreviousDelay, available: record.Available, repeatedFailure: record.RepeatedFailure,
				usesInterface: record.UsesInterface, historyOnly: record.UsesInterface,
				fingerprint: record.Fingerprint, choices: record.Choices}
			if v.matchesMeasurement(member, sample) {
				retained[member] = sample
			}
		}
		if len(retained) != 0 {
			v.measurements[id] = graphPoolHealth{measured: retained}
		}
	}
}
