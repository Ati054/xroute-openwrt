package dnsproxy

import (
	"encoding/binary"
	"time"

	"github.com/Ati054/xroute-openwrt/internal/resources"
)

// Account for entries, map buckets and allocator overhead in addition to wire
// data. This is a conservative cache budget, not a promise about process RSS.
const cacheEntryOverhead int64 = 256

func dnsCacheBudget(totalRAM int64) int64 { return max(256<<10, totalRAM/128) }

// The caller holds cacheMu. A generation change releases every old route's
// cached response and LRU references in the same transaction.
func (s *server) clearCacheLocked() {
	s.cache = make(map[string]*cacheEntry)
	s.cacheHead, s.cacheTail = nil, nil
	s.cacheBytes = 0
}

func (s *server) unlinkCacheEntry(entry *cacheEntry) {
	if entry.prev != nil {
		entry.prev.next = entry.next
	} else if s.cacheHead == entry {
		s.cacheHead = entry.next
	}
	if entry.next != nil {
		entry.next.prev = entry.prev
	} else if s.cacheTail == entry {
		s.cacheTail = entry.prev
	}
	entry.prev, entry.next = nil, nil
}

func (s *server) touchCacheEntry(entry *cacheEntry) {
	if s.cacheHead == entry {
		return
	}
	s.unlinkCacheEntry(entry)
	entry.next = s.cacheHead
	if s.cacheHead != nil {
		s.cacheHead.prev = entry
	} else {
		s.cacheTail = entry
	}
	s.cacheHead = entry
}

func (s *server) removeCacheEntry(entry *cacheEntry) {
	s.unlinkCacheEntry(entry)
	delete(s.cache, entry.key)
	s.cacheBytes -= entry.bytes
}

func (s *server) cached(key string, transactionID []byte) []byte {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	entry, ok := s.cache[key]
	if !ok {
		return nil
	}
	now := time.Now()
	if !now.Before(entry.expires) {
		s.removeCacheEntry(entry)
		return nil
	}
	s.touchCacheEntry(entry)
	response := append([]byte(nil), entry.response...)
	copy(response[:2], transactionID)
	elapsed := uint32(now.Sub(entry.stored) / time.Second)
	for _, field := range entry.TTLs {
		remaining := uint32(0)
		if field.value > elapsed {
			remaining = field.value - elapsed
		}
		binary.BigEndian.PutUint32(response[field.offset:field.offset+4], remaining)
	}
	return response
}

func (s *server) storeResponse(key string, response []byte, fields []ttlField, ttl uint32) {
	if ttl == 0 {
		return
	}
	// Keep the upstream TTL. Route changes explicitly retire their cached
	// answers, so a fixed 30-second expiry only creates unnecessary DNS load.
	cost := cacheEntryOverhead + int64(len(key)+len(response)+cap(fields)*16)
	now := time.Now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.cacheBudget == 0 {
		s.cacheBudget = dnsCacheBudget(resources.CurrentBudget().Total)
	}
	if cost > s.cacheBudget {
		return
	}
	if s.cache == nil {
		s.clearCacheLocked()
	}
	if old := s.cache[key]; old != nil {
		s.removeCacheEntry(old)
	}
	for s.cacheBytes+cost > s.cacheBudget && s.cacheTail != nil {
		s.removeCacheEntry(s.cacheTail)
		s.cacheEvictions++
	}
	entry := &cacheEntry{key: key, bytes: cost, response: append([]byte(nil), response...), TTLs: fields,
		stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
	s.cache[key] = entry
	s.cacheBytes += cost
	s.touchCacheEntry(entry)
}

// Account for DNS negative lifetimes (RFC 2308) before subtracting any DoH
// Age (RFC 8484). Only RR header TTLs may change. The upstream packet belongs
// to this lookup and is normalized before it is sent to the first recipient.
func responseTTLs(message []byte, age uint32) ([]ttlField, uint32) {
	if len(message) < 12 || message[2]&0xf8 != 0x80 || binary.BigEndian.Uint16(message[4:]) != 1 {
		return nil, 0
	}
	offset, ok := skipName(message, 12)
	if !ok || offset+4 > len(message) {
		return nil, 0
	}
	qtype := binary.BigEndian.Uint16(message[offset:])
	qclass := binary.BigEndian.Uint16(message[offset+2:])
	offset += 4
	answers := int(binary.BigEndian.Uint16(message[6:]))
	authorityEnd := answers + int(binary.BigEndian.Uint16(message[8:]))
	records := authorityEnd + int(binary.BigEndian.Uint16(message[10:]))
	if records > (len(message)-offset)/11 {
		return nil, 0
	}
	rcode := message[3] & 15
	cacheable := message[2]&2 == 0 && (rcode == 0 || rcode == 3) && answers <= 128 && records <= 384
	if !cacheable && age == 0 && authorityEnd == answers {
		return nil, 0
	}
	fields := make([]ttlField, 0, records)
	hasAnswer, hasSOA := false, false
	rewrite := age != 0
	minimum := ^uint32(0)
	for i := 0; i < records; i++ {
		offset, ok = skipName(message, offset)
		if !ok || offset+10 > len(message) {
			return nil, 0
		}
		typ := binary.BigEndian.Uint16(message[offset:])
		class := binary.BigEndian.Uint16(message[offset+2:])
		ttlOffset := offset + 4
		ttl := binary.BigEndian.Uint32(message[ttlOffset:])
		data := offset + 10
		offset = data + int(binary.BigEndian.Uint16(message[data-2:]))
		if offset > len(message) {
			return nil, 0
		}
		// Defer all writes until we know the entire message is unsigned.
		if i >= authorityEnd && (typ == dnsTypeTSIG || typ == dnsTypeSIG && offset-data >= 2 && binary.BigEndian.Uint16(message[data:]) == 0) {
			return nil, 0
		}
		if typ == dnsTypeOPT {
			cacheable = cacheable && ttl>>24 == 0 // extended RCODE
			continue                              // EDNS version and flags are not a TTL.
		}
		// RFC 2181 section 8: the sign bit makes an RR TTL invalid.
		if ttl>>31 != 0 {
			ttl = 0
			rewrite = true
		}
		if i < answers && (class == qclass || qclass == 255) && (typ == qtype || qtype == 255) {
			hasAnswer = true
		}
		if i >= answers && i < authorityEnd && typ == 6 && (class == qclass || qclass == 255) && (rcode == 3 || rcode == 0 && !hasAnswer) {
			// The two domain names can be compressed. The final five SOA
			// fields occupy exactly 20 bytes, ending with MINIMUM.
			pos, ok := skipName(message[:offset], data)
			if ok {
				pos, ok = skipName(message[:offset], pos)
			}
			if !ok || pos+20 != offset {
				return nil, 0
			}
			ttl = min(ttl, binary.BigEndian.Uint32(message[offset-4:]))
			hasSOA = true
		}
		ttl -= min(ttl, age)
		minimum = min(minimum, ttl)
		fields = append(fields, ttlField{offset: ttlOffset, value: ttl})
	}
	if rewrite || hasSOA {
		for _, field := range fields {
			binary.BigEndian.PutUint32(message[field.offset:], field.value)
		}
	}
	if !cacheable || len(fields) == 0 || (rcode == 3 || !hasAnswer) && !hasSOA {
		return nil, 0
	}
	return fields, minimum
}
