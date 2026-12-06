package subscriptioncatalog

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"sort"
)

type boundedRecord struct {
	id    string
	bound int64
	entry indexEntry
}

// WalkBoundedIDs reads selected immutable records in storage order. It scans
// the ID index once and checks all requested lengths before allocating a
// private frame. A fixed-size read buffer replaces per-record seeks; missing,
// mismatched or oversized entries never reach the visitor.
func (reader *Reader) WalkBoundedIDs(ctx context.Context, bounds map[string]int64, visit func(Record) error) error {
	if visit == nil {
		return ErrInvalidRecord
	}
	records, err := reader.boundedRecords(ctx, bounds)
	if err != nil || len(records) == 0 {
		return err
	}
	sort.Slice(records, func(i, j int) bool { return records[i].entry.offset < records[j].entry.offset })
	size := reader.ref.Records.Bytes
	bulk := newCatalogBulkReaderAt(ctx, reader.files[0], size)
	if reader.bulkAdvice != nil {
		bulk.window.advise = reader.bulkAdvice
	}
	defer func() {
		reader.mu.RLock()
		defer reader.mu.RUnlock()
		if !reader.closed {
			bulk.finish()
		}
	}()
	buffer := bufio.NewReaderSize(io.NewSectionReader(bulk, 0, size), 32<<10)
	var position uint64
	for _, item := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		if item.entry.offset != position {
			position = item.entry.offset
			buffer.Reset(io.NewSectionReader(bulk, int64(position), size-int64(position)))
		}
		reader.mu.RLock()
		if reader.closed {
			reader.mu.RUnlock()
			return ErrClosed
		}
		frame, err := readBoundedBatchFrame(buffer, item.entry.length)
		reader.mu.RUnlock()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		position += 4 + item.entry.length
		var record Record
		if json.Unmarshal(frame, &record) != nil || record.ID != item.id || !validRecord(record) {
			return ErrIntegrity
		}
		if err := visit(record); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (reader *Reader) boundedRecords(ctx context.Context, bounds map[string]int64) ([]boundedRecord, error) {
	reader.mu.RLock()
	defer reader.mu.RUnlock()
	if reader.closed {
		return nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if uint64(len(bounds)) > reader.ref.Count {
		return nil, ErrNotFound
	}
	if len(bounds) == 0 {
		return nil, nil
	}
	keys := make(map[Key]int, len(bounds))
	records := make([]boundedRecord, 0, len(bounds))
	for id, bound := range bounds {
		if id == "" || len(id) > maxIDBytes {
			return nil, ErrNotFound
		}
		if bound < 1 {
			return nil, ErrLimit
		}
		key := sha256.Sum256([]byte(id))
		if _, exists := keys[key]; exists {
			return nil, ErrIntegrity
		}
		keys[key] = len(records)
		records = append(records, boundedRecord{id: id, bound: bound})
	}

	indexSize := reader.ref.Indexes[0].Bytes
	if indexSize < 0 || indexSize%entryBytes != 0 {
		return nil, ErrIntegrity
	}
	size := uint64(reader.ref.Records.Bytes)
	index := bufio.NewReaderSize(io.NewSectionReader(reader.files[2], 0, indexSize), 32<<10)
	var raw [entryBytes]byte
	matched := 0
	for remaining := indexSize / entryBytes; remaining > 0; remaining-- {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(index, raw[:]); err != nil {
			return nil, ErrIntegrity
		}
		entry := decodeEntry(raw[:])
		position, wanted := keys[entry.key]
		if !wanted {
			continue
		}
		record := &records[position]
		if entry.length > uint64(record.bound) {
			return nil, ErrLimit
		}
		if record.entry.length != 0 || entry.length == 0 || entry.length > maxRecordBytes ||
			entry.offset > size || size-entry.offset < 4+entry.length {
			return nil, ErrIntegrity
		}
		record.entry = entry
		matched++
	}
	if matched != len(records) {
		return nil, ErrNotFound
	}
	return records, nil
}

func readBoundedBatchFrame(source io.Reader, length uint64) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(source, header[:]); err != nil || uint64(binary.BigEndian.Uint32(header[:])) != length {
		return nil, ErrIntegrity
	}
	frame := make([]byte, int(length))
	if _, err := io.ReadFull(source, frame); err != nil {
		return nil, ErrIntegrity
	}
	return frame, nil
}
