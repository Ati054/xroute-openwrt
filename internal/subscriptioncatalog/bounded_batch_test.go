package subscriptioncatalog

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestWalkBoundedIDsChecksBoundsBeforeReadingRecords(t *testing.T) {
	_, _, reader := bulkLookupFixture(t, 4, 4096)
	defer reader.Close()
	var ids []string
	if err := reader.WalkMetadata(t.Context(), func(m MetadataRecord) error {
		ids = append(ids, m.ID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{ids[0], ids[2]}
	var got []string
	visit := func(record Record) error {
		point, err := reader.GetBounded(t.Context(), record.ID, 16<<10)
		if err != nil || !reflect.DeepEqual(point, record) {
			t.Fatalf("batch record differs from bounded point lookup: %v", err)
		}
		got = append(got, record.ID)
		return nil
	}
	if err := reader.WalkBoundedIDs(t.Context(), map[string]int64{want[1]: 16 << 10, want[0]: 16 << 10}, visit); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("batch did not retain storage order: %v %v", got, err)
	}
	if err := reader.files[0].Close(); err != nil {
		t.Fatal(err)
	}
	// A bound or missing entry must be rejected even when the records
	// descriptor cannot be read.
	for name, tc := range map[string]struct {
		bounds map[string]int64
		want   error
	}{
		"too large": {map[string]int64{ids[0]: 16 << 10, ids[2]: 1}, ErrLimit},
		"missing":   {map[string]int64{ids[0]: 16 << 10, "not-present": 16 << 10}, ErrNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			err := reader.WalkBoundedIDs(t.Context(), tc.bounds, func(record Record) error {
				return fmt.Errorf("unexpected record %q", record.ID)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
