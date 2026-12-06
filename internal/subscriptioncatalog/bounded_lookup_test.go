package subscriptioncatalog

import (
	"context"
	"errors"
	"testing"
)

func TestBoundedLookupChecksIndexLengthBeforePrivateRecord(t *testing.T) {
	_, _, reader := bulkLookupFixture(t, 1, 4096)
	defer reader.Close()
	var id string
	if err := reader.WalkMetadata(context.Background(), func(m MetadataRecord) error { id = m.ID; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, 0, 1, 4096} {
		if _, err := reader.GetBounded(context.Background(), id, limit); !errors.Is(err, ErrLimit) {
			t.Fatal(limit, err)
		}
	}
	if _, err := reader.GetBounded(context.Background(), id, 16<<10); err != nil {
		t.Fatal(err)
	}
}
