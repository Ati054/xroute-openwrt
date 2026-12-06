package main

import "testing"

func TestRefreshCommandAcceptsTicketArgument(t *testing.T) {
	if err := execute([]string{"refresh", "fixture", "invalid-ticket"}); err == nil ||
		err.Error() != "invalid subscription request ID" {
		t.Fatalf("three-argument refresh did not reach ticket validation: %v", err)
	}
}
