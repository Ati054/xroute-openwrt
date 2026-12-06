package main

import "testing"

func TestProfileCommandsReachTheirOwnArgumentValidation(t *testing.T) {
	for _, test := range []struct{ command, argument, expected string }{
		{"route-test", "invalid JSON", "invalid route query"},
		{"prepare-rule-feed", "http://example.test/rules", "enter an HTTPS rule-list URL"},
		{"backup-import", "invalid slot", "invalid connection upload slot"},
	} {
		err := execute([]string{test.command, test.argument})
		if err == nil || err.Error() != test.expected {
			t.Fatalf("%s: got %v", test.command, err)
		}
	}
}
