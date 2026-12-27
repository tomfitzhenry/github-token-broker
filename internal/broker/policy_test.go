package broker

import (
	"errors"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

func testID(t *testing.T, raw string) spiffeid.ID {
	t.Helper()
	id, err := spiffeid.FromString(raw)
	if err != nil {
		t.Fatalf("parse ID: %v", err)
	}
	return id
}

func TestAuthorize(t *testing.T) {
	writer := Principal{SPIFFEID: testID(t, "spiffe://example.org/agent/writer")}
	reader := Principal{SPIFFEID: testID(t, "spiffe://example.org/agent/reader")}
	peersecReader := Principal{SELinuxType: "svc_reader_t"}
	cfg := &Config{Policies: []Policy{
		{
			SPIFFEID:       writer.SPIFFEID,
			InstallationID: 7,
			Permissions:    map[string]string{"contents": "write", "pull_requests": "write"},
		},
		{
			SPIFFEID:       reader.SPIFFEID,
			InstallationID: 7,
			Permissions:    map[string]string{"contents": "read"},
		},
		{
			SELinuxType:    "svc_reader_t",
			InstallationID: 9,
			Permissions:    map[string]string{"contents": "read"},
		},
	}}

	policy, err := cfg.Authorize(writer)
	if err != nil {
		t.Fatalf("writer: %v", err)
	}
	if policy.InstallationID != 7 || policy.Permissions["contents"] != "write" {
		t.Fatalf("writer policy = %+v", policy)
	}

	policy, err = cfg.Authorize(peersecReader)
	if err != nil {
		t.Fatalf("peersecReader: %v", err)
	}
	if policy.InstallationID != 9 || policy.Permissions["contents"] != "read" {
		t.Fatalf("peersecReader policy = %+v", policy)
	}

	if _, err := cfg.Authorize(Principal{SELinuxType: "svc_other_t"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("unknown selinux type error = %v, want forbidden", err)
	}

	if _, err := cfg.Authorize(Principal{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("empty principal error = %v, want forbidden", err)
	}
}
