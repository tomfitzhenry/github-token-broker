package broker

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// ErrForbidden means the principal has no policy covering the requested
// repository and permission scope.
var ErrForbidden = errors.New("requested scope is not permitted")

// TokenRequest is the authorization input for a MintToken RPC.
type TokenRequest struct {
	Repository  string            `json:"repository"`
	Permissions map[string]string `json:"permissions,omitempty"`
}

// Principal identifies an authenticated caller (by SPIFFE ID or SELinux type)
// or an unauthenticated caller on the insecure (e.g. WireGuard-only) listener.
type Principal struct {
	SPIFFEID    spiffeid.ID
	SELinuxType string
	Insecure    bool
}

// String returns a canonical string representation suitable for logging and cache keys.
func (p Principal) String() string {
	if p.Insecure {
		return "insecure"
	}
	if p.SELinuxType != "" {
		return "selinux:" + p.SELinuxType
	}
	return p.SPIFFEID.String()
}

func (p Principal) matches(policy Policy) bool {
	if p.Insecure && policy.Insecure {
		return true
	}
	if p.SELinuxType != "" && policy.SELinuxType != "" {
		return p.SELinuxType == policy.SELinuxType
	}
	if !p.SPIFFEID.IsZero() && !policy.SPIFFEID.IsZero() {
		return p.SPIFFEID.String() == policy.SPIFFEID.String()
	}
	return false
}

// Authorize returns the policy and the exact permission set to mint. A
// matching policy with an explicit repository list takes precedence over a
// wildcard policy (empty Repositories) for the same principal. An empty
// request permission set means "all permissions granted by the matching
// policy".
func (c *Config) Authorize(principal Principal, req TokenRequest) (Policy, map[string]string, error) {
	repository := strings.TrimSpace(req.Repository)
	if repository == "" {
		return Policy{}, nil, fmt.Errorf("repository is required")
	}
	if !validRepository(repository) {
		return Policy{}, nil, fmt.Errorf("repository %q must be owner/repo", repository)
	}

	var matched *Policy
	for i := range c.Policies {
		policy := &c.Policies[i]
		if !principal.matches(*policy) {
			continue
		}
		if len(policy.Repositories) > 0 {
			if repositoryAllowed(policy.Repositories, repository) {
				matched = policy
				break
			}
			continue
		}
		if matched == nil {
			matched = policy
		}
	}
	if matched == nil {
		return Policy{}, nil, ErrForbidden
	}

	permissions := matched.Permissions
	if len(req.Permissions) > 0 {
		permissions = clonePermissions(req.Permissions)
		for name, value := range permissions {
			allowed, ok := matched.Permissions[name]
			if !ok {
				return Policy{}, nil, ErrForbidden
			}
			requestedRank, ok := permissionRank(value)
			if !ok {
				return Policy{}, nil, fmt.Errorf("invalid permission %q=%q", name, value)
			}
			allowedRank, _ := permissionRank(allowed)
			if requestedRank > allowedRank {
				return Policy{}, nil, ErrForbidden
			}
		}
	}
	return *matched, clonePermissions(permissions), nil
}

func repositoryAllowed(allowed []string, repository string) bool {
	for _, candidate := range allowed {
		if strings.EqualFold(candidate, repository) {
			return true
		}
	}
	return false
}

func permissionRank(value string) (int, bool) {
	switch strings.ToLower(value) {
	case "read":
		return 1, true
	case "write":
		return 2, true
	default:
		return 0, false
	}
}

func clonePermissions(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func permissionKey(permissions map[string]string) string {
	keys := make([]string, 0, len(permissions))
	for key := range permissions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(permissions[key])
		b.WriteByte(',')
	}
	return b.String()
}
