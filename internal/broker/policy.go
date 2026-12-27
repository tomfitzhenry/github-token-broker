package broker

import (
	"errors"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// ErrForbidden means no policy matches the authenticated principal.
var ErrForbidden = errors.New("principal is not permitted")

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

// Authorize returns the policy matching principal.
func (c *Config) Authorize(principal Principal) (Policy, error) {
	for _, policy := range c.Policies {
		if principal.matches(policy) {
			return policy, nil
		}
	}
	return Policy{}, ErrForbidden
}
