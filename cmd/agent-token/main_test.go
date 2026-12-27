package main

import "testing"

func TestOptionsValidate(t *testing.T) {
	tests := []struct {
		name    string
		opts    options
		wantErr bool
	}{
		{
			name: "spiffe valid",
			opts: options{
				broker:   "127.0.0.1:8443",
				auth:     "spiffe",
				serverID: "spiffe://example.org/broker",
			},
		},
		{
			name: "spiffe missing server-id",
			opts: options{
				broker: "127.0.0.1:8443",
				auth:   "spiffe",
			},
			wantErr: true,
		},
		{
			name: "spiffe rejects server-selinux-type",
			opts: options{
				broker:            "127.0.0.1:8443",
				auth:              "spiffe",
				serverID:          "spiffe://example.org/broker",
				serverSELinuxType: "svc_github_token_broker_t",
			},
			wantErr: true,
		},
		{
			name: "peersec valid",
			opts: options{
				broker: "127.0.0.1:8444",
				auth:   "peersec",
			},
		},
		{
			name: "peersec valid with server-selinux-type",
			opts: options{
				broker:            "127.0.0.1:8444",
				auth:              "peersec",
				serverSELinuxType: "svc_github_token_broker_t",
			},
		},
		{
			name: "peersec rejects server-id",
			opts: options{
				broker:   "127.0.0.1:8444",
				auth:     "peersec",
				serverID: "spiffe://example.org/broker",
			},
			wantErr: true,
		},
		{
			name: "insecure valid",
			opts: options{
				broker: "127.0.0.1:8444",
				auth:   "insecure",
			},
		},
		{
			name: "insecure rejects server-id",
			opts: options{
				broker:   "127.0.0.1:8444",
				auth:     "insecure",
				serverID: "spiffe://example.org/broker",
			},
			wantErr: true,
		},
		{
			name: "insecure rejects server-selinux-type",
			opts: options{
				broker:            "127.0.0.1:8444",
				auth:              "insecure",
				serverSELinuxType: "svc_github_token_broker_t",
			},
			wantErr: true,
		},
		{
			name: "unknown auth mode",
			opts: options{
				broker: "127.0.0.1:8444",
				auth:   "mtls",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.opts.validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
