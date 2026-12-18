package openbao

import "testing"

func TestMetricPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"/v1/transit/sign/key-A/sha2-256", "transit/sign"},
		{"/v1/transit/encrypt/key-A", "transit/encrypt"},
		{"/v1/transit/decrypt/key-A", "transit/decrypt"},
		{"/v1/transit/keys/key-A", "transit/keys"},
		{"/v1/transit/keys/key-A/rotate", "transit/keys/rotate"},
		{"/v1/transit/keys/key-B/rotate", "transit/keys/rotate"},
		{"/v1/transit/keys/key-A/config", "transit/keys/config"},
		{"/v1/transit/datakey/plaintext/key-A", "transit/datakey"},

		{"/v1/ethereum/keys/key-A", "ethereum/keys"},
		{"/v1/ethereum/sign/key-A", "ethereum/sign"},
		{"/v1/pqc/mldsa/keys/key-A", "pqc/mldsa/keys"},
		{"/v1/pqc/mldsa/sign/key-A", "pqc/mldsa/sign"},
		{"/v1/pqc/mlkem/keys/key-A", "pqc/mlkem/keys"},
		{"/v1/pqc/mlkem/decapsulate/key-A", "pqc/mlkem/decapsulate"},

		{"/v1/secret/data/kms/metadata/tenant-A/key-A", "secret/data/kms/metadata"},
		{"/v1/orbitport-kv/data/kms/metadata/tenant-A/key-A", "secret/data/kms/metadata"},
		{"/v1/orbitport-kv/metadata/kms/pending-deletion", "secret/metadata/kms/pending-deletion"},
		{"/v1/secret/data/kms/deleted/tenant-A/key-A", "secret/data/kms/deleted"},
		{"/v1/secret/metadata/kms/pending-deletion", "secret/metadata/kms/pending-deletion"},
		{"/v1/key-store/data/owners/tenant-A/team/key-B", "key-store/data"},
		{"/v1/key-store/metadata/owners/tenant-A", "key-store/metadata"},

		{"/v1", "other"},
		{"/v1/pqc/mldsa", "other"},
		{"/v1/transit/keys/key-A/unknown-action", "other"},
		{"/v1/secret/data/kms/unknown-category/tenant-A", "other"},
		{"/v1/unknown/sign/key-A", "other"},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got := metricPath(tt.path); got != tt.want {
				t.Errorf("metricPath(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}