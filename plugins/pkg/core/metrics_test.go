package core

import (
	"testing"

	proto "github.com/spacecomputer-io/orbitport/plugins/proto/plugins"
	"github.com/stretchr/testify/assert"
)

func TestMetricContext_Request_ReturnsExpectedLabel(t *testing.T) {
	tests := []struct {
		name     string
		request  any
		expected string
	}{
		{
			name:     "create key with known key spec",
			request:  &proto.CreateKeyRequest{KeySpec: "ECDSA_P256"},
			expected: "ECDSA_P256",
		},
		{
			name:     "create key with unknown key spec",
			request:  &proto.CreateKeyRequest{KeySpec: "foo"},
			expected: "other",
		},
		{
			name:     "sign key with known algorithm",
			request:  &proto.SignRequest{SigningAlgorithm: "ED25519"},
			expected: "ED25519",
		},
		{
			name:     "sign key with empty algorithm",
			request:  &proto.SignRequest{SigningAlgorithm: ""},
			expected: "other",
		},
		{
			name:     "encrypt request",
			request:  &proto.EncryptRequest{},
			expected: "none",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual := metricContext(tt.request)
			assert.Equal(t, tt.expected, actual)
		})
	}

}
