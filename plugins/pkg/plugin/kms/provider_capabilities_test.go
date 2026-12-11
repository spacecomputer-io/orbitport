package kms

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRequireDeleteKeyProvider(t *testing.T) {
	for _, test := range []struct {
		scheme   string
		provider kmsProvider
	}{
		{scheme: schemeTransit, provider: newTransitProvider(nil)},
		{scheme: schemeEthereum, provider: newEthereumProvider(nil)},
		{scheme: schemePQC, provider: newPQCProvider(nil)},
	} {
		t.Run(test.scheme, func(t *testing.T) {
			deleter, err := requireDeleteKeyProvider(test.provider, test.scheme)
			require.NoError(t, err)
			require.Same(t, test.provider, deleter)
		})
	}
}
