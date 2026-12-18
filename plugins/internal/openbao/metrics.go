package openbao

import (
	"github.com/prometheus/client_golang/prometheus"
	"strings"
)

var (
	openbaoDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "op",
			Subsystem: "openbao",
			Name:      "duration_seconds",
			Buckets:   prometheus.DefBuckets,
			Help:      "OpenBao roundtrip time in seconds",
		},
		[]string{"path", "status"},
	)
)

func metricPath(rawPath string) string {
	//First split the url into an array indexed based on '/'
	parts := strings.Split(strings.TrimPrefix(rawPath, "/"), "/")

	//This means the url is not pointing at a valid OpenBao endpoint
	if len(parts) < 3 || parts[0] != "v1" {
		return "other"
	}
		
	//Example: "v1"   "transit"   "sign"   "key-a"   "sha2-256"
	//Index:     0     1           2       3          4
	if parts[1] == "transit" {
		switch parts[2] {
		case "sign", "encrypt", "decrypt":
			return "transit/" + parts[2]

		case "keys":
			if len(parts) == 4 {
				return "transit/keys"
			}
			if len(parts) == 5 {
				switch parts[4] {
				case "rotate", "config":
					return "transit/keys/" + parts[4]
				}
			}

		case "datakey":
			if len(parts) == 5 && parts[3] == "plaintext" {
				return "transit/datakey"
			}
		}
	} else if parts[1] == "ethereum" {
		switch parts[2] {
		case "keys", "sign":
			return "ethereum/" + parts[2]
		}
	} else if parts[1] == "pqc" && len(parts) >= 4 {
		route := parts[2] + "/" + parts[3]
		switch route {
		case "mldsa/keys", "mldsa/sign", "mlkem/keys", "mlkem/decapsulate":
			return "pqc/" + route
		}
	} else if (parts[1] == "secret" || parts[1] == "orbitport-kv") && len(parts) >= 5 && parts[3] == "kms" {
		kind, category := parts[2], parts[4]
		if kind == "data" || kind == "metadata" {
			switch category {
			case "metadata", "deleted", "pending-deletion":
				return "secret/" + kind + "/kms/" + category
			}
		}
	} else if parts[1] == "key-store" && len(parts) >= 5 && parts[3] == "owners" {
		switch parts[2] {
		case "data", "metadata":
			return "key-store/" + parts[2]
		}
	}
	//^^These last two cases handle paths that also sit at index 1 in parts, but are not actual
	//providers.
	return "other"
}

func init() {
	prometheus.MustRegister(
		openbaoDurationSeconds,
	)
}
