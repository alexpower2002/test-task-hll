package regex

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"test-task-hll/internal/probes"
)

func TestHyperscanMatch(t *testing.T) {
	tests := []struct {
		name, service, product, version string
		probes                          []probes.Probe
		data                            []byte
		want                            int
	}{
		{
			name: "HTTP 200 OK",
			probes: []probes.Probe{
				{
					Name: "TCP GetRequest",
					Matches: []probes.Pattern{
						{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^HTTP/1\\.1 200 OK\\r\\n", Product: "Apache", Version: "2.4.41"},
					},
				},
			},
			data:    []byte("HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n"),
			want:    1,
			service: "http",
			product: "Apache",
			version: "2.4.41",
		},
		{
			name: "no match",
			probes: []probes.Probe{
				{
					Name: "TCP GetRequest",
					Matches: []probes.Pattern{
						{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^HTTP/1\\.1 200 OK\\r\\n", Product: "Apache"},
					},
				},
			},
			data: []byte("HELO mail.example.com\r\n"),
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewHyperscan(tc.probes, 1)
			require.NoError(t, err)
			defer m.Close()

			results, err := m.MatchRegex([][]byte{tc.data})
			require.NoError(t, err)

			require.Equal(t, tc.want, len(results[0]))
			if tc.want == 0 {
				return
			}
			r := results[0][0]
			assert.Equal(t, tc.service, r.Service)
			assert.Equal(t, tc.product, r.Product)
			if tc.version != "" {
				assert.Equal(t, tc.version, r.Version)
			}
		})
	}
}

func TestHyperscanMatchRegex(t *testing.T) {
	tests := []struct {
		name    string
		probes  []probes.Probe
		data    [][]byte
		workers int
		want    []int
	}{
		{
			name: "single request",
			probes: []probes.Probe{
				{
					Name: "TCP GetRequest",
					Matches: []probes.Pattern{
						{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^HTTP/1\\.1 200 OK\\r\\n", Product: "Apache"},
					},
				},
			},
			data:    [][]byte{[]byte("HTTP/1.1 200 OK\r\n\r\n")},
			workers: 1,
			want:    []int{1},
		},
		{
			name: "mixed match and no match",
			probes: []probes.Probe{
				{
					Name: "TCP GetRequest",
					Matches: []probes.Pattern{
						{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^HTTP/1\\.1 200 OK\\r\\n", Product: "Apache"},
					},
				},
			},
			data:    [][]byte{[]byte("HTTP/1.1 200 OK\r\n\r\n"), []byte("HELO\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n")},
			workers: 2,
			want:    []int{1, 0, 1},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewHyperscan(tc.probes, tc.workers)
			require.NoError(t, err)
			defer m.Close()

			results, err := m.MatchRegex(tc.data)
			require.NoError(t, err)

			require.Equal(t, len(tc.want), len(results))
			for i := range tc.want {
				assert.Equal(t, tc.want[i], len(results[i]), "request %d", i)
			}
		})
	}
}
