package regex

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"test-task-hll/internal/probes"
)

func TestPCRE2Match(t *testing.T) {
	tests := []struct {
		name, service, product, version string
		patterns                        []probes.Pattern
		data                            []byte
		want                            int
	}{
		{
			name: "lookahead match",
			patterns: []probes.Pattern{
				{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^(?=.*foo)", Product: "Look"},
			},
			data:    []byte("foo bar baz"),
			want:    1,
			service: "http",
			product: "Look",
		},
		{
			name: "simple alternation",
			patterns: []probes.Pattern{
				{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^(HTTP|GET)", Product: "Web"},
			},
			data:    []byte("HTTP/1.1 200 OK\r\n"),
			want:    1,
			service: "http",
			product: "Web",
		},
		{
			name: "no match",
			patterns: []probes.Pattern{
				{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^(?=.*foo)", Product: "Look"},
			},
			data: []byte("bar baz"),
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewPCRE2(tc.patterns, 1)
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

func TestPCRE2MatchRegex(t *testing.T) {
	tests := []struct {
		name     string
		patterns []probes.Pattern
		data     [][]byte
		workers  int
		want     []int
	}{
		{
			name: "single request",
			patterns: []probes.Pattern{
				{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^(?=.*OK)", Product: "Web"},
			},
			data:    [][]byte{[]byte("HTTP/1.1 200 OK\r\n")},
			workers: 1,
			want:    []int{1},
		},
		{
			name: "mixed match and no match",
			patterns: []probes.Pattern{
				{ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact, RawExpr: "^(?=.*OK)", Product: "Web"},
			},
			data:    [][]byte{[]byte("HTTP/1.1 200 OK\r\n"), []byte("HELO\r\n"), []byte("HTTP/1.1 200 OK\r\n")},
			workers: 2,
			want:    []int{1, 0, 1},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewPCRE2(tc.patterns, tc.workers)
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

func TestPCRE2Flags(t *testing.T) {
	tests := []struct {
		name    string
		pattern probes.Pattern
		data    []byte
		want    int
	}{
		{
			name: "case insensitive flag",
			pattern: probes.Pattern{
				ServiceName: "http", ProbeName: "TCP GetRequest", Type: probes.MatchExact,
				RawExpr: "^http/1\\.1 200 ok", Flags: "i", Product: "Apache",
			},
			data: []byte("HTTP/1.1 200 OK\r\n"),
			want: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewPCRE2([]probes.Pattern{tc.pattern}, 1)
			require.NoError(t, err)
			defer m.Close()

			results, err := m.MatchRegex([][]byte{tc.data})
			require.NoError(t, err)

			assert.Equal(t, tc.want, len(results[0]))
		})
	}
}
