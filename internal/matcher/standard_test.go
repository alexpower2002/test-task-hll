package matcher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"test-task-hll/internal/probes"
)

func p(service, probe string, typ probes.MatchType, expr, product, version string) probes.Pattern {
	return probes.Pattern{
		ServiceName: service,
		ProbeName:   probe,
		Type:        typ,
		RawExpr:     expr,
		Product:     product,
		Version:     version,
	}
}

func TestStandardMatch(t *testing.T) {
	tests := []struct {
		name, service, product, version string
		patterns                         []probes.Pattern
		data                             []byte
		want                             int
	}{
		{
			name:     "HTTP 200 OK",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", "2.4.41")},
			data:     []byte("HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n"),
			want:     1,
			service:  "http",
			product:  "Apache",
			version:  "2.4.41",
		},
		{
			name:     "no match",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", "")},
			data:     []byte("HELO mail.example.com\r\n"),
			want:     0,
		},
		{
			name:     "case insensitive flags si",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `(?is)^http/1\.[01] 200 ok`, "CaseInsensitive", "")},
			data:     []byte("HTTP/1.1 200 OK\r\n\r\n"),
			want:     1,
			service:  "http",
			product:  "CaseInsensitive",
		},
		{
			name:     "version omitted from pattern",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", "")},
			data:     []byte("HTTP/1.1 200 OK\r\n\r\n"),
			want:     1,
			service:  "http",
			product:  "Apache",
		},
	}

		for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewStandard(tc.patterns, 1, 1)
			require.NoError(t, err)
			allResults, err := m.MatchAllParallel([][]byte{tc.data})
			require.NoError(t, err)
			results := allResults[0]

			require.Equal(t, tc.want, len(results))
			if tc.want == 0 {
				return
			}
			r := results[0]
			assert.Equal(t, tc.service, r.Service)
			assert.Equal(t, tc.product, r.Product)
			if tc.version != "" {
				assert.Equal(t, tc.version, r.Version)
			}
		})
	}
}

func TestStandardMatchVsSoftmatch(t *testing.T) {
	tests := []struct {
		name, wantMatch, wantSoft string
		patterns                   []probes.Pattern
		data                       []byte
	}{
		{
			name: "match only",
			patterns: []probes.Pattern{
				p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", ""),
			},
			data:      []byte("HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n"),
			wantMatch: "Apache",
		},
		{
			name: "softmatch only",
			patterns: []probes.Pattern{
				p("http", "TCP GetRequest", probes.MatchSoft, `^HTTP/1\.1 `, "Generic HTTP", ""),
			},
			data:     []byte("HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n"),
			wantSoft: "Generic HTTP",
		},
		{
			name: "both match and softmatch",
			patterns: []probes.Pattern{
				p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", ""),
				p("http", "TCP GetRequest", probes.MatchSoft, `^HTTP/1\.1 `, "Generic HTTP", ""),
			},
			data:      []byte("HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n"),
			wantMatch: "Apache",
			wantSoft:  "Generic HTTP",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewStandard(tc.patterns, 1, 1)
			require.NoError(t, err)
			allResults, err := m.MatchAllParallel([][]byte{tc.data})
			require.NoError(t, err)
			results := allResults[0]

			var hasMatch, hasSoft bool
			for _, r := range results {
				if r.MatchType == probes.MatchExact && r.Product == tc.wantMatch {
					hasMatch = true
				}
				if r.MatchType == probes.MatchSoft && r.Product == tc.wantSoft {
					hasSoft = true
				}
			}
			if tc.wantMatch != "" {
				assert.True(t, hasMatch, "expected match for %q", tc.wantMatch)
			}
			if tc.wantSoft != "" {
				assert.True(t, hasSoft, "expected softmatch for %q", tc.wantSoft)
			}
		})
	}
}

func TestStandardMatchAllParallel(t *testing.T) {
	tests := []struct {
		name                   string
		patterns               []probes.Pattern
		data                   [][]byte
		workers, batches       int
		want                   []int
		wantErr                bool
	}{
		{
			name:     "single request",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", "")},
			data:     [][]byte{[]byte("HTTP/1.1 200 OK\r\n\r\n")},
			workers: 1, batches: 1,
			want: []int{1},
		},
		{
			name:     "all no matches",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", "")},
			data:     [][]byte{[]byte("HELO\r\n"), []byte("220 smtp\r\n")},
			workers: 1, batches: 2,
			want: []int{0, 0},
		},
		{
			name:     "mixed match and no match",
			patterns: []probes.Pattern{p("http", "TCP GetRequest", probes.MatchExact, `^HTTP/1\.1 200 OK\r\n`, "Apache", "")},
			data:     [][]byte{[]byte("HTTP/1.1 200 OK\r\n\r\n"), []byte("HELO\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n")},
			workers: 2, batches: 2,
			want: []int{1, 0, 1},
		},
		{
			name:     "zero workers",
			workers:  0, batches: 1,
			wantErr: true,
		},
		{
			name:     "zero batch size",
			workers:  1, batches: 0,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewStandard(tc.patterns, tc.workers, tc.batches)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			results, err := m.MatchAllParallel(tc.data)
			require.NoError(t, err)

			require.Equal(t, len(tc.want), len(results))
			for i := range tc.want {
				assert.Equal(t, tc.want[i], len(results[i]), "request %d", i)
			}
		})
	}
}

func TestPatternInfoPopulated(t *testing.T) {
	tests := []struct {
		name, data, service, product, version string
		patterns                               []probes.Pattern
		matchType                              probes.MatchType
	}{
		{
			name:     "smtp banner",
			patterns: []probes.Pattern{p("smtp", "TCP GetRequest", probes.MatchExact, `^220 .*SMTP`, "Postfix", "3.5")},
			data:     "220 mail.example.com ESMTP Postfix (3.5)\r\n",
			service:  "smtp",
			product:  "Postfix",
			version:  "3.5",
			matchType: probes.MatchExact,
		},
		{
			name:     "ssh banner",
			patterns: []probes.Pattern{p("ssh", "TCP GetRequest", probes.MatchExact, `^SSH-2\.0-`, "OpenSSH", "")},
			data:     "SSH-2.0-OpenSSH_8.0\r\n",
			service:  "ssh",
			product:  "OpenSSH",
			matchType: probes.MatchExact,
		},
		{
			name:     "no product or version",
			patterns: []probes.Pattern{p("unknown", "TCP GetRequest", probes.MatchExact, `^HELO`, "", "")},
			data:     "HELO there\r\n",
			service:  "unknown",
			matchType: probes.MatchExact,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewStandard(tc.patterns, 1, 1)
			require.NoError(t, err)
			allResults, err := m.MatchAllParallel([][]byte{[]byte(tc.data)})
			require.NoError(t, err)
			results := allResults[0]

			require.Equal(t, 1, len(results))
			r := results[0]
			assert.Equal(t, tc.service, r.Service)
			assert.Equal(t, tc.product, r.Product)
			if tc.version != "" {
				assert.Equal(t, tc.version, r.Version)
			}
			assert.Equal(t, tc.matchType, r.MatchType)
		})
	}
}
