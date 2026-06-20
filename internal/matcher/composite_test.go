package matcher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubMatcher struct {
	results [][]MatchResult
}

func (s *stubMatcher) MatchAllParallel(data [][]byte, numWorkers int, batchSize int) [][]MatchResult {
	return s.results
}

func (s *stubMatcher) Close() {}

func TestComposite(t *testing.T) {
	tests := []struct {
		name   string
		stubs  [][][]MatchResult
		want   [][]MatchResult
	}{
		{
			name: "empty",
			want: nil,
		},
		{
			name: "single matcher",
			stubs: [][][]MatchResult{
				{{{Service: "http", Product: "Apache", Version: "2.4.41"}}},
			},
			want: [][]MatchResult{
				{{Service: "http", Product: "Apache", Version: "2.4.41"}},
			},
		},
		{
			name: "two matchers merge one request",
			stubs: [][][]MatchResult{
				{{{Service: "s1", Product: "First"}}},
				{{{Service: "s2", Product: "Second"}}},
			},
			want: [][]MatchResult{
				{{Service: "s1", Product: "First"}, {Service: "s2", Product: "Second"}},
			},
		},
		{
			name: "matcher with no results",
			stubs: [][][]MatchResult{
				{nil},
				{{{Service: "s", Product: "P"}}},
			},
			want: [][]MatchResult{
				{{Service: "s", Product: "P"}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var matchers []Matcher
			for _, results := range tc.stubs {
				matchers = append(matchers, &stubMatcher{results: results})
			}
			c := NewComposite(matchers...)

			dataLen := 0
			if tc.want != nil {
				dataLen = len(tc.want)
			}

			batch := make([][]byte, dataLen)
			for i := range batch {
				batch[i] = []byte("ignored")
			}
			results := c.MatchAllParallel(batch, 1, 1)

			if tc.want == nil {
				require.Equal(t, 0, len(results))
				return
			}
			require.Equal(t, len(tc.want), len(results))
			for i := range tc.want {
				assert.Equal(t, len(tc.want[i]), len(results[i]), "request %d result count", i)
				for j := range tc.want[i] {
					assert.Equal(t, tc.want[i][j].Service, results[i][j].Service, "request %d result %d service", i, j)
					assert.Equal(t, tc.want[i][j].Product, results[i][j].Product, "request %d result %d product", i, j)
					assert.Equal(t, tc.want[i][j].Version, results[i][j].Version, "request %d result %d version", i, j)
				}
			}
		})
	}
}

func TestCompositeMultipleRequests(t *testing.T) {
	tests := []struct {
		name  string
		stubs [][][]MatchResult
		want  []int
	}{
		{
			name: "single matcher some requests match",
			stubs: [][][]MatchResult{
				{{{Service: "s"}}, nil, {{Service: "s"}}},
			},
			want: []int{1, 0, 1},
		},
		{
			name: "two matchers fill different requests",
			stubs: [][][]MatchResult{
				{{{Service: "s1"}}, nil, nil},
				{nil, nil, {{Service: "s2"}}},
			},
			want: []int{1, 0, 1},
		},
		{
			name: "two matchers merge same request",
			stubs: [][][]MatchResult{
				{{MatchResult{Service: "s1"}}, nil},
				{{MatchResult{Service: "s2"}}, nil},
			},
			want: []int{2, 0},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var matchers []Matcher
			for _, results := range tc.stubs {
				matchers = append(matchers, &stubMatcher{results: results})
			}
			c := NewComposite(matchers...)

			dataLen := len(tc.want)
			batch := make([][]byte, dataLen)
			for i := range batch {
				batch[i] = []byte("ignored")
			}
			results := c.MatchAllParallel(batch, 2, 2)

			require.Equal(t, dataLen, len(results))
			for i := range tc.want {
				assert.Equal(t, tc.want[i], len(results[i]), "request %d", i)
			}
		})
	}
}

func TestCompositeClose(t *testing.T) {
	tests := []struct {
		name   string
		stubs  [][][]MatchResult
	}{
		{
			name: "empty composite",
		},
		{
			name: "single stub",
			stubs: [][][]MatchResult{
				{{{Service: "s"}}},
			},
		},
		{
			name: "multiple stubs",
			stubs: [][][]MatchResult{
				{{{Service: "a"}}},
				{{{Service: "b"}}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var matchers []Matcher
			for _, results := range tc.stubs {
				matchers = append(matchers, &stubMatcher{results: results})
			}
			c := NewComposite(matchers...)
			c.Close()
		})
	}
}
