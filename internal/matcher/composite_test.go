package matcher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubMatcher struct {
	results [][]MatchResult
}

func (s *stubMatcher) MatchAllParallel(data [][]byte) ([][]MatchResult, error) {
	return s.results, nil
}

func (s *stubMatcher) Close() {}

type errStubMatcher struct{}

func (e *errStubMatcher) MatchAllParallel(data [][]byte) ([][]MatchResult, error) {
	return nil, assert.AnError
}

func (e *errStubMatcher) Close() {}

func TestComposite(t *testing.T) {
	tests := []struct {
		name       string
		matchers   []Matcher
		want       [][]MatchResult
		wantNewErr bool
	}{
		{
			name:       "empty",
			wantNewErr: true,
		},
		{
			name: "single matcher",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{{{Service: "http", Product: "Apache", Version: "2.4.41"}}}},
			},
			want: [][]MatchResult{
				{{Service: "http", Product: "Apache", Version: "2.4.41"}},
			},
		},
		{
			name: "two matchers merge one request",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{{{Service: "s1", Product: "First"}}}},
				&stubMatcher{results: [][]MatchResult{{{Service: "s2", Product: "Second"}}}},
			},
			want: [][]MatchResult{
				{{Service: "s1", Product: "First"}, {Service: "s2", Product: "Second"}},
			},
		},
		{
			name: "matcher with no results",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{nil}},
				&stubMatcher{results: [][]MatchResult{{{Service: "s", Product: "P"}}}},
			},
			want: [][]MatchResult{
				{{Service: "s", Product: "P"}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewComposite(1, 1, tc.matchers...)
			if tc.wantNewErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			dataLen := len(tc.want)
			batch := make([][]byte, dataLen)
			for i := range batch {
				batch[i] = []byte("ignored")
			}
			results, err := c.MatchAllParallel(batch)
			require.NoError(t, err)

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
		name       string
		matchers   []Matcher
		want       []int
		workers    int
		batches    int
		wantNewErr bool
		wantRunErr bool
	}{
		{
			name: "single matcher some requests match",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{{{Service: "s"}}, nil, {{Service: "s"}}}},
			},
			want:    []int{1, 0, 1},
			workers: 2, batches: 2,
		},
		{
			name: "two matchers fill different requests",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{{{Service: "s1"}}, nil, nil}},
				&stubMatcher{results: [][]MatchResult{nil, nil, {{Service: "s2"}}}},
			},
			want:    []int{1, 0, 1},
			workers: 2, batches: 2,
		},
		{
			name: "two matchers merge same request",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{{MatchResult{Service: "s1"}}, nil}},
				&stubMatcher{results: [][]MatchResult{{MatchResult{Service: "s2"}}, nil}},
			},
			want:    []int{2, 0},
			workers: 2, batches: 2,
		},
		{
			name:       "zero workers",
			workers:    0, batches: 1,
			wantNewErr: true,
		},
		{
			name:       "zero batch size",
			workers:    1, batches: 0,
			wantNewErr: true,
		},
		{
			name: "first matcher returns error",
			matchers: []Matcher{
				&errStubMatcher{},
				&stubMatcher{results: [][]MatchResult{{{Service: "s2"}}}},
			},
			workers:    1, batches: 1,
			wantRunErr: true,
		},
		{
			name: "second matcher returns error",
			matchers: []Matcher{
				&stubMatcher{results: [][]MatchResult{{{Service: "s1"}}}},
				&errStubMatcher{},
			},
			workers:    1, batches: 1,
			wantRunErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewComposite(tc.workers, tc.batches, tc.matchers...)
			if tc.wantNewErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			dataLen := len(tc.want)
			batch := make([][]byte, dataLen)
			for i := range batch {
				batch[i] = []byte("ignored")
			}

			results, err := c.MatchAllParallel(batch)
			if tc.wantRunErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			require.Equal(t, dataLen, len(results))
			for i := range tc.want {
				assert.Equal(t, tc.want[i], len(results[i]), "request %d", i)
			}
		})
	}
}
