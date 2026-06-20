package matcher

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComposite(t *testing.T) {
	tests := []struct {
		name       string
		probeDefs  []string
		data       []byte
		want       int
		services   map[string]string
		wantProds  []string
	}{
		{
			name: "empty",
		},
		{
			name: "single matcher",
			probeDefs: []string{
				"Probe TCP GetRequest q|GET / HTTP/1.0\\r\\n\\r\\n|\nmatch http m|^HTTP/1\\.1 200 OK\\r\\n| p/Apache/ v/2.4.41/\n",
			},
			data: []byte("HTTP/1.1 200 OK\r\n\r\n"),
			want: 1,
			services: map[string]string{"http": "Apache"},
		},
		{
			name: "two matchers different patterns",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s1 m|hello| p/First/\n",
				"Probe TCP B q|b|\nmatch s2 m|world| p/Second/\n",
			},
			data:      []byte("hello world"),
			want:      2,
			services:  map[string]string{"s1": "First", "s2": "Second"},
		},
		{
			name: "two matchers overlapping same service",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s m|^hello| p/First/\n",
				"Probe TCP B q|b|\nmatch s m|^hello| p/Second/\n",
			},
			data:      []byte("hello"),
			want:      2,
			wantProds: []string{"First", "Second"},
		},
		{
			name: "one matcher matches one does not",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s1 m|^hello| p/First/\n",
				"Probe TCP B q|b|\nmatch s2 m|^world| p/Second/\n",
			},
			data:     []byte("hello there"),
			want:     1,
			services: map[string]string{"s1": "First"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var matchers []Matcher
			for _, def := range tc.probeDefs {
				matchers = append(matchers, NewStandard(parseProbes(t, def)))
			}
			c := NewComposite(matchers...)

			results := c.MatchAllParallel([][]byte{tc.data}, 1, 1)[0]

			require.Equal(t, tc.want, len(results))

			if tc.services != nil {
				for _, r := range results {
					wantProd, ok := tc.services[r.Service]
					if ok {
						assert.Equal(t, wantProd, r.Product)
					}
				}
			}

			if tc.wantProds != nil {
				for _, prod := range tc.wantProds {
					found := false
					for _, r := range results {
						if r.Product == prod {
							found = true
							break
						}
					}
					assert.True(t, found, "expected product %q in results", prod)
				}
			}
		})
	}
}

func TestCompositeMultipleRequests(t *testing.T) {
	tests := []struct {
		name      string
		probeDefs []string
		requests  []string
		want      []int
	}{
		{
			name: "single request",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s m|hello| p/X/\n",
			},
			requests: []string{"hello"},
			want:     []int{1},
		},
		{
			name: "mixed match no match",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s1 m|hello| p/First/\n",
				"Probe TCP B q|b|\nmatch s2 m|world| p/Second/\n",
			},
			requests: []string{"hello world", "foo", "world"},
			want:     []int{2, 0, 1},
		},
		{
			name: "no requests",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s m|hello| p/X/\n",
			},
		},
		{
			name: "empty composite multiple requests",
			requests: []string{"a", "b", "c"},
			want:     []int{0, 0, 0},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var matchers []Matcher
			for _, def := range tc.probeDefs {
				matchers = append(matchers, NewStandard(parseProbes(t, def)))
			}
			c := NewComposite(matchers...)

			data := make([][]byte, len(tc.requests))
			for i, s := range tc.requests {
				data[i] = []byte(s)
			}
			results := c.MatchAllParallel(data, 2, 2)

			if tc.want == nil {
				require.Equal(t, 0, len(results))
				return
			}
			require.Equal(t, len(tc.want), len(results))
			for i := range tc.want {
				assert.Equal(t, tc.want[i], len(results[i]), "request %d", i)
			}
		})
	}
}

func TestCompositeClose(t *testing.T) {
	tests := []struct {
		name      string
		probeDefs []string
	}{
		{
			name: "empty composite",
		},
		{
			name: "single matcher",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s m|^hello| p/X/\n",
			},
		},
		{
			name: "two matchers",
			probeDefs: []string{
				"Probe TCP A q|a|\nmatch s m|^hello| p/X/\n",
				"Probe TCP B q|b|\nmatch s m|^world| p/Y/\n",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var matchers []Matcher
			for _, def := range tc.probeDefs {
				matchers = append(matchers, NewStandard(parseProbes(t, def)))
			}
			c := NewComposite(matchers...)
			c.Close()
		})
	}
}
