package probes

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sampleProbes = `Probe TCP NULL q||
Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
match http m|^HTTP/1\.1 200 OK\r\n| p/Apache/ v/2.4.41/
softmatch http m|^HTTP/1\.[01] | p/Generic HTTP/
match http m|^HTTP/1\.1 \d\d\d .*\r\nServer: Apache\r\n| p/Apache httpd/
Probe TCP HTTPOptions q|OPTIONS / HTTP/1.0\r\n\r\n|
match http m|^HTTP/1\.1 200 OK\r\nAllow: .*\r\n| p/Apache/ v/2.4.41/
softmatch http m|^HTTP/1\.[01] \d\d\d .*| p/Generic/
Probe TCP SSLSessionReq q|\x16\x03\0\x02\x01\0|
match ssl m|^\x16\x03\0| p/SSL/
Probe UDP Ventrilo q|\x66\x67|
softmatch ventrilo m|^\x66\x67| p/Ventrilo/
match ventrilo m|^\x66\x67\x68| p/Ventrilo authenticated/
Probe TCP FlagTest q|test|
match test m|^hello|si p/FlagTest/ v/1/
Probe TCP MultiLine q||
match multi m|^line1$|
match multi2 m|^line2$| p/Second/
`

func parseOrFail(t *testing.T, input string) []Probe {
	t.Helper()
	probes, err := NewParser().Parse(strings.NewReader(input))
	require.NoError(t, err)
	return probes
}

func TestParseSampleStructural(t *testing.T) {
	probes := parseOrFail(t, sampleProbes)

	for name, want := range map[string]struct {
		tcp   bool
		str   string
		patts int
	}{
		"TCP NULL":          {true, "", 0},
		"TCP GetRequest":    {true, "GET / HTTP/1.0\\r\\n\\r\\n", 3},
		"TCP HTTPOptions":   {true, "OPTIONS / HTTP/1.0\\r\\n\\r\\n", 2},
		"TCP SSLSessionReq": {true, "\\x16\\x03\\0\\x02\\x01\\0", 1},
		"UDP Ventrilo":      {false, "\\x66\\x67", 2},
		"TCP FlagTest":      {true, "test", 1},
		"TCP MultiLine":     {true, "", 2},
	} {
		t.Run(name, func(t *testing.T) {
			for _, p := range probes {
				if p.Name != name {
					continue
				}
				if want.tcp {
					assert.True(t, strings.HasPrefix(p.Name, "TCP "), "expected TCP prefix")
				}
				assert.Equal(t, want.str, p.ProbeStr, "probeStr")
				assert.Equal(t, want.patts, len(p.Matches), "pattern count")
				return
			}
			t.Errorf("probe %q not found", name)
		})
	}
}

func TestParseSampleMatchSoftmatchCounts(t *testing.T) {
	probes := parseOrFail(t, sampleProbes)

	var match, soft int
	for _, p := range probes {
		for _, m := range p.Matches {
			if m.Type == MatchExact {
				match++
			} else {
				soft++
			}
		}
	}
	assert.Equal(t, 8, match)
	assert.Equal(t, 3, soft)
}

func TestParseSamplePatternFields(t *testing.T) {
	probes := parseOrFail(t, sampleProbes)

	tests := []struct {
		probe, service, product, version, flags string
		typ                                     MatchType
	}{
		{"TCP GetRequest", "http", "Apache", "2.4.41", "", MatchExact},
		{"TCP GetRequest", "http", "Generic HTTP", "", "", MatchSoft},
		{"TCP GetRequest", "http", "Apache httpd", "", "", MatchExact},
		{"TCP HTTPOptions", "http", "Apache", "2.4.41", "", MatchExact},
		{"TCP HTTPOptions", "http", "Generic", "", "", MatchSoft},
		{"TCP SSLSessionReq", "ssl", "SSL", "", "", MatchExact},
		{"UDP Ventrilo", "ventrilo", "Ventrilo", "", "", MatchSoft},
		{"UDP Ventrilo", "ventrilo", "Ventrilo authenticated", "", "", MatchExact},
		{"TCP FlagTest", "test", "FlagTest", "1", "si", MatchExact},
		{"TCP MultiLine", "multi", "", "", "", MatchExact},
		{"TCP MultiLine", "multi2", "Second", "", "", MatchExact},
	}

	for _, tc := range tests {
		sub := tc.probe + "/" + tc.service
		if tc.product != "" {
			sub += " (" + tc.product + ")"
		}
		t.Run(sub, func(t *testing.T) {
			for _, p := range probes {
				if p.Name != tc.probe {
					continue
				}
				for _, m := range p.Matches {
					if m.ServiceName != tc.service || m.Product != tc.product {
						continue
					}
					assert.Equal(t, tc.typ, m.Type)
					assert.Equal(t, tc.flags, m.Flags)
					assert.Equal(t, tc.version, m.Version)
					return
				}
			}
			t.Errorf("not found")
		})
	}
}

func TestParsePattern(t *testing.T) {
	tests := []struct {
		name, input, probe, service string
		typ                         MatchType
		product, version, flags     string
		rawExpr                     string
	}{
		{
			name: "product and version",
			input: "Probe TCP HTTP q|GET /\nmatch http m|^OK| p/Apache/ v/2.4.41/\n",
			probe: "TCP HTTP", service: "http", typ: MatchExact,
			product: "Apache", version: "2.4.41",
		},
		{
			name: "softmatch",
			input: "Probe TCP HTTP q|GET /\nsoftmatch http m|^OK| p/Generic/\n",
			probe: "TCP HTTP", service: "http", typ: MatchSoft,
			product: "Generic",
		},
		{
			name: "flags si",
			input: "Probe TCP T q|test|\nmatch s m|^hello|si p/F/ v/1/\n",
			probe: "TCP T", service: "s", typ: MatchExact,
			flags: "si", product: "F", version: "1",
		},
		{
			name: "non-RE2 pattern kept",
			input: "Probe TCP A q|a|\nmatch s m|^(?=.*foo)| p/Look/\n",
			probe: "TCP A", service: "s", typ: MatchExact,
			product: "Look", rawExpr: "^(?=.*foo)",
		},
		{
			name: "no product or version",
			input: "Probe TCP A q|a|\nmatch s m|^hello|\n",
			probe: "TCP A", service: "s", typ: MatchExact,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			probes := parseOrFail(t, tc.input)

			for _, p := range probes {
				if p.Name != tc.probe {
					continue
				}
				for _, m := range p.Matches {
					if m.ServiceName != tc.service {
						continue
					}
					assert.Equal(t, tc.typ, m.Type)
					if tc.product != "" {
						assert.Equal(t, tc.product, m.Product)
					}
					if tc.version != "" {
						assert.Equal(t, tc.version, m.Version)
					}
					if tc.flags != "" {
						assert.Equal(t, tc.flags, m.Flags)
					}
				if tc.rawExpr != "" {
					assert.Equal(t, tc.rawExpr, m.RawExpr)
				}
				return
				}
			}
			t.Errorf("pattern %s/%s not found", tc.probe, tc.service)
		})
	}
}

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		tcpOnly bool
		want    int
		noUDP   bool
	}{
		{
			name: "empty input",
		},
		{
			name:  "comment",
			input: "# just a comment\n",
		},
		{
			name:    "exclude",
			input:   "Exclude TCP 123\nProbe TCP Test q|d|\nmatch s m|^h|\n",
			want:    1,
		},
		{
			name:    "directives",
			input:   "totalwaitms 5000\ntcpwrappedms 3000\nports 80\nsslports 443\nrarity 5\nfallback 0\nProbe TCP T q|d|\nmatch s m|^h|\n",
			want:    1,
		},
		{
			name:  "malformed probe line skipped",
			input: "Probe TCP\nProbe TCP OK q|d|\nmatch s m|^h|\n",
			want:  1,
		},
		{
			name:    "orphan pattern before first probe",
			input:   "match orphan m|^d|\nProbe TCP OK q|d|\nmatch s m|^h|\n",
			want:    1,
		},
		{
			name:    "tcp-only filters udp",
			input:   "Probe TCP A q|a|\nmatch a m|^a|\nProbe UDP B q|b|\nmatch b m|^b|\n",
			tcpOnly: true,
			want:    1,
			noUDP:   true,
		},
		{
			name:  "two probes no patterns",
			input: "Probe TCP A q|a|\nProbe TCP B q|b|\n",
			want:  2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := NewParser()
			if tc.tcpOnly {
				p.TCPOnly = true
			}
			probes, err := p.Parse(strings.NewReader(tc.input))
			require.NoError(t, err)
			assert.Equal(t, tc.want, len(probes))
			if tc.noUDP {
				for _, p := range probes {
					assert.False(t, strings.HasPrefix(p.Name, "UDP "), "unexpected UDP probe: %s", p.Name)
				}
			}
		})
	}
}
