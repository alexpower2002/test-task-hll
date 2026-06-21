package regex

import (
	"fmt"
	"log"
	"sync"

	"github.com/greyreo/go-pcre2"

	"test-task-hll/internal/probes"
)

type pcre2Pattern struct {
	re   *pcre2.Regexp
	info PatternInfo
}

type PCRE2Matcher struct {
	patterns   []pcre2Pattern
	numWorkers int
}

func NewPCRE2(patterns []probes.Pattern, numWorkers int) (*PCRE2Matcher, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}
	pm := &PCRE2Matcher{numWorkers: numWorkers}
	for _, p := range patterns {
		flags := pcre2Flags(p.Flags)
		re, err := pcre2.Compile(p.RawExpr, flags)
		if err != nil {
			log.Printf("pcre2: failed to compile [%s/%s]: %s", p.ProbeName, p.ServiceName, err)
			continue
		}
		pm.patterns = append(pm.patterns, pcre2Pattern{
			re: re,
			info: PatternInfo{
				ServiceName: p.ServiceName,
				ProbeName:   p.ProbeName,
				MatchType:   p.Type,
				Product:     p.Product,
				Version:     p.Version,
			},
		})
	}
	log.Printf("pcre2: compiled %d patterns", len(pm.patterns))
	return pm, nil
}

func (m *PCRE2Matcher) matchOne(data []byte) []MatchResult {
	var results []MatchResult
	for _, p := range m.patterns {
		matcher := p.re.Matcher(data, 0)
		if matcher.Matches() {
			results = append(results, MatchResult{
				Service:   p.info.ServiceName,
				ProbeName: p.info.ProbeName,
				MatchType: p.info.MatchType,
				Product:   p.info.Product,
				Version:   p.info.Version,
			})
		}
		matcher.Free()
	}
	return results
}

func (m *PCRE2Matcher) MatchRegex(data [][]byte) ([][]MatchResult, error) {
	total := len(data)
	out := make([][]MatchResult, total)

	workCh := make(chan int, total)

	var wg sync.WaitGroup
	for w := 0; w < m.numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range workCh {
				out[i] = m.matchOne(data[i])
			}
		}()
	}

	for i := 0; i < total; i++ {
		workCh <- i
	}
	close(workCh)
	wg.Wait()
	return out, nil
}

func (m *PCRE2Matcher) Close() {
	for _, p := range m.patterns {
		p.re.Free()
	}
}

func pcre2Flags(flags string) uint32 {
	var f uint32
	for i := 0; i < len(flags); i++ {
		switch flags[i] {
		case 'i':
			f |= pcre2.CASELESS
		case 's':
			f |= pcre2.DOTALL
		case 'm':
			f |= pcre2.MULTILINE
		}
	}
	return f
}
