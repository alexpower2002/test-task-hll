package regex

import (
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"

	"test-task-hll/internal/probes"
)

type MatchResult struct {
	RequestID int
	Service   string
	MatchType probes.MatchType
	ProbeName string
	Product   string
	Version   string
}

type stdPattern struct {
	re      *regexp.Regexp
	service string
	probe   string
	mtype   probes.MatchType
	product string
	version string
}

type Standard struct {
	patterns   []stdPattern
	numWorkers int
}

func prepareStdlibExpr(raw string, flags string) string {
	expr := strings.ReplaceAll(raw, "\\0", "\\x00")
	expr = strings.ReplaceAll(expr, "\\a", "\\x07")
	expr = strings.ReplaceAll(expr, "\\e", "\\x1b")
	if strings.ContainsRune(flags, 'i') {
		expr = "(?i)" + expr
	}
	if strings.ContainsRune(flags, 's') {
		expr = "(?s)" + expr
	}
	return expr
}

func NewStandard(patterns []probes.Pattern, numWorkers int) (*Standard, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}
	var compiled []stdPattern
	for _, p := range patterns {
		expr := prepareStdlibExpr(p.RawExpr, p.Flags)
		re, err := regexp.Compile(expr)
		if err != nil {
			log.Printf("std: failed to compile [%s/%s]: %v", p.ProbeName, p.ServiceName, err)
			continue
		}
		compiled = append(compiled, stdPattern{
			re:      re,
			service: p.ServiceName,
			probe:   p.ProbeName,
			mtype:   p.Type,
			product: p.Product,
			version: p.Version,
		})
	}
	log.Printf("std: compiled %d patterns", len(compiled))
	return &Standard{patterns: compiled, numWorkers: numWorkers}, nil
}

func PatternsStdlibCannotCompile(patterns []probes.Pattern) []probes.Pattern {
	var out []probes.Pattern
	for _, p := range patterns {
		if _, err := regexp.Compile(prepareStdlibExpr(p.RawExpr, p.Flags)); err != nil {
			out = append(out, p)
		}
	}
	return out
}

func (m *Standard) Close() {}

func (m *Standard) matchOne(data []byte) []MatchResult {
	var results []MatchResult
	for _, p := range m.patterns {
		if p.re.Match(data) {
			results = append(results, MatchResult{
				Service:   p.service,
				ProbeName: p.probe,
				MatchType: p.mtype,
				Product:   p.product,
				Version:   p.version,
			})
		}
	}
	return results
}

func (m *Standard) MatchRegex(data [][]byte) ([][]MatchResult, error) {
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
