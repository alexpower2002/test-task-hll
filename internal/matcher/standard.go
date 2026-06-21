package matcher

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
	batchSize  int
}

func NewStandard(patterns []probes.Pattern, numWorkers, batchSize int) (*Standard, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}
	if batchSize <= 0 {
		return nil, fmt.Errorf("batchSize must be positive, got %d", batchSize)
	}
	var compiled []stdPattern
	for _, p := range patterns {
		expr := p.RawExpr
		expr = strings.ReplaceAll(expr, "\\0", "\\x00")
		expr = strings.ReplaceAll(expr, "\\a", "\\x07")
		expr = strings.ReplaceAll(expr, "\\e", "\\x1b")
		if strings.ContainsRune(p.Flags, 'i') {
			expr = "(?i)" + expr
		}
		if strings.ContainsRune(p.Flags, 's') {
			expr = "(?s)" + expr
		}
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
	return &Standard{patterns: compiled, numWorkers: numWorkers, batchSize: batchSize}, nil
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

func (m *Standard) MatchAllParallel(data [][]byte) ([][]MatchResult, error) {
	total := len(data)
	out := make([][]MatchResult, total)

	type batch struct {
		start int
		end   int
	}

	numBatches := (total + m.batchSize - 1) / m.batchSize
	batchCh := make(chan batch, numBatches)

	var wg sync.WaitGroup
	for w := 0; w < m.numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range batchCh {
				for i := b.start; i < b.end; i++ {
					matches := m.matchOne(data[i])
					out[i] = matches
				}
			}
		}()
	}

	for start := 0; start < total; start += m.batchSize {
		end := start + m.batchSize
		if end > total {
			end = total
		}
		batchCh <- batch{start: start, end: end}
	}
	close(batchCh)

	wg.Wait()
	return out, nil
}
