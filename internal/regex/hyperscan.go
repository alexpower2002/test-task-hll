package regex

import (
	"fmt"
	"log"
	"sync"

	"github.com/flier/gohs/hyperscan"

	"test-task-hll/internal/probes"
)

type PatternInfo struct {
	ServiceName string
	ProbeName   string
	MatchType   probes.MatchType
	Product     string
	Version     string
}

type HyperscanMatcher struct {
	db         hyperscan.BlockDatabase
	infos      []PatternInfo
	numWorkers int
}

func NewHyperscan(allProbes []probes.Probe, numWorkers int) (*HyperscanMatcher, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}
	var (
		hsPatterns []*hyperscan.Pattern
		infos      []PatternInfo
		patternId  int
	)

	for _, probe := range allProbes {
		for _, m := range probe.Matches {
			flags := hsFlags(m.Flags)
			p := hyperscan.NewPattern(m.RawExpr, flags)
			p.Id = patternId

			hsPatterns = append(hsPatterns, p)
			infos = append(infos, PatternInfo{
				ServiceName: m.ServiceName,
				ProbeName:   m.ProbeName,
				MatchType:   m.Type,
				Product:     m.Product,
				Version:     m.Version,
			})
			patternId++
		}
	}

	db, err := hyperscan.NewBlockDatabase(hsPatterns...)
	if err != nil {
		log.Fatalf("hyperscan compile: %v", err)
	}

	log.Printf("hyperscan: compiled %d patterns", len(infos))
	return &HyperscanMatcher{db: db, infos: infos, numWorkers: numWorkers}, nil
}

func hsFlags(flags string) hyperscan.CompileFlag {
	var f hyperscan.CompileFlag
	for i := 0; i < len(flags); i++ {
		switch flags[i] {
		case 'i':
			f |= hyperscan.Caseless
		case 's':
			f |= hyperscan.DotAll
		case 'm':
			f |= hyperscan.MultiLine
		}
	}
	return f
}

type scanCtx struct {
	infos   []PatternInfo
	results *[]MatchResult
}

func (m *HyperscanMatcher) MatchRegex(data [][]byte) ([][]MatchResult, error) {
	total := len(data)
	out := make([][]MatchResult, total)

	workCh := make(chan int, total)

	var wg sync.WaitGroup
	for w := 0; w < m.numWorkers; w++ {
		wg.Add(1)
		scratch, err := hyperscan.NewScratch(m.db)
		if err != nil {
			log.Fatalf("hyperscan scratch: %v", err)
		}

		go func(sc *hyperscan.Scratch) {
			defer wg.Done()
			defer sc.Free()
			for i := range workCh {
				out[i] = m.matchOne(data[i], sc)
			}
		}(scratch)
	}

	for i := 0; i < total; i++ {
		workCh <- i
	}
	close(workCh)

	wg.Wait()
	return out, nil
}

func (m *HyperscanMatcher) matchOne(data []byte, sc *hyperscan.Scratch) []MatchResult {
	var results []MatchResult
	ctx := &scanCtx{infos: m.infos, results: &results}

	err := m.db.Scan(data, sc, func(id uint, from, to uint64, flags uint, context interface{}) error {
		c := context.(*scanCtx)
		info := c.infos[id]
		*c.results = append(*c.results, MatchResult{
			Service:   info.ServiceName,
			ProbeName: info.ProbeName,
			MatchType: info.MatchType,
			Product:   info.Product,
			Version:   info.Version,
		})
		return nil
	}, ctx)
	if err != nil {
		log.Printf("hyperscan scan error: %v", err)
	}
	return results
}

func (m *HyperscanMatcher) Close() {
	m.db.Close()
}
