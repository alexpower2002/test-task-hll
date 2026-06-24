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
	dbs        []hyperscan.BlockDatabase
	infos      []PatternInfo
	numWorkers int
}

func NewHyperscan(allProbes []probes.Probe, numWorkers int) (*HyperscanMatcher, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}

	var hsPatterns []*hyperscan.Pattern
	var infos []PatternInfo

	for _, probe := range allProbes {
		for _, m := range probe.Matches {
			flags := hsFlags(m.Flags)
			p := hyperscan.NewPattern(m.RawExpr, flags)

			if !p.IsValid() {
				if _, err := p.Info(); err != nil {
					log.Printf("hyperscan: skipping [%s/%s]: %v", m.ProbeName, m.ServiceName, err)
				}
				continue
			}

			p.Id = len(hsPatterns)
			hsPatterns = append(hsPatterns, p)
			infos = append(infos, PatternInfo{
				ServiceName: m.ServiceName,
				ProbeName:   m.ProbeName,
				MatchType:   m.Type,
				Product:     m.Product,
				Version:     m.Version,
			})
		}
	}

	if len(hsPatterns) == 0 {
		return nil, fmt.Errorf("hyperscan: no compilable patterns")
	}

	db, err := hyperscan.NewBlockDatabase(hsPatterns...)
	if err != nil {
		return nil, fmt.Errorf("hyperscan compile: %w", err)
	}

	// Для локальности кэша ядра
	dbs := make([]hyperscan.BlockDatabase, numWorkers)
	dbs[0] = db
	for i := 1; i < numWorkers; i++ {
		data, err := db.Marshal()
		if err != nil {
			return nil, fmt.Errorf("hyperscan marshal: %w", err)
		}
		clone, err := hyperscan.UnmarshalBlockDatabase(data)
		if err != nil {
			return nil, fmt.Errorf("hyperscan unmarshal: %w", err)
		}
		dbs[i] = clone
	}

	log.Printf("hyperscan: compiled %d patterns, cloned %d databases", len(infos), numWorkers)
	return &HyperscanMatcher{dbs: dbs, infos: infos, numWorkers: numWorkers}, nil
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

func PatternsHyperscanCannotCompile(patterns []probes.Pattern) []probes.Pattern {
	var out []probes.Pattern
	for _, m := range patterns {
		p := hyperscan.NewPattern(m.RawExpr, hsFlags(m.Flags))
		if !p.IsValid() {
			out = append(out, m)
		}
	}
	return out
}

func (m *HyperscanMatcher) MatchRegex(data [][]byte) ([][]MatchResult, error) {
	total := len(data)
	out := make([][]MatchResult, total)

	workCh := make(chan int, total)

	var wg sync.WaitGroup
	for w := 0; w < m.numWorkers; w++ {
		wg.Add(1)
		workerDB := m.dbs[w]
		scratch, err := hyperscan.NewScratch(workerDB)
		if err != nil {
			log.Fatalf("hyperscan scratch: %v", err)
		}

		go func(db hyperscan.BlockDatabase, sc *hyperscan.Scratch) {
			defer wg.Done()
			defer sc.Free()
			for i := range workCh {
				out[i] = m.matchOne(db, data[i], sc)
			}
		}(workerDB, scratch)
	}

	for i := 0; i < total; i++ {
		workCh <- i
	}
	close(workCh)

	wg.Wait()
	return out, nil
}

func (m *HyperscanMatcher) matchOne(db hyperscan.BlockDatabase, data []byte, sc *hyperscan.Scratch) []MatchResult {
	var results []MatchResult
	ctx := &scanCtx{infos: m.infos, results: &results}

	err := db.Scan(data, sc, func(id uint, from, to uint64, flags uint, context interface{}) error {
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
	for _, db := range m.dbs {
		db.Close()
	}
}
