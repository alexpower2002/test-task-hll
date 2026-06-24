package matcher

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"test-task-hll/internal/normalizer"
	"test-task-hll/internal/probes"
	"test-task-hll/internal/regex"

	"github.com/goccy/go-json"
	"github.com/klauspost/pgzip"
)

type PerfMetrics struct {
	TotalReqs    int64
	TotalMatches int64
	RawTime      time.Duration
	ScanTime     time.Duration
	ParseTime    time.Duration
	NormTime     time.Duration
	MatchTime    time.Duration
	WriteTime    time.Duration
}

type Engine struct {
	inner      regex.Matcher
	numWorkers int
}

func NewEngine(engineNames string, allProbes []probes.Probe, numWorkers int) (*Engine, error) {
	runtime.GOMAXPROCS(numWorkers)
	parts := strings.Split(engineNames, ",")
	if len(parts) > 2 {
		return nil, fmt.Errorf("at most 2 engines allowed, got %d: %s", len(parts), engineNames)
	}
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if seen[p] {
			return nil, fmt.Errorf("duplicate engine: %s", p)
		}
		seen[p] = true
	}
	var instances []regex.Matcher
	for _, name := range parts {
		name = strings.TrimSpace(name)
		switch name {
		case "hyperscan":
			hs, err := regex.NewHyperscan(allProbes, numWorkers)
			if err != nil {
				return nil, fmt.Errorf("hyperscan: %w", err)
			}
			instances = append(instances, hs)
		case "stdlib":
			var stdPatterns []probes.Pattern
			for _, p := range allProbes {
				stdPatterns = append(stdPatterns, p.Matches...)
			}
			st, err := regex.NewStandard(stdPatterns, numWorkers)
			if err != nil {
				return nil, fmt.Errorf("stdlib: %w", err)
			}
			instances = append(instances, st)
		case "pcre2":
			var pcre2Patterns []probes.Pattern
			for _, p := range allProbes {
				pcre2Patterns = append(pcre2Patterns, p.Matches...)
			}
			if strings.Contains(engineNames, "hyperscan") {
				pcre2Patterns = regex.PatternsHyperscanCannotCompile(pcre2Patterns)
				log.Printf("pcre2: filtered to %d patterns (hyperscan rejected)", len(pcre2Patterns))
			}
			if strings.Contains(engineNames, "stdlib") {
				pcre2Patterns = regex.PatternsStdlibCannotCompile(pcre2Patterns)
				log.Printf("pcre2: filtered to %d patterns (stdlib rejected)", len(pcre2Patterns))
			}
			pc, err := regex.NewPCRE2(pcre2Patterns, numWorkers)
			if err != nil {
				return nil, fmt.Errorf("pcre2: %w", err)
			}
			instances = append(instances, pc)
		default:
			return nil, fmt.Errorf("unknown engine: %s", name)
		}
	}

	if len(instances) == 0 {
		return nil, fmt.Errorf("no engines specified")
	}

	var m regex.Matcher
	if len(instances) == 1 {
		m = instances[0]
	} else {
		var err error
		m, err = regex.NewComposite(numWorkers, instances...)
		if err != nil {
			return nil, fmt.Errorf("composite: %w", err)
		}
	}
	return &Engine{inner: m, numWorkers: numWorkers}, nil
}

func (e *Engine) Match(data [][]byte) ([][]regex.MatchResult, error) {
	return e.inner.MatchRegex(data)
}

func (e *Engine) Close() {
	e.inner.Close()
}

func (e *Engine) ProcessFile(path string, probeMatches map[string]int64) (*PerfMetrics, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	// Stage 1a: parallel gzip decompress + read
	rawStart := time.Now()
	gr, err := pgzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("pgzip %s: %w", path, err)
	}
	raw, err := io.ReadAll(gr)
	gr.Close()
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	m := &PerfMetrics{RawTime: time.Since(rawStart)}

	// Stage 1b: split into lines
	scanStart := time.Now()
	lines := bytes.Split(raw, []byte{'\n'})
	m.ScanTime = time.Since(scanStart)

	// Stage 1c+1d: JSON parse + normalize in parallel across workers
	parseStart := time.Now()
	type parseChunk struct {
		items [][]byte
	}
	parsed := make([]parseChunk, e.numWorkers)
	var parseWg sync.WaitGroup
	normEng := normalizer.Shodan{}
	for w := 0; w < e.numWorkers; w++ {
		parseWg.Add(1)
		go func(worker int) {
			defer parseWg.Done()
			start := worker * len(lines) / e.numWorkers
			end := (worker + 1) * len(lines) / e.numWorkers
			out := make([][]byte, 0, end-start)
			for _, line := range lines[start:end] {
				if len(line) == 0 {
					continue
				}
				var rec normalizer.ShodanRecord
				if err := json.Unmarshal(line, &rec); err == nil {
					out = append(out, normEng.Normalize(&rec))
				}
			}
			parsed[worker] = parseChunk{items: out}
		}(w)
	}
	parseWg.Wait()
	batch := make([][]byte, 0, len(lines))
	for _, pc := range parsed {
		batch = append(batch, pc.items...)
	}
	m.ParseTime = time.Since(parseStart)
	m.NormTime = 0

	if len(batch) == 0 {
		return m, nil
	}

	// Stage 2: match
	matchStart := time.Now()
	res, err := e.Match(batch)
	if err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	m.MatchTime = time.Since(matchStart)

	// Stage 3: prioritize + write log + count
	writeStart := time.Now()

	for i, r := range res {
		r = PrioritizeMatches(r)
		res[i] = r
		m.TotalMatches += int64(len(r))
		for _, mr := range r {
			if mr.ProbeName != "" {
				probeMatches[mr.ProbeName]++
			}
		}
	}

	for i, r := range res {
		if len(r) > 0 {
			fmt.Printf("--- request %d ---\n", i)
			for _, mr := range r {
				matchType := "match"
				if mr.MatchType == probes.MatchSoft {
					matchType = "softmatch"
				}
				fmt.Printf("%s\t%s\t%s\t%s\t%s\n",
					mr.ProbeName, mr.Service, matchType, mr.Product, mr.Version)
			}
		}
	}

	m.TotalReqs = int64(len(batch))
	m.WriteTime = time.Since(writeStart)
	return m, nil
}

func PrioritizeMatches(results []regex.MatchResult) []regex.MatchResult {
	type key struct {
		probe, service string
	}
	best := make(map[key]regex.MatchResult)
	for _, r := range results {
		k := key{probe: r.ProbeName, service: r.Service}
		existing, ok := best[k]
		if !ok {
			best[k] = r
		} else if r.MatchType == probes.MatchExact && existing.MatchType != probes.MatchExact {
			best[k] = r
		}
	}
	out := make([]regex.MatchResult, 0, len(best))
	for _, r := range best {
		out = append(out, r)
	}
	return out
}
