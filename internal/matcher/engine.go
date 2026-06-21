package matcher

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"test-task-hll/internal/normalizer"
	"test-task-hll/internal/probes"
	"test-task-hll/internal/regex"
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
	inner regex.Matcher
}

func NewEngine(engineNames string, allProbes []probes.Probe, numWorkers int) (*Engine, error) {
	var instances []regex.Matcher
	for _, name := range strings.Split(engineNames, ",") {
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
	return &Engine{inner: m}, nil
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

	gr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("gzip %s: %w", path, err)
	}
	defer gr.Close()

	// Stage 1a: read raw bytes from gzip
	rawStart := time.Now()
	raw, err := io.ReadAll(gr)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	m := &PerfMetrics{RawTime: time.Since(rawStart)}

	// Stage 1b: split into lines
	scanStart := time.Now()
	lines := strings.Split(string(raw), "\n")
	m.ScanTime = time.Since(scanStart)

	// Stage 1c: JSON parse
	parseStart := time.Now()
	records := make([]normalizer.ShodanRecord, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var rec normalizer.ShodanRecord
		if err := json.Unmarshal([]byte(line), &rec); err == nil {
			records = append(records, rec)
		}
	}
	m.ParseTime = time.Since(parseStart)

	// Stage 1d: normalize
	normStart := time.Now()
	batch := make([][]byte, len(records))
	normEng := normalizer.Shodan{}
	for i, rec := range records {
		batch[i] = normEng.Normalize(&rec)
	}
	m.NormTime = time.Since(normStart)

	if len(batch) == 0 {
		return m, nil
	}

	// Stage 2: match
	matchStart := time.Now()
	results, err := e.Match(batch)
	if err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	m.MatchTime = time.Since(matchStart)

	// Stage 3: prioritize + write log + count
	writeStart := time.Now()

	for i, r := range results {
		r = PrioritizeMatches(r)
		results[i] = r
		m.TotalMatches += int64(len(r))
		for _, mr := range r {
			if mr.ProbeName != "" {
				probeMatches[mr.ProbeName]++
			}
		}
	}

	for i, r := range results {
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
