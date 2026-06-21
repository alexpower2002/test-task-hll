package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"test-task-hll/internal/matcher"
	"test-task-hll/internal/probes"
)

func main() {
	probesFlag := flag.String("probes", "", "nmap-service-probes file")
	responsesFlag := flag.String("responses", "", "responses.json.gz file (gzip required)")
	engineFlag := flag.String("engine", "stdlib", "comma-separated engines: stdlib, hyperscan, pcre2")
	tcpOnly := flag.Bool("tcp-only", false, "only use TCP probes, skip UDP probes")
	workersFlag := flag.Int("workers", 0, "number of worker goroutines")
	flag.Parse()

	if *probesFlag == "" || *responsesFlag == "" || *workersFlag <= 0 {
		log.Fatalf("Usage: %s --probes <file> --responses <file.gz> --workers <n> [--engine stdlib,hyperscan,pcre2] [--tcp-only]", os.Args[0])
	}

	log.Printf("loading probes from %s...", *probesFlag)
	f, err := os.Open(*probesFlag)
	if err != nil {
		log.Fatalf("open probes: %v", err)
	}
	allProbes, err := (&probes.Parser{TCPOnly: *tcpOnly}).Parse(f)
	f.Close()
	if err != nil {
		log.Fatalf("parse probes: %v", err)
	}

	var matchCount, softCount int
	for _, p := range allProbes {
		for _, m := range p.Matches {
			if m.Type == probes.MatchExact {
				matchCount++
			} else {
				softCount++
			}
		}
	}
	log.Printf("parsed %d probes, %d match + %d softmatch = %d patterns",
		len(allProbes), matchCount, softCount, matchCount+softCount)

	eng, err := matcher.NewEngine(*engineFlag, allProbes, *workersFlag)
	if err != nil {
		log.Fatalf("engine: %v", err)
	}
	defer eng.Close()

	probeMatches := make(map[string]int64)
	m, err := eng.ProcessFile(*responsesFlag, probeMatches)
	if err != nil {
		log.Fatalf("process: %v", err)
	}

	readTime := m.RawTime + m.ScanTime + m.ParseTime + m.NormTime
	totalWall := readTime + m.MatchTime + m.WriteTime
	matchThroughput := float64(m.TotalReqs) / m.MatchTime.Seconds()
	wallThroughput := float64(m.TotalReqs) / totalWall.Seconds()

	log.Printf("=== timing ===")
	log.Printf("read:    %v (%d reqs)", readTime, m.TotalReqs)
	log.Printf("  raw:   %v", m.RawTime)
	log.Printf("  scan:  %v", m.ScanTime)
	log.Printf("  parse: %v", m.ParseTime)
	log.Printf("  norm:  %v", m.NormTime)
	log.Printf("match:   %v (%.0f req/s)", m.MatchTime, matchThroughput)
	log.Printf("write:   %v", m.WriteTime)
	log.Printf("wall:    %v (%.0f req/s)", totalWall, wallThroughput)
	log.Printf("total matches: %d", m.TotalMatches)
	log.Printf("workers: %d", *workersFlag)
	log.Printf("probes with matches:")
	for name, count := range probeMatches {
		log.Printf("  %s: %d", name, count)
	}

	fmt.Printf("%.0f\t%.0f\t%d\t%d\t%d\t%s\n",
		wallThroughput, matchThroughput, m.TotalReqs, m.TotalMatches, *workersFlag, *engineFlag)
}

func init() {
	log.SetFlags(log.Ltime | log.Lshortfile)
}
