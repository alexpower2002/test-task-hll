package probes

type MatchType int

const (
	MatchExact MatchType = iota
	MatchSoft
)

type Probe struct {
	Name     string
	ProbeStr string
	Matches  []Pattern
}

type Pattern struct {
	ServiceName string
	ProbeName   string
	Type        MatchType
	Product     string
	Version     string

	RawExpr string
	Flags   string
}
