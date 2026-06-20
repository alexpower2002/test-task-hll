package matcher

type Matcher interface {
	MatchAllParallel(data [][]byte, numWorkers int, batchSize int) [][]MatchResult
	Close()
}

type Composite struct {
	matchers []Matcher
}

func NewComposite(matchers ...Matcher) *Composite {
	return &Composite{matchers: matchers}
}

func (c *Composite) MatchAllParallel(data [][]byte, numWorkers int, batchSize int) [][]MatchResult {
	if len(c.matchers) == 0 {
		return make([][]MatchResult, len(data))
	}
	results := c.matchers[0].MatchAllParallel(data, numWorkers, batchSize)
	for _, m := range c.matchers[1:] {
		r := m.MatchAllParallel(data, numWorkers, batchSize)
		for i, set := range r {
			if len(set) > 0 {
				results[i] = append(results[i], set...)
			}
		}
	}
	return results
}

func (c *Composite) Close() {
	for _, m := range c.matchers {
		m.Close()
	}
}
