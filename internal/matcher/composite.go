package matcher

import "fmt"

type Matcher interface {
	MatchAllParallel(data [][]byte, numWorkers int, batchSize int) ([][]MatchResult, error)
	Close()
}

type Composite struct {
	matchers []Matcher
}

func NewComposite(matchers ...Matcher) *Composite {
	return &Composite{matchers: matchers}
}

func (c *Composite) MatchAllParallel(data [][]byte, numWorkers int, batchSize int) ([][]MatchResult, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}
	if batchSize <= 0 {
		return nil, fmt.Errorf("batchSize must be positive, got %d", batchSize)
	}
	if len(c.matchers) == 0 {
		return make([][]MatchResult, len(data)), nil
	}
	results, err := c.matchers[0].MatchAllParallel(data, numWorkers, batchSize)
	if err != nil {
		return nil, err
	}
	for _, m := range c.matchers[1:] {
		r, err := m.MatchAllParallel(data, numWorkers, batchSize)
		if err != nil {
			return nil, err
		}
		for i, set := range r {
			if len(set) > 0 {
				results[i] = append(results[i], set...)
			}
		}
	}
	return results, nil
}

func (c *Composite) Close() {
	for _, m := range c.matchers {
		m.Close()
	}
}
