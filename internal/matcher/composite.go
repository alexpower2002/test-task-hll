package matcher

import "fmt"

type Matcher interface {
	MatchAllParallel(data [][]byte) ([][]MatchResult, error)
	Close()
}

type Composite struct {
	matchers   []Matcher
	numWorkers int
	batchSize  int
}

func NewComposite(numWorkers, batchSize int, matchers ...Matcher) (*Composite, error) {
	if numWorkers <= 0 {
		return nil, fmt.Errorf("numWorkers must be positive, got %d", numWorkers)
	}
	if batchSize <= 0 {
		return nil, fmt.Errorf("batchSize must be positive, got %d", batchSize)
	}
	if len(matchers) == 0 {
		return nil, fmt.Errorf("composite requires at least one matcher")
	}
	return &Composite{numWorkers: numWorkers, batchSize: batchSize, matchers: matchers}, nil
}

func (c *Composite) MatchAllParallel(data [][]byte) ([][]MatchResult, error) {
	results, err := c.matchers[0].MatchAllParallel(data)
	if err != nil {
		return nil, err
	}
	for _, m := range c.matchers[1:] {
		r, err := m.MatchAllParallel(data)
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
