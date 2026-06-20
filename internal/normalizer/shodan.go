package normalizer

type ShodanRecord struct {
	Data string `json:"data"`
	HTML string `json:"http.html"`
}

type Shodan struct{}

func (s *Shodan) Normalize(rec *ShodanRecord) []byte {
	return []byte(rec.Data)
}
