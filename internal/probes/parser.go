package probes

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"strings"
)

type Parser struct {
	TCPOnly bool
}

func NewParser() *Parser {
	return &Parser{}
}

func (p *Parser) Parse(r io.Reader) ([]Probe, error) {
	var probes []Probe
	var currentProbe *Probe

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 256*1024), 256*1024)

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if strings.HasPrefix(trimmed, "Exclude") {
			continue
		}

		if strings.HasPrefix(trimmed, "Probe ") {
			if currentProbe != nil {
				probes = append(probes, *currentProbe)
			}
			probe, err := parseProbeLine(trimmed)
			if err != nil {
				log.Printf("warning: failed to parse probe line: %s", trimmed)
			} else if p.TCPOnly && strings.HasPrefix(probe.Name, "UDP ") {
				currentProbe = nil
			} else {
				currentProbe = probe
			}
			continue
		}

		// не паттерны, так что пропускаем
		if strings.HasPrefix(trimmed, "totalwaitms") ||
			strings.HasPrefix(trimmed, "tcpwrappedms") ||
			strings.HasPrefix(trimmed, "ports") ||
			strings.HasPrefix(trimmed, "sslports") ||
			strings.HasPrefix(trimmed, "rarity") ||
			strings.HasPrefix(trimmed, "fallback") {
			continue
		}

		if currentProbe != nil {
			if strings.HasPrefix(trimmed, "match ") || strings.HasPrefix(trimmed, "softmatch ") {
				pat, err := parsePatternLine(trimmed, currentProbe.Name)
				if err == nil {
					currentProbe.Matches = append(currentProbe.Matches, *pat)
				}
			}
		}
	}

	if currentProbe != nil {
		probes = append(probes, *currentProbe)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan error: %w", err)
	}

	return probes, nil
}

func parseProbeLine(line string) (*Probe, error) {
	rest := strings.TrimPrefix(line, "Probe ")
	parts := strings.SplitN(rest, " ", 3)
	if len(parts) < 3 {
		return nil, fmt.Errorf("malformed probe line: %s", line)
	}
	transport := parts[0]
	name := transport + " " + parts[1]
	raw := parts[2]

	var probeStr string
	if len(raw) > 0 && raw[0] == 'q' {
		rest := raw[1:]
		if len(rest) >= 2 {
			delim := rest[0]
			end := strings.LastIndex(rest[1:], string(delim))
			if end >= 0 {
				probeStr = rest[1 : end+1]
			}
		}
	}

	return &Probe{
		Name:     name,
		ProbeStr: probeStr,
	}, nil
}

func parsePatternLine(line string, probeName string) (*Pattern, error) {
	var matchType MatchType
	var rest string

	if strings.HasPrefix(line, "softmatch ") {
		matchType = MatchSoft
		rest = line[len("softmatch "):]
	} else if strings.HasPrefix(line, "match ") {
		matchType = MatchExact
		rest = line[len("match "):]
	} else {
		return nil, fmt.Errorf("no match/softmatch prefix in line: %s", line)
	}

	sp := strings.IndexByte(rest, ' ')
	if sp < 0 {
		return nil, fmt.Errorf("no service name in pattern line: %s", line)
	}
	serviceName := rest[:sp]
	rest = strings.TrimLeft(rest[sp+1:], " ")

	if len(rest) == 0 || rest[0] != 'm' {
		return nil, fmt.Errorf("expected 'm' after service name: %s", line)
	}
	if len(rest) < 2 {
		return nil, fmt.Errorf("missing delimiter after 'm': %s", line)
	}
	delim := rest[1]
	pattRest := rest[2:]

	regexStr, flags, kvPart := extractRegex(pattRest, delim)
	if regexStr == "" {
		return nil, fmt.Errorf("empty regex in pattern line: %s", line)
	}

	kv := parseKV(kvPart)
	pat := &Pattern{
		ServiceName: serviceName,
		ProbeName:   probeName,
		Type:        matchType,
		Product:     kv["p"],
		Version:     kv["v"],
		RawExpr:     regexStr,
		Flags:       flags,
	}
	return pat, nil
}

func extractRegex(s string, delim byte) (regex string, flags string, rest string) {
	end := strings.IndexByte(s, delim)
	if end < 0 {
		return "", "", ""
	}
	regex = s[:end]
	rest = s[end+1:]

	for len(rest) > 0 {
		ch := rest[0]
		if ch == 's' || ch == 'i' || ch == 'm' || ch == 'x' {
			flags += string(ch)
			rest = rest[1:]
		} else {
			break
		}
	}

	return regex, flags, strings.TrimSpace(rest)
}

func isKeyChar(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == ':'
}

func parseKV(s string) map[string]string {
	result := make(map[string]string)
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i >= len(s) {
			break
		}

		keyStart := i
		for i < len(s) && (isKeyChar(s[i])) {
			i++
		}
		if i >= len(s) || i == keyStart {
			break
		}
		key := s[keyStart:i]
		if i >= len(s) {
			break
		}
		delim := s[i]
		i++

		valStart := i
		for i < len(s) && s[i] != delim {
			i++
		}
		value := s[valStart:i]
		result[key] = value
		i++
	}
	return result
}
