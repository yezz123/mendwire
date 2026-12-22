package model

import (
	"math"
	"strings"
)

// CVSS v3 metric weights, from the specification's section 7.4.
var (
	cvssAttackVector     = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	cvssAttackComplexity = map[string]float64{"L": 0.77, "H": 0.44}
	cvssPrivileges       = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvssPrivilegesScoped = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	cvssUserInteraction  = map[string]float64{"N": 0.85, "R": 0.62}
	cvssImpact           = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

// ScoreCVSS3 returns the base score of a CVSS v3.0 or v3.1 vector. It reports
// false for other versions and for vectors with a missing or invalid metric.
func ScoreCVSS3(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, false
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		name, value, found := strings.Cut(part, ":")
		if !found {
			return 0, false
		}
		metrics[name] = value
	}

	scoped := metrics["S"] == "C"
	if !scoped && metrics["S"] != "U" {
		return 0, false
	}
	privileges := cvssPrivileges
	if scoped {
		privileges = cvssPrivilegesScoped
	}

	valid := true
	weight := func(table map[string]float64, metric string) float64 {
		value, ok := table[metrics[metric]]
		valid = valid && ok
		return value
	}
	exploitability := 8.22 *
		weight(cvssAttackVector, "AV") *
		weight(cvssAttackComplexity, "AC") *
		weight(privileges, "PR") *
		weight(cvssUserInteraction, "UI")
	base := 1 - (1-weight(cvssImpact, "C"))*(1-weight(cvssImpact, "I"))*(1-weight(cvssImpact, "A"))
	if !valid {
		return 0, false
	}

	impact := 6.42 * base
	if scoped {
		impact = 7.52*(base-0.029) - 3.25*math.Pow(base-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	total := impact + exploitability
	if scoped {
		total *= 1.08
	}
	return roundUp(math.Min(total, 10)), true
}

// roundUp implements the specification's Roundup function, which avoids
// floating-point surprises by working in integers.
func roundUp(value float64) float64 {
	scaled := int(math.Round(value * 100000))
	if scaled%10000 == 0 {
		return float64(scaled) / 100000
	}
	return (math.Floor(float64(scaled)/10000) + 1) / 10
}
