package reporters

import (
	"fmt"
	"strconv"

	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
)

// severityName returns the name of a severity level, or its number if it isn't one of the named levels.
func severityName(severity int) string {
	switch severity {
	case checks.Critical:
		return "Critical"
	case checks.Severe:
		return "Severe"
	case checks.High:
		return "High"
	case checks.Error:
		return "Error"
	case checks.Warning:
		return "Warning"
	case checks.Info:
		return "Info"
	case checks.Permission:
		return "Permission"
	case checks.Ok:
		return "Ok"
	default:
		return strconv.Itoa(severity)
	}
}

// noIssuesMessage describes a report with no results at or above the minimum severity. When the minimum severity hides
// warnings, it says how many checks reported warnings, and how to include them.
func noIssuesMessage(results []checks.OctopusCheckResult, minSeverity int) string {
	if minSeverity <= checks.Warning {
		return "No issues detected"
	}

	message := "No issues detected at " + severityName(minSeverity) + " severity or above. "

	hidden := 0
	for _, r := range results {
		if r.Severity() >= checks.Warning && r.Severity() < minSeverity {
			hidden++
		}
	}

	switch hidden {
	case 0:
		return message + fmt.Sprintf("Run octolint with -minSeverity %d to include checks that report warnings", checks.Warning)
	case 1:
		return message + fmt.Sprintf("1 check reported a warning, which isn't shown. Run octolint with -minSeverity %d to include it", checks.Warning)
	default:
		return message + fmt.Sprintf("%d checks reported warnings, which aren't shown. Run octolint with -minSeverity %d to include them", hidden, checks.Warning)
	}
}
