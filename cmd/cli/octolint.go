package main

import (
	"fmt"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/args"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/checks"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/config"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/entry"
	"github.com/OctopusSolutionsEngineering/OctopusRecommendationEngine/internal/reporters"
	"os"
	"strings"
)

func main() {
	octolintConfig, err := args.ParseArgs(os.Args[1:])

	if err != nil {
		entry.ErrorExit(err.Error())
		return
	}

	results, err := entry.Entry(octolintConfig)

	if err != nil {
		entry.ErrorExit(err.Error())
	}

	var reporter reporters.OctopusCheckReporter

	if strings.EqualFold(octolintConfig.OutputFormat, config.OutputFormatJSON) {
		reporter = reporters.NewOctopusJsonCheckReporter(checks.Warning)
	} else {
		reporter = reporters.NewOctopusPlainCheckReporter(checks.Warning)
	}

	report, err := reporter.Generate(results)

	if err != nil {
		entry.ErrorExit("Failed to generate the report")
	}

	if octolintConfig.OutputFile != "" {
		if err := os.WriteFile(octolintConfig.OutputFile, []byte(report+"\n"), 0644); err != nil {
			entry.ErrorExit("Failed to write the report to " + octolintConfig.OutputFile + ": " + err.Error())
		}
		return
	}

	fmt.Println(report)
}
