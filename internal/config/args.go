package config

import (
	"strings"
)

// The valid values for OctolintConfig.OutputFormat.
const (
	OutputFormatText = "text"
	OutputFormatJSON = "json"
)

type OctolintConfig struct {
	Help          bool
	Url           string
	Space         string
	ApiKey        string
	AccessToken   string
	SkipTests     string
	OnlyTests     string
	VerboseErrors bool
	Version       bool
	Spinner       bool
	ConfigFile    string
	ConfigPath    string
	Verbose       bool
	OutputFile    string

	// OutputFormat selects the format of the generated report. It is either OutputFormatText or OutputFormatJSON.
	OutputFormat string

	// MinSeverity is the lowest severity included in the report. Results below it are left out.
	MinSeverity int

	// PrintPotentialSecrets includes the values of suspected secrets in the report. It does not print PII values;
	// see PrintPotentialPII. Off by default, because the report may be shared or saved to a file.
	PrintPotentialSecrets bool

	// PrintPotentialPII includes the values of suspected PII in the report. It is the only setting that does. Off by
	// default, because the report may be shared or saved to a file.
	PrintPotentialPII bool

	// redirector settings
	UseRedirector           bool
	RedirectorHost          string
	RedirectorServiceApiKey string
	RedirecrtorApiKey       string
	RedirectorRedirections  string

	// Global filters for resources
	ExcludeProjects       StringSliceArgs
	ExcludeProjectsExcept StringSliceArgs
	ExcludeProjectsRegex  StringSliceArgs

	// These values are used to configure individual checks
	MaxEnvironments     int
	ContainerImageRegex string
	// ScriptRegex matches lines of inline scripts to report. The script regex check only runs when it is set.
	ScriptRegex                               string
	VariableNameRegex                         string
	TargetNameRegex                           string
	WorkerNameRegex                           string
	WorkerPoolNameRegex                       string
	TargetRoleRegex                           string
	ProjectReleaseTemplateRegex               string
	ProjectStepWorkerPoolRegex                string
	SpaceNameRegex                            string
	LibraryVariableSetNameRegex               string
	TenantNameRegex                           string
	TagSetNameRegex                           string
	TagNameRegex                              string
	FeedNameRegex                             string
	AccountNameRegex                          string
	MachinePolicyNameRegex                    string
	CertificateNameRegex                      string
	GitCredentialNameRegex                    string
	ScriptModuleNameRegex                     string
	ProjectGroupNameRegex                     string
	ProjectNameRegex                          string
	LifecycleNameRegex                        string
	MaxDaysSinceLastTask                      int
	MaxDuplicateVariables                     int
	MaxDuplicateVariableProjects              int
	MaxInvalidVariableProjects                int
	MaxInvalidReleaseTemplateProjects         int
	MaxInvalidContainerImageProjects          int
	MaxInvalidWorkerPoolProjects              int
	MaxEmptyProjectCheckProjects              int
	MaxExclusiveEnvironmentsProjects          int
	MaxProjectSpecificEnvironmentProjects     int
	MaxProjectSpecificEnvironmentEnvironments int
	MaxProjectStepsProjects                   int
	MaxUnusedVariablesProjects                int
	MaxUnusedProjects                         int
	MaxUnusedTenants                          int
	MaxDefaultStepNameProjects                int
	MaxDeploymentsByAdminProjects             int
	MaxUnusedTargets                          int
	MaxUnhealthyTargets                       int
	MaxTenantTagsTargets                      int
	MaxTenantTagsTenants                      int
	MaxInvalidRoleTargets                     int
	MaxInvalidNameTargets                     int
	MaxInsecureK8sTargets                     int
	MaxDeploymentTasks                        int
	MaxSha1CertificatesMachines               int
	MaxPotentialSecretsProjects               int
	MaxPotentialSecretsTenants                int
	MaxPotentialSecretsDeploymentLogs         int
	MaxDebugVariablesProjects                 int
	MaxUnusedUsers                            int
	MaxLocalAdminHealthChecks                 int
	MaxFailedLogins                           int
	FailedLoginsDays                          int
	MaxAdministrators                         int
	MaxSecretsInScriptsProjects               int
	MaxUnscopedSensitiveVariablesProjects     int
	MaxUnmaskedSecretOutputVariablesProjects  int
	MaxProductionPromptedVariablesProjects    int
	// ProductionEnvironmentRegex matches the names of production environments.
	ProductionEnvironmentRegex                 string
	MaxScriptRegexProjects                     int
	MaxInsecureGitRepositoriesProjects         int
	MaxMutableContainerImagesProjects          int
	MaxUnrestrictedManualInterventionsProjects int
	MaxPotentialPIIProjects                    int
	MaxPotentialPIITenants                     int
	MaxPotentialPIIDeploymentLogs              int
	PotentialPIIMinScore                       float64
	PotentialPIIIgnoreTypes                    string
}

type StringSliceArgs []string

func (i *StringSliceArgs) String() string {
	return "A collection of strings passed as arguments"
}

func (i *StringSliceArgs) Set(value string) error {
	trimmed := strings.TrimSpace(value)

	if len(trimmed) == 0 {
		return nil
	}

	*i = append(*i, trimmed)
	return nil
}
