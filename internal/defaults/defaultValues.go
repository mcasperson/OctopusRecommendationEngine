package defaults

const MaxEnvironments = 10
const MaxTimeSinceLastTask = 30
const MaxDuplicateVariables = 100
const MaxDuplicateVariableProjects = 100
const MaxDeploymentsByAdminProjects = 100
const MaxInvalidVariableProjects = 100
const MaxInvalidWorkerPoolProjects = 100
const MaxInvalidContainerImageProjects = 100
const MaxInvalidReleaseTemplateProjects = 100
const MaxProjectSpecificEnvironmentProjects = 100
const MaxUnusedVariablesProjects = 100
const MaxProjectStepsProjects = 100
const MaxExclusiveEnvironmentsProjects = 100
const MaxEmptyProjectCheckProjects = 100
const MaxUnusedProjects = 100
const MaxUnusedTenants = 100
const MaxUnusedTargets = 100
const MaxUnhealthyTargets = 100
const MaxInvalidRoleTargets = 100
const MaxTenantTagsTargets = 100
const MaxTenantTagsTenants = 100
const MaxProjectSpecificEnvironmentEnvironments = 100
const MaxInvalidNameTargets = 100
const MaxInsecureK8sTargets = 100
const MaxSha1CertificatesMachines = 100
const MaxDeploymentTasks = 100
const MaxDefaultStepNameProjects = 100
const MaxPotentialSecretsProjects = 100
const MaxPotentialSecretsTenants = 100
const MaxPotentialSecretsDeploymentLogs = 50
const MaxDebugVariablesProjects = 100

// MaxUnusedUsers is 0, so every user is checked by default. Each user costs one small audit log request, and only
// checking some users could miss an unused account.
const MaxUnusedUsers = 0

// MaxLocalAdminHealthChecks is how many recent health check tasks are read. Machine policies health check machines
// regularly, so the most recent checks usually include every machine.
const MaxLocalAdminHealthChecks = 100

// MaxAdministrators is the number of Octopus Administrators team members allowed before it is reported.
const MaxAdministrators = 5

// MaxFailedLogins is the number of failed sign-ins for one username or from one IP address allowed before it is reported.
const MaxFailedLogins = 20

// FailedLoginsDays is how many days of failed sign-ins are read from the audit log.
const FailedLoginsDays = 7
const MaxSecretsInScriptsProjects = 100
const MaxUnscopedSensitiveVariablesProjects = 100
const MaxInsecureGitRepositoriesProjects = 100
const MaxScriptRegexProjects = 100
const MaxProductionPromptedVariablesProjects = 100

// ProductionEnvironmentRegex matches the names of production environments.
const ProductionEnvironmentRegex = "(?i)prod"
const MaxUnmaskedSecretOutputVariablesProjects = 100
const MaxMutableContainerImagesProjects = 100
const MaxUnrestrictedManualInterventionsProjects = 100
const MaxPotentialPIIProjects = 100
const MaxPotentialPIITenants = 100
const MaxPotentialPIIDeploymentLogs = 50

// PotentialPIIMinScore and PotentialPIIIgnoreTypes match the defaults of the alcatraz CLI's hook command. Dates,
// URLs and IP addresses are everywhere in deployment configuration and logs, so reporting them is noise.
const PotentialPIIMinScore = 0.5

// The entity codes are documented at https://pkg.go.dev/github.com/hoophq/alcatraz/entities
const PotentialPIIIgnoreTypes = "DATE_TIME,URL,IP_ADDRESS"
